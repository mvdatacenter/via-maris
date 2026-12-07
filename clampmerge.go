package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode/utf8"
)

// Why the clamp merges the base into a conflicting Dependabot branch itself:
// docs/configuration.md, "Clamping Dependabot lockfiles", step 3.

const mergeCommitHeadline = "chore(deps): merge the base branch into a conflicting Dependabot branch"

var errMergeUnresolved = errors.New("not resolvable entry by entry")

func (r *clampRun) mergeBaseIntoDependabotPR(ctx context.Context, fullName string, cur pullRequest, files []pullFile) (merged bool, err error) {
	baseTip, mergeBase, err := r.gh.compareToBase(ctx, fullName, cur.Base.Ref, cur.Head.SHA)
	if err != nil {
		return false, err
	}
	if mergeBase == baseTip {
		log.Printf("clamp-dependabot: %s#%d: GitHub reads a conflict with %s, yet %s already contains %s; left for a later pass", fullName, cur.Number, cur.Base.Ref, cur.Head.SHA, baseTip)
		return false, nil
	}
	updates := map[string]string{}
	for _, f := range files {
		if f.Status != "modified" {
			log.Printf("clamp-dependabot: %s#%d: cannot merge %s into it: %s is %s, %v", fullName, cur.Number, cur.Base.Ref, f.Filename, f.Status, errMergeUnresolved)
			return false, nil
		}
		var texts [3]string
		for i, ref := range []string{mergeBase, cur.Head.SHA, baseTip} {
			b, err := r.gh.fileContent(ctx, fullName, f.Filename, ref)
			if errors.Is(err, os.ErrNotExist) {
				log.Printf("clamp-dependabot: %s#%d: cannot merge %s into it: %s is missing at %s", fullName, cur.Number, cur.Base.Ref, f.Filename, ref)
				return false, nil
			}
			if err != nil {
				return false, err
			}
			texts[i] = string(b)
		}
		out, err := mergeDependencyFile(path.Base(f.Filename), texts[0], texts[1], texts[2])
		if err != nil {
			log.Printf("clamp-dependabot: %s#%d: cannot merge %s into it: %s: %v", fullName, cur.Number, cur.Base.Ref, f.Filename, err)
			return false, nil
		}
		if out != texts[2] {
			updates[f.Filename] = out
		}
	}
	msg := fmt.Sprintf("%s\n\nMerge %s (%s) into %s, resolving each changed dependency entry on its own.\n\n[dependabot skip]\n", mergeCommitHeadline, cur.Base.Ref, baseTip, cur.Head.Ref)
	sha, err := r.gh.mergeFiles(ctx, fullName, cur.Head.Ref, cur.Head.SHA, baseTip, msg, updates)
	if errors.Is(err, errRefMoved) {
		log.Printf("clamp-dependabot: %s#%d: head ref %s moved before the merge, will re-read on next pass", fullName, cur.Number, cur.Head.Ref)
		return false, nil
	}
	if err != nil {
		return false, err
	}
	log.Printf("clamp-dependabot: %s#%d: conflicted with %s; committed merge %s of %s into %s", fullName, cur.Number, cur.Base.Ref, sha, baseTip, cur.Head.SHA)
	return true, nil
}

func (r *clampRun) headChangedAt(ctx context.Context, fullName string, cur pullRequest, commits []pullCommit) (time.Time, error) {
	var at time.Time
	if n := len(commits); n > 0 && commits[n-1].Commit.Committer != nil {
		at = commits[n-1].Commit.Committer.Date
	}
	pushed, err := r.gh.lastForcePush(ctx, fullName, cur.Number)
	if err != nil {
		return time.Time{}, err
	}
	if pushed.After(at) {
		at = pushed
	}
	if at.IsZero() {
		at = cur.UpdatedAt
	}
	return at, nil
}

func mergeDependencyFile(name, ancestor, head, target string) (string, error) {
	switch {
	case head == ancestor || head == target:
		return target, nil
	case target == ancestor:
		return head, nil
	}
	switch name {
	case "package.json":
		return mergeJSONFile(ancestor, head, target)
	case "package-lock.json":
		merged, err := mergeJSONFile(ancestor, head, target)
		if err != nil {
			return "", err
		}
		broken := lockDependencyProblems(merged)
		for problem := range lockDependencyProblems(head) {
			delete(broken, problem)
		}
		for problem := range lockDependencyProblems(target) {
			delete(broken, problem)
		}
		if len(broken) > 0 {
			return "", fmt.Errorf("%w: in the merged lockfile %s", errMergeUnresolved, sortedMapKeys(broken)[0])
		}
		return merged, nil
	case "yarn.lock":
		return mergeYarnLockFile(ancestor, head, target)
	}
	return "", fmt.Errorf("%w: unknown file", errMergeUnresolved)
}

type jsonObject struct {
	keys []string
	vals map[string]any
}

func (o *jsonObject) get(k string) any {
	if o == nil {
		return nil
	}
	return o.vals[k]
}

type jsonMissing struct{}

func decodeOrderedJSON(text string) (any, error) {
	dec := json.NewDecoder(strings.NewReader(text))
	dec.UseNumber()
	v, err := decodeOrderedValue(dec)
	if err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("trailing data after the JSON value")
	}
	return v, nil
}

func decodeOrderedValue(dec *json.Decoder) (any, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	switch t := tok.(type) {
	case json.Delim:
		switch t {
		case '{':
			obj := &jsonObject{vals: map[string]any{}}
			for dec.More() {
				kt, err := dec.Token()
				if err != nil {
					return nil, err
				}
				k := kt.(string)
				if _, dup := obj.vals[k]; dup {
					return nil, fmt.Errorf("duplicate key %q", k)
				}
				v, err := decodeOrderedValue(dec)
				if err != nil {
					return nil, err
				}
				obj.keys = append(obj.keys, k)
				obj.vals[k] = v
			}
			_, err := dec.Token()
			return obj, err
		case '[':
			arr := []any{}
			for dec.More() {
				v, err := decodeOrderedValue(dec)
				if err != nil {
					return nil, err
				}
				arr = append(arr, v)
			}
			_, err := dec.Token()
			return arr, err
		}
	}
	return tok, nil
}

// encodeOrderedJSON writes v as JavaScript's JSON.stringify(v, null, indent) does, which is how
// npm writes package.json and package-lock.json.
func encodeOrderedJSON(v any, indent string) string {
	var b bytes.Buffer
	writeOrderedJSON(&b, v, indent, 0)
	return b.String()
}

func writeOrderedJSON(b *bytes.Buffer, v any, indent string, depth int) {
	pad := func(d int) {
		b.WriteByte('\n')
		for i := 0; i < d; i++ {
			b.WriteString(indent)
		}
	}
	switch t := v.(type) {
	case *jsonObject:
		if len(t.keys) == 0 {
			b.WriteString("{}")
			return
		}
		b.WriteByte('{')
		for i, k := range t.keys {
			if i > 0 {
				b.WriteByte(',')
			}
			pad(depth + 1)
			writeJSONString(b, k)
			b.WriteString(": ")
			writeOrderedJSON(b, t.vals[k], indent, depth+1)
		}
		pad(depth)
		b.WriteByte('}')
	case []any:
		if len(t) == 0 {
			b.WriteString("[]")
			return
		}
		b.WriteByte('[')
		for i, e := range t {
			if i > 0 {
				b.WriteByte(',')
			}
			pad(depth + 1)
			writeOrderedJSON(b, e, indent, depth+1)
		}
		pad(depth)
		b.WriteByte(']')
	case string:
		writeJSONString(b, t)
	case json.Number:
		b.WriteString(t.String())
	case bool:
		if t {
			b.WriteString("true")
		} else {
			b.WriteString("false")
		}
	case nil:
		b.WriteString("null")
	}
}

func writeJSONString(b *bytes.Buffer, s string) {
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\b':
			b.WriteString(`\b`)
		case '\f':
			b.WriteString(`\f`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			if r < 0x20 || r == utf8.RuneError {
				fmt.Fprintf(b, `\u%04x`, r)
			} else {
				b.WriteRune(r)
			}
		}
	}
	b.WriteByte('"')
}

func jsonIndent(text string) string {
	for _, line := range strings.Split(text, "\n")[1:] {
		trimmed := strings.TrimLeft(line, " \t")
		if trimmed != "" && len(trimmed) < len(line) {
			return line[:len(line)-len(trimmed)]
		}
	}
	return "  "
}

func mergeJSONFile(ancestor, head, target string) (string, error) {
	var vals [3]any
	for i, text := range []string{ancestor, head, target} {
		v, err := decodeOrderedJSON(text)
		if err != nil {
			return "", fmt.Errorf("%w: %v", errMergeUnresolved, err)
		}
		vals[i] = v
	}
	indent := jsonIndent(target)
	trailer := target[len(strings.TrimRight(target, "\n")):]
	if encodeOrderedJSON(vals[2], indent)+trailer != target {
		return "", fmt.Errorf("%w: the base branch's copy is not in the form npm writes", errMergeUnresolved)
	}
	merged, err := merge3JSON(vals[0], vals[1], vals[2], "")
	if err != nil {
		return "", err
	}
	return encodeOrderedJSON(merged, indent) + trailer, nil
}

func merge3JSON(ancestor, head, target any, at string) (any, error) {
	switch {
	case jsonEqual(head, ancestor), jsonEqual(head, target):
		return target, nil
	case jsonEqual(target, ancestor):
		return head, nil
	}
	a, aok := ancestor.(*jsonObject)
	h, hok := head.(*jsonObject)
	t, tok := target.(*jsonObject)
	if !aok || !hok || !tok {
		return nil, fmt.Errorf("%w: both sides changed %q", errMergeUnresolved, at)
	}
	out := &jsonObject{vals: map[string]any{}}
	get := func(o *jsonObject, k string) any {
		if v, ok := o.vals[k]; ok {
			return v
		}
		return jsonMissing{}
	}
	keys := map[string]bool{}
	for _, o := range []*jsonObject{a, h, t} {
		for _, k := range o.keys {
			keys[k] = true
		}
	}
	for _, k := range sortedMapKeys(keys) {
		v, err := merge3JSON(get(a, k), get(h, k), get(t, k), at+"/"+k)
		if err != nil {
			return nil, err
		}
		if _, gone := v.(jsonMissing); !gone {
			out.vals[k] = v
		}
	}
	out.keys = mergedKeyOrder(t.keys, h.keys, out.vals)
	return out, nil
}

// Placing each head-only key after its head predecessor keeps the npm sorted maps sorted.
func mergedKeyOrder(target, head []string, present map[string]any) []string {
	var order []string
	for _, k := range target {
		if _, ok := present[k]; ok {
			order = append(order, k)
		}
	}
	placed := map[string]bool{}
	for _, k := range order {
		placed[k] = true
	}
	for i, k := range head {
		if _, ok := present[k]; !ok || placed[k] {
			continue
		}
		at := 0
		for j := i - 1; j >= 0; j-- {
			if placed[head[j]] {
				at = indexOf(order, head[j]) + 1
				break
			}
		}
		order = append(order[:at], append([]string{k}, order[at:]...)...)
		placed[k] = true
	}
	return order
}

func indexOf(s []string, v string) int {
	for i, e := range s {
		if e == v {
			return i
		}
	}
	return -1
}

func jsonEqual(x, y any) bool {
	switch a := x.(type) {
	case jsonMissing:
		_, ok := y.(jsonMissing)
		return ok
	case *jsonObject:
		b, ok := y.(*jsonObject)
		if !ok || len(a.vals) != len(b.vals) {
			return false
		}
		for k, v := range a.vals {
			w, ok := b.vals[k]
			if !ok || !jsonEqual(v, w) {
				return false
			}
		}
		return true
	case []any:
		b, ok := y.([]any)
		if !ok || len(a) != len(b) {
			return false
		}
		for i := range a {
			if !jsonEqual(a[i], b[i]) {
				return false
			}
		}
		return true
	case json.Number:
		b, ok := y.(json.Number)
		return ok && a == b
	case string:
		b, ok := y.(string)
		return ok && a == b
	case bool:
		b, ok := y.(bool)
		return ok && a == b
	case nil:
		return y == nil
	}
	return false
}

func mergeYarnLockFile(ancestor, head, target string) (string, error) {
	type side struct {
		header  []string
		entries map[string]*yarnEntry
		text    map[string]string
		// byPackage holds each package's entries, so two different relocks of one package
		// under different ranges read as one conflicting change.
		byPackage map[string][]string
	}
	read := func(text string, mustRoundTrip bool) (*side, error) {
		header, entries, err := parseYarnLock(text)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", errMergeUnresolved, err)
		}
		if mustRoundTrip && yarnLockText(header, entries) != text {
			return nil, fmt.Errorf("%w: a copy is not in the form Yarn writes", errMergeUnresolved)
		}
		s := &side{header: header, entries: map[string]*yarnEntry{}, text: map[string]string{}, byPackage: map[string][]string{}}
		for _, e := range entries {
			sels := append([]string(nil), e.selectors...)
			sort.Strings(sels)
			k := strings.Join(sels, ", ")
			if _, dup := s.entries[k]; dup {
				return nil, fmt.Errorf("%w: duplicate entry %s", errMergeUnresolved, k)
			}
			s.entries[k] = e
			s.text[k] = serializeYarnLock(nil, []*yarnEntry{e})
			name, _, _ := splitNPMSelector(e.selectors[0])
			s.byPackage[name] = append(s.byPackage[name], s.text[k])
		}
		for name := range s.byPackage {
			sort.Strings(s.byPackage[name])
		}
		return s, nil
	}
	a, err := read(ancestor, false)
	if err != nil {
		return "", err
	}
	h, err := read(head, true)
	if err != nil {
		return "", err
	}
	t, err := read(target, true)
	if err != nil {
		return "", err
	}
	keys := map[string]bool{}
	for _, s := range []*side{a, h, t} {
		for k := range s.entries {
			keys[k] = true
		}
	}
	names := map[string]bool{}
	for _, s := range []*side{a, h, t} {
		for name := range s.byPackage {
			names[name] = true
		}
	}
	for name := range names {
		ag, hg, tg := a.byPackage[name], h.byPackage[name], t.byPackage[name]
		if !slices.Equal(hg, ag) && !slices.Equal(tg, ag) && !slices.Equal(hg, tg) {
			return "", fmt.Errorf("%w: both sides relocked %s", errMergeUnresolved, name)
		}
	}
	var merged []*yarnEntry
	owner := map[string]string{}
	for _, k := range sortedMapKeys(keys) {
		at, ht, tt := a.text[k], h.text[k], t.text[k]
		var pick *yarnEntry
		switch {
		case ht == at || ht == tt:
			pick = t.entries[k]
		case tt == at:
			pick = h.entries[k]
		default:
			return "", fmt.Errorf("%w: both sides changed the entry %s", errMergeUnresolved, k)
		}
		if pick == nil {
			continue
		}
		for _, sel := range pick.selectors {
			if prev, ok := owner[sel]; ok {
				return "", fmt.Errorf("%w: %s resolves in both %s and %s", errMergeUnresolved, sel, prev, k)
			}
			owner[sel] = k
		}
		merged = append(merged, pick)
	}
	for _, e := range merged {
		for _, dep := range sortedMapKeys(e.dependencies) {
			if sel := dep + "@" + e.dependencies[dep]; owner[sel] == "" {
				return "", fmt.Errorf("%w: the merged lockfile has no entry for %s, which %s needs", errMergeUnresolved, sel, e.selectors[0])
			}
		}
	}
	return yarnLockText(t.header, merged), nil
}

// Only problems neither side's own copy has count against the merge: a repository whose lockfiles
// npm writes without peers (legacy-peer-deps), or with specs that are not version ranges, already
// carries those on both sides.
func lockDependencyProblems(text string) map[string]bool {
	problems := map[string]bool{}
	v, err := decodeOrderedJSON(text)
	if err != nil {
		problems["cannot be read: "+err.Error()] = true
		return problems
	}
	root, _ := v.(*jsonObject)
	pkgObj, _ := root.get("packages").(*jsonObject)
	if pkgObj == nil {
		problems["has no packages map"] = true
		return problems
	}
	pkgs := map[string]any{}
	for _, k := range pkgObj.keys {
		pkgs[k] = pkgObj.vals[k]
	}
	ranges := func(entry *jsonObject, field string) *jsonObject {
		deps, _ := entry.get(field).(*jsonObject)
		if deps == nil {
			return &jsonObject{vals: map[string]any{}}
		}
		return deps
	}
	for _, path := range pkgObj.keys {
		entry, _ := pkgObj.vals[path].(*jsonObject)
		if entry == nil || entry.vals["link"] == true {
			continue
		}
		need := map[string]string{}
		fields := []string{"dependencies", "peerDependencies"}
		if !strings.Contains(path, "node_modules/") {
			fields = append(fields, "devDependencies")
		}
		meta := ranges(entry, "peerDependenciesMeta")
		for _, field := range fields {
			deps := ranges(entry, field)
			for _, dep := range deps.keys {
				if m, _ := meta.get(dep).(*jsonObject); field == "peerDependencies" && m.get("optional") == true {
					continue
				}
				need[dep], _ = deps.vals[dep].(string)
			}
		}
		from := path
		if from == "" {
			from = "the root"
		}
		for _, dep := range sortedMapKeys(need) {
			at := resolveNodeModulePath(pkgs, path, dep)
			if at == "" {
				problems[fmt.Sprintf("%s needs %s %s, which has no entry", from, dep, need[dep])] = true
				continue
			}
			found, _ := pkgs[at].(*jsonObject)
			if version, _ := found.get("version").(string); version != "" && !satisfiesNPMRange(version, need[dep]) {
				problems[fmt.Sprintf("%s needs %s %s, but %s is %s", from, dep, need[dep], at, version)] = true
			}
		}
	}
	return problems
}

// yarnLockText writes entries under the header exactly as it was read, blank lines included:
// Yarn leaves two blank lines after its comment, which serializeYarnLock folds into one.
func yarnLockText(header []string, entries []*yarnEntry) string {
	body := serializeYarnLock(nil, entries)
	if len(header) == 0 {
		return body
	}
	return strings.Join(header, "\n") + "\n" + body
}
