package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestExampleDependabotClampConfigLoads(t *testing.T) {
	for _, env := range []string{"GITHUB_APP_ID", "GITHUB_APP_INSTALLATION_ID", "GITHUB_APP_PRIVATE_KEY"} {
		t.Setenv(env, "x")
	}
	cfg, err := loadDependabotClampConfig("dependabot-clamp.example.json")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Gateway != "http://via-maris:8480" || cfg.Upstream != "npm" || cfg.GitHub.Owner != "mvdatacenter" || cfg.MaxWritesPerPass != 20 {
		t.Errorf("loaded %+v", cfg)
	}
}

func TestDependabotClampConfigRefusals(t *testing.T) {
	for _, env := range []string{"GITHUB_APP_ID", "GITHUB_APP_INSTALLATION_ID", "GITHUB_APP_PRIVATE_KEY"} {
		t.Setenv(env, "x")
	}
	writeClampVariant := func(t *testing.T, edit func(c map[string]any)) string {
		t.Helper()
		b, err := os.ReadFile("dependabot-clamp.example.json")
		if err != nil {
			t.Fatal(err)
		}
		var c map[string]any
		if err := json.Unmarshal(b, &c); err != nil {
			t.Fatal(err)
		}
		edit(c)
		out, _ := json.Marshal(c)
		p := filepath.Join(t.TempDir(), "dependabot-clamp.json")
		if err := os.WriteFile(p, out, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	for _, tc := range []struct {
		name string
		edit func(c map[string]any)
		want string
	}{
		{"unknown field", func(c map[string]any) { c["extra"] = 1 }, `unknown field "extra"`},
		{"gateway trailing slash", func(c map[string]any) { c["gateway"] = "http://via-maris:8480/" }, "gateway must be an http(s) URL"},
		{"reserved upstream", func(c map[string]any) { c["upstream"] = "verdicts" }, `upstream "verdicts"`},
		{"missing owner", func(c map[string]any) { c["github"].(map[string]any)["owner"] = "" }, "github needs an http(s) api URL"},
		{"unset app key env", func(c map[string]any) {
			c["github"].(map[string]any)["privateKeyEnv"] = "VIA_MARIS_TEST_UNSET_KEY"
		}, "must name environment variables that are set"},
		{"zero maxWritesPerPass", func(c map[string]any) { c["maxWritesPerPass"] = 0 }, "maxWritesPerPass must be positive"},
		{"negative maxWritesPerPass", func(c map[string]any) { c["maxWritesPerPass"] = -3 }, "maxWritesPerPass must be positive"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := loadDependabotClampConfig(writeClampVariant(t, tc.edit))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("err %v, want substring %q", err, tc.want)
			}
		})
	}
	setExampleKeys(t)
	_, err := loadConfig(writeVariant(t, func(c map[string]any) { upstreamAt(c, 0)["name"] = "verdicts" }))
	if err == nil || !strings.Contains(err.Error(), `upstream name "verdicts"`) {
		t.Errorf("gateway upstream verdicts: %v", err)
	}
}

func TestSatisfiesNPMRange(t *testing.T) {
	cases := []struct {
		ver, rng string
		want     bool
	}{
		{"8.1.4", "^8.1.4", true},
		{"8.1.6", "^8.1.4", true},
		{"8.1.3", "^8.1.4", false},
		{"9.0.0", "^8.1.4", false},
		{"0.2.5", "^0.2.3", true},
		{"0.3.0", "^0.2.3", false},
		{"0.0.3", "^0.0.3", true},
		{"0.0.4", "^0.0.3", false},
		{"1.2.9", "~1.2.3", true},
		{"1.3.0", "~1.2.3", false},
		{"1.9.0", "~1", true},
		{"2.0.0", "~1", false},
		{"1.5.0", ">= 1.2.0 < 2.0.0", true},
		{"2.0.0", ">= 1.2.0 < 2.0.0", false},
		{"2.0.0", "^1.0.0 || ^2.0.0", true},
		{"3.0.0", "^1.0.0 || ^2.0.0", false},
		{"2.3.9", "1.2 - 2.3", true},
		{"2.4.0", "1.2 - 2.3", false},
		{"1.4.2", "1.x", true},
		{"2.0.0", "1.x", false},
		{"1.2.3-beta.1", "^1.2.0", false},
		{"1.2.3-beta.2", "^1.2.3-beta.1", true},
		{"1.2.4-beta.1", "^1.2.3-beta.1", false},
		{"1.2.4", "^1.2.3-beta.1", true},
	}
	for _, c := range cases {
		if got := satisfiesNPMRange(c.ver, c.rng); got != c.want {
			t.Errorf("satisfiesNPMRange(%q, %q) = %v, want %v", c.ver, c.rng, got, c.want)
		}
	}
}

type richNPMVersion struct {
	age                  time.Duration
	dependencies         map[string]string
	optionalDependencies map[string]string
	tgz                  []byte
	shasum               string
	integrity            string
}

type richFakeNPM struct {
	srv      *httptest.Server
	packages map[string]map[string]*richNPMVersion
}

func makeNPMTarball(t *testing.T, name, version string, deps map[string]string) ([]byte, string, string) {
	t.Helper()
	pkgJSON, err := json.Marshal(map[string]any{
		"name":         name,
		"version":      version,
		"dependencies": deps,
	})
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	hdr := &tar.Header{
		Name:     "package/package.json",
		Mode:     0o644,
		Size:     int64(len(pkgJSON)),
		ModTime:  time.Unix(1700000000, 0),
		Typeflag: tar.TypeReg,
	}
	if err := tw.WriteHeader(hdr); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(pkgJSON); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	raw := buf.Bytes()
	s1 := sha1.Sum(raw)
	s512 := sha512.Sum512(raw)
	return raw, hex.EncodeToString(s1[:]), "sha512-" + base64.StdEncoding.EncodeToString(s512[:])
}

func newRichFakeNPM(t *testing.T) *richFakeNPM {
	t.Helper()
	f := &richFakeNPM{packages: map[string]map[string]*richNPMVersion{}}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, err := url.PathUnescape(strings.TrimPrefix(r.URL.EscapedPath(), "/"))
		if err != nil {
			http.Error(w, "bad path", http.StatusBadRequest)
			return
		}
		if name, file, ok := strings.Cut(p, "/-/"); ok {
			vers, known := f.packages[name]
			if !known {
				http.NotFound(w, r)
				return
			}
			for v, meta := range vers {
				if path.Base(name)+"-"+v+".tgz" == file {
					w.Header().Set("Content-Type", "application/octet-stream")
					w.Write(meta.tgz)
					return
				}
			}
			http.NotFound(w, r)
			return
		}
		vers, ok := f.packages[p]
		if !ok {
			http.NotFound(w, r)
			return
		}
		versionsMap := map[string]any{}
		timeMap := map[string]any{}
		for v, meta := range vers {
			entry := map[string]any{
				"name":    p,
				"version": v,
				"dist": map[string]any{
					"tarball":   f.srv.URL + "/" + p + "/-/" + path.Base(p) + "-" + v + ".tgz",
					"shasum":    meta.shasum,
					"integrity": meta.integrity,
				},
			}
			if len(meta.dependencies) > 0 {
				entry["dependencies"] = meta.dependencies
			}
			if len(meta.optionalDependencies) > 0 {
				entry["optionalDependencies"] = meta.optionalDependencies
			}
			versionsMap[v] = entry
			if meta.age >= 0 {
				timeMap[v] = ago(meta.age)
			}
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{
			"name":     p,
			"versions": versionsMap,
			"time":     timeMap,
		})
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *richFakeNPM) add(t *testing.T, pkg, ver string, age time.Duration, deps map[string]string) *richNPMVersion {
	t.Helper()
	tgz, shasum, integ := makeNPMTarball(t, pkg, ver, deps)
	v := &richNPMVersion{
		age:          age,
		dependencies: deps,
		tgz:          tgz,
		shasum:       shasum,
		integrity:    integ,
	}
	if f.packages[pkg] == nil {
		f.packages[pkg] = map[string]*richNPMVersion{}
	}
	f.packages[pkg][ver] = v
	return v
}

func TestNPMVerdictsEndpoint(t *testing.T) {
	reg := newRichFakeNPM(t)
	reg.add(t, "@hapi/subtext", "8.1.4", 45*day, map[string]string{"@hapi/wreck": "^18.1.2"})
	reg.add(t, "@hapi/subtext", "8.1.5", 2*day, nil)
	reg.add(t, "@hapi/subtext", "8.1.6", 1*day, nil)
	reg.add(t, "@hapi/subtext", "8.1.7", 1*day, nil)
	reg.add(t, "@hapi/subtext", "8.0.0", 90*day, nil)

	up := Upstream{
		Name:       "npm",
		Ecosystem:  "npm",
		URL:        reg.srv.URL,
		Hold:       Duration{30 * day},
		Advisories: "malicious",
		Exceptions: []Exception{{
			Package:  "@hapi/subtext",
			Version:  "8.1.7",
			Reason:   "tested exception",
			Reviewed: "PR #1",
			Expires:  Date{time.Now().Add(48 * time.Hour)},
		}},
	}
	env := newTestEnv(t, up)

	status, body := env.get("/verdicts/npm/" + url.PathEscape("@hapi/subtext"))
	if status != http.StatusServiceUnavailable {
		t.Fatalf("before advisories load: status %d (%s), want 503", status, body)
	}
	wantContains(t, body, "advisory data for npm has not loaded")

	resp, err := http.Post(env.srv.URL+"/verdicts/npm/lodash", "application/json", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("POST /verdicts: status %d, want 405", resp.StatusCode)
	}
	if st, _ := env.get("/verdicts/npm/@hapi"); st != http.StatusNotFound {
		t.Errorf("incomplete scope: status %d, want 404", st)
	}

	env.osv.set(t, "npm",
		osvJSON("MAL-2026-0001", "npm", "@hapi/subtext", []string{"8.0.0"}),
		osvJSON("GHSA-test-1234", "npm", "@hapi/subtext", nil, []map[string]string{ev("introduced", "8.1.0"), ev("fixed", "8.1.5")}),
	)
	env.loadAdvisories()
	env.setInUse(time.Now(), map[string]map[string][]string{"npm": {"@hapi/subtext": {"8.1.4"}}})

	status, body = env.get("/verdicts/npm/" + url.PathEscape("@hapi/subtext"))
	if status != http.StatusOK {
		t.Fatalf("status %d: %s", status, body)
	}
	var got npmVerdictsResponse
	if err := json.Unmarshal([]byte(body), &got); err != nil {
		t.Fatal(err)
	}
	if got.Name != "@hapi/subtext" || got.Upstream != "npm" {
		t.Errorf("header %+v", got)
	}
	if v := got.Versions["8.1.4"]; !v.Served || v.Published == "" || v.Shasum == "" || !strings.HasPrefix(v.Integrity, "sha512-") || v.Dependencies["@hapi/wreck"] != "^18.1.2" {
		t.Errorf("8.1.4 verdict: %+v", v)
	}
	if v := got.Versions["8.1.6"]; v.Served || !strings.Contains(v.Reason, "release-age hold until ") {
		t.Errorf("8.1.6 verdict: %+v", v)
	}
	if v := got.Versions["8.0.0"]; v.Served || !strings.Contains(v.Reason, "MAL-2026-0001") {
		t.Errorf("8.0.0 verdict: %+v", v)
	}
	if v := got.Versions["8.1.5"]; !v.Served || !strings.Contains(v.Reason, "GHSA-test-1234") {
		t.Errorf("8.1.5 fix release verdict: %+v", v)
	}
	if v := got.Versions["8.1.7"]; !v.Served || !strings.Contains(v.Reason, "hold exception") {
		t.Errorf("8.1.7 exception verdict: %+v", v)
	}
}

type mockClampGitHub struct {
	mu                  sync.Mutex
	key                 *rsa.PublicKey
	askedPermissions    string
	repos               []map[string]any
	prs                 map[string][]pullRequest
	prFiles             map[string][]pullFile
	prCommits           map[string][]pullCommit
	mergeable           map[string]*bool
	files               map[string]string
	commits             map[string]string
	trees               map[string]map[string]string
	blobs               map[string]string
	comments            map[string][]issueComment
	compare             map[string][2]string
	events              map[string][]issueEvent
	refUpdates          []mockRefUpdate
	rejectNextRef422    bool
	headMovedTo         string
	failNextPRs500      bool
	seq                 int
	branches            map[string]string
	parents             map[string][]string
	createdPRs          []map[string]string
	truncateTrees       bool
	treesWithoutEntries bool
}

type mockRefUpdate struct {
	Repo    string
	Ref     string
	SHA     string
	Force   bool
	Parent  string
	Parents []string
	Files   map[string]string
	Msg     string
}

func newMockClampGitHub(t *testing.T, key *rsa.PublicKey) (*mockClampGitHub, *httptest.Server) {
	t.Helper()
	m := &mockClampGitHub{
		key:       key,
		prs:       map[string][]pullRequest{},
		prFiles:   map[string][]pullFile{},
		prCommits: map[string][]pullCommit{},
		mergeable: map[string]*bool{},
		files:     map[string]string{},
		commits:   map[string]string{},
		trees:     map[string]map[string]string{},
		blobs:     map[string]string{},
		comments:  map[string][]issueComment{},
		compare:   map[string][2]string{},
		events:    map[string][]issueEvent{},
		branches:  map[string]string{},
		parents:   map[string][]string{},
	}
	ghVerifier := &fakeGitHub{t: t, key: key}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m.mu.Lock()
		defer m.mu.Unlock()

		if r.Method == http.MethodPost && r.URL.Path == "/app/installations/77/access_tokens" {
			if err := ghVerifier.verifyJWT(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")); err != "" {
				http.Error(w, err, http.StatusUnauthorized)
				return
			}
			b, _ := io.ReadAll(r.Body)
			m.askedPermissions = string(b)
			w.WriteHeader(http.StatusCreated)
			w.Write([]byte(`{"token":"clamp-token"}`))
			return
		}
		if r.Header.Get("Authorization") != "token clamp-token" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if r.URL.Path == "/installation/repositories" {
			json.NewEncoder(w).Encode(map[string]any{"total_count": len(m.repos), "repositories": m.repos})
			return
		}
		if !strings.HasPrefix(r.URL.Path, "/repos/") {
			http.NotFound(w, r)
			return
		}
		rest := strings.TrimPrefix(r.URL.Path, "/repos/")
		parts := strings.SplitN(rest, "/", 3)
		if len(parts) < 3 {
			http.NotFound(w, r)
			return
		}
		repoName := parts[0] + "/" + parts[1]
		sub := parts[2]

		switch {
		case r.Method == http.MethodGet && sub == "pulls":
			if m.failNextPRs500 {
				m.failNextPRs500 = false
				http.Error(w, `{"message":"github outage"}`, http.StatusInternalServerError)
				return
			}
			json.NewEncoder(w).Encode(m.prs[repoName])
		case r.Method == http.MethodGet && strings.HasPrefix(sub, "pulls/") && strings.HasSuffix(sub, "/commits"):
			num := strings.TrimSuffix(strings.TrimPrefix(sub, "pulls/"), "/commits")
			json.NewEncoder(w).Encode(m.prCommits[repoName+"#"+num])
		case r.Method == http.MethodGet && strings.HasPrefix(sub, "pulls/") && !strings.Contains(strings.TrimPrefix(sub, "pulls/"), "/"):
			num := strings.TrimPrefix(sub, "pulls/")
			for _, pr := range m.prs[repoName] {
				if fmt.Sprintf("%d", pr.Number) == num {
					clean := true
					pr.Mergeable = &clean
					if v, ok := m.mergeable[repoName+"#"+num]; ok {
						pr.Mergeable = v
					}
					if m.headMovedTo != "" {
						pr.Head.SHA = m.headMovedTo
					}
					json.NewEncoder(w).Encode(pr)
					return
				}
			}
			http.NotFound(w, r)
		case r.Method == http.MethodGet && strings.HasPrefix(sub, "pulls/") && strings.HasSuffix(sub, "/files"):
			num := strings.TrimSuffix(strings.TrimPrefix(sub, "pulls/"), "/files")
			json.NewEncoder(w).Encode(m.prFiles[repoName+"#"+num])
		case r.Method == http.MethodGet && strings.HasPrefix(sub, "contents/"):
			filePath, _ := url.PathUnescape(strings.TrimPrefix(sub, "contents/"))
			ref := r.URL.Query().Get("ref")
			content, ok := m.files[repoName+"@"+ref+":"+filePath]
			if !ok {
				http.NotFound(w, r)
				return
			}
			w.Write([]byte(content))
		case r.Method == http.MethodGet && strings.HasPrefix(sub, "compare/"):
			cmp, ok := m.compare[repoName]
			if !ok {
				cmp = [2]string{"base-tip", "merge-base"}
				baseRef, headRef, _ := strings.Cut(strings.TrimPrefix(r.URL.EscapedPath(), "/repos/"+repoName+"/compare/"), "...")
				baseRef, _ = url.PathUnescape(baseRef)
				headRef, _ = url.PathUnescape(headRef)
				if tip, ok := m.branches[repoName+":"+baseRef]; ok {
					cmp = [2]string{tip, "unrelated"}
					head, ok := m.branches[repoName+":"+headRef]
					if !ok {
						head = headRef
					}
					if slices.Contains(m.parents[head], tip) {
						cmp[1] = tip
					}
				}
			}
			json.NewEncoder(w).Encode(map[string]any{"base_commit": map[string]string{"sha": cmp[0]}, "merge_base_commit": map[string]string{"sha": cmp[1]}})
		case r.Method == http.MethodGet && strings.HasPrefix(sub, "issues/") && strings.HasSuffix(sub, "/events"):
			num := strings.TrimSuffix(strings.TrimPrefix(sub, "issues/"), "/events")
			events := m.events[repoName+"#"+num]
			if events == nil {
				events = []issueEvent{}
			}
			json.NewEncoder(w).Encode(events)
		case r.Method == http.MethodGet && strings.HasPrefix(sub, "issues/") && strings.HasSuffix(sub, "/comments"):
			num := strings.TrimSuffix(strings.TrimPrefix(sub, "issues/"), "/comments")
			json.NewEncoder(w).Encode(m.comments[repoName+"#"+num])
		case r.Method == http.MethodPost && strings.HasPrefix(sub, "issues/") && strings.HasSuffix(sub, "/comments"):
			num := strings.TrimSuffix(strings.TrimPrefix(sub, "issues/"), "/comments")
			var req struct{ Body string }
			json.NewDecoder(r.Body).Decode(&req)
			m.seq++
			c := issueComment{ID: int64(100 + m.seq), Body: req.Body}
			m.comments[repoName+"#"+num] = append(m.comments[repoName+"#"+num], c)
			w.WriteHeader(http.StatusCreated)
			json.NewEncoder(w).Encode(c)
		case r.Method == http.MethodPatch && strings.HasPrefix(sub, "issues/comments/"):
			idStr := strings.TrimPrefix(sub, "issues/comments/")
			var req struct{ Body string }
			json.NewDecoder(r.Body).Decode(&req)
			for key, cs := range m.comments {
				for i := range cs {
					if fmt.Sprintf("%d", cs[i].ID) == idStr {
						cs[i].Body = req.Body
						m.comments[key] = cs
						json.NewEncoder(w).Encode(cs[i])
						return
					}
				}
			}
			http.NotFound(w, r)
		case r.Method == http.MethodGet && strings.HasPrefix(sub, "git/commits/"):
			sha := strings.TrimPrefix(sub, "git/commits/")
			treeSHA := m.commits[sha]
			if treeSHA == "" {
				treeSHA = "tree-" + sha
			}
			json.NewEncoder(w).Encode(map[string]any{"sha": sha, "tree": map[string]string{"sha": treeSHA}})
		case r.Method == http.MethodPost && sub == "git/blobs":
			var req struct{ Content string }
			json.NewDecoder(r.Body).Decode(&req)
			m.seq++
			sha := fmt.Sprintf("blob-%d", m.seq)
			m.blobs[sha] = req.Content
			w.WriteHeader(http.StatusCreated)
			json.NewEncoder(w).Encode(map[string]string{"sha": sha})
		case r.Method == http.MethodPost && sub == "git/trees":
			var req struct {
				BaseTree string `json:"base_tree"`
				Tree     []struct {
					Path string `json:"path"`
					SHA  string `json:"sha"`
				} `json:"tree"`
			}
			json.NewDecoder(r.Body).Decode(&req)
			m.seq++
			sha := fmt.Sprintf("tree-%d", m.seq)
			files := map[string]string{}
			for _, e := range req.Tree {
				files[e.Path] = m.blobs[e.SHA]
			}
			m.trees[sha] = files
			w.WriteHeader(http.StatusCreated)
			json.NewEncoder(w).Encode(map[string]string{"sha": sha})
		case r.Method == http.MethodPost && sub == "git/commits":
			var req struct {
				Message string   `json:"message"`
				Tree    string   `json:"tree"`
				Parents []string `json:"parents"`
			}
			json.NewDecoder(r.Body).Decode(&req)
			m.seq++
			sha := fmt.Sprintf("commit-%d", m.seq)
			m.commits[sha] = req.Tree
			m.parents[sha] = req.Parents
			parent, treeFrom := "", ""
			if len(req.Parents) > 0 {
				parent = req.Parents[0]
				treeFrom = req.Parents[len(req.Parents)-1]
			}
			for k, v := range m.files {
				if strings.HasPrefix(k, repoName+"@"+treeFrom+":") {
					p := strings.TrimPrefix(k, repoName+"@"+treeFrom+":")
					m.files[repoName+"@"+sha+":"+p] = v
				}
			}
			for p, content := range m.trees[req.Tree] {
				m.files[repoName+"@"+sha+":"+p] = content
			}
			m.refUpdates = append(m.refUpdates, mockRefUpdate{
				Repo:    repoName,
				SHA:     sha,
				Parent:  parent,
				Parents: req.Parents,
				Files:   m.trees[req.Tree],
				Msg:     req.Message,
			})
			w.WriteHeader(http.StatusCreated)
			json.NewEncoder(w).Encode(map[string]string{"sha": sha})
		case r.Method == http.MethodGet && strings.HasPrefix(sub, "git/ref/heads/"):
			ref, _ := url.PathUnescape(strings.TrimPrefix(sub, "git/ref/heads/"))
			sha, ok := m.branches[repoName+":"+ref]
			if !ok {
				http.NotFound(w, r)
				return
			}
			json.NewEncoder(w).Encode(map[string]any{"ref": "refs/heads/" + ref, "object": map[string]string{"sha": sha}})
		case r.Method == http.MethodGet && strings.HasPrefix(sub, "git/trees/"):
			sha := strings.TrimPrefix(sub, "git/trees/")
			if m.treesWithoutEntries {
				json.NewEncoder(w).Encode(map[string]any{"sha": sha})
				return
			}
			tree := []map[string]string{}
			for k := range m.files {
				if p, ok := strings.CutPrefix(k, repoName+"@"+sha+":"); ok {
					tree = append(tree, map[string]string{"path": p, "type": "blob"})
				}
			}
			json.NewEncoder(w).Encode(map[string]any{"sha": sha, "tree": tree, "truncated": m.truncateTrees})
		case r.Method == http.MethodPost && sub == "git/refs":
			var req struct {
				Ref string `json:"ref"`
				SHA string `json:"sha"`
			}
			json.NewDecoder(r.Body).Decode(&req)
			ref := strings.TrimPrefix(req.Ref, "refs/heads/")
			if _, ok := m.branches[repoName+":"+ref]; ok {
				http.Error(w, `{"message":"Reference already exists"}`, http.StatusUnprocessableEntity)
				return
			}
			m.branches[repoName+":"+ref] = req.SHA
			for i := range m.refUpdates {
				if m.refUpdates[i].SHA == req.SHA {
					m.refUpdates[i].Ref = ref
				}
			}
			w.WriteHeader(http.StatusCreated)
			json.NewEncoder(w).Encode(map[string]any{"ref": req.Ref, "object": map[string]string{"sha": req.SHA}})
		case r.Method == http.MethodPost && sub == "pulls":
			var req map[string]string
			json.NewDecoder(r.Body).Decode(&req)
			m.createdPRs = append(m.createdPRs, req)
			pr := makePR(900+len(m.createdPRs), "via-maris-clamp[bot]", repoName, repoName, req["head"], m.branches[repoName+":"+req["head"]], m.branches[repoName+":"+req["base"]])
			pr.Base.Ref = req["base"]
			m.prs[repoName] = append(m.prs[repoName], pr)
			w.WriteHeader(http.StatusCreated)
			json.NewEncoder(w).Encode(pr)
		case r.Method == http.MethodPatch && strings.HasPrefix(sub, "git/refs/heads/"):
			if m.rejectNextRef422 {
				m.rejectNextRef422 = false
				http.Error(w, "Update is not a fast forward", http.StatusUnprocessableEntity)
				return
			}
			ref, _ := url.PathUnescape(strings.TrimPrefix(sub, "git/refs/heads/"))
			var req struct {
				SHA   string `json:"sha"`
				Force bool   `json:"force"`
			}
			json.NewDecoder(r.Body).Decode(&req)
			matched := false
			for i := range m.refUpdates {
				if m.refUpdates[i].SHA == req.SHA {
					m.refUpdates[i].Ref = ref
					m.refUpdates[i].Force = req.Force
					matched = true
				}
			}
			if !matched {
				m.refUpdates = append(m.refUpdates, mockRefUpdate{Repo: repoName, Ref: ref, SHA: req.SHA, Force: req.Force})
			}
			if _, ok := m.branches[repoName+":"+ref]; ok {
				m.branches[repoName+":"+ref] = req.SHA
			}
			for i := range m.prs[repoName] {
				if m.prs[repoName][i].Head.Ref == ref {
					m.prs[repoName][i].Head.SHA = req.SHA
				}
			}
			json.NewEncoder(w).Encode(map[string]any{"ref": "refs/heads/" + ref, "object": map[string]string{"sha": req.SHA}})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return m, srv
}

func makePR(num int, author, headRepo, baseRepo, headRef, headSHA, baseSHA string) pullRequest {
	var pr pullRequest
	pr.Number = num
	pr.User.Login = author
	pr.UpdatedAt = time.Now()
	pr.Head.Ref = headRef
	pr.Head.SHA = headSHA
	pr.Head.Repo = &struct {
		FullName string `json:"full_name"`
	}{FullName: headRepo}
	pr.Base.Ref = "main"
	pr.Base.SHA = baseSHA
	pr.Base.Repo = &struct {
		FullName string `json:"full_name"`
	}{FullName: baseRepo}
	return pr
}

type clampTestEnv struct {
	t     *testing.T
	reg   *richFakeNPM
	gw    *testEnv
	gh    *mockClampGitHub
	run   *clampRun
	ghSrv *httptest.Server
	cfg   *DependabotClampConfig
}

func newClampTestEnv(t *testing.T, maxWrites int) *clampTestEnv {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("CLAMP_APP_ID", "1234")
	t.Setenv("CLAMP_INSTALLATION_ID", "77")
	t.Setenv("CLAMP_APP_KEY", string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})))

	reg := newRichFakeNPM(t)
	gw := newTestEnv(t, Upstream{Name: "npm", Ecosystem: "npm", URL: reg.srv.URL, Hold: Duration{30 * day}, Advisories: "malicious"})
	gw.loadAdvisories()
	gh, ghSrv := newMockClampGitHub(t, &key.PublicKey)

	cfg := &DependabotClampConfig{
		Gateway:          gw.srv.URL,
		Upstream:         "npm",
		MaxWritesPerPass: maxWrites,
	}
	cfg.GitHub.API = ghSrv.URL
	cfg.GitHub.Owner = "mvdatacenter"
	cfg.GitHub.AppIDEnv = "CLAMP_APP_ID"
	cfg.GitHub.InstallationIDEnv = "CLAMP_INSTALLATION_ID"
	cfg.GitHub.PrivateKeyEnv = "CLAMP_APP_KEY"
	if err := cfg.validate(); err != nil {
		t.Fatal(err)
	}
	run, err := newClampRun(cfg, http.DefaultClient)
	if err != nil {
		t.Fatal(err)
	}
	return &clampTestEnv{t: t, reg: reg, gw: gw, gh: gh, run: run, ghSrv: ghSrv, cfg: cfg}
}

func fetchYarnLockTarballs(t *testing.T, gw *testEnv, lockText string) map[string]int {
	t.Helper()
	_, entries, err := parseYarnLock(lockText)
	if err != nil {
		t.Fatal(err)
	}
	statuses := map[string]int{}
	for _, e := range entries {
		pkg, _, _, _ := parseNPMSelector(e.selectors[0])
		u, err := url.Parse(e.resolved)
		if err != nil {
			t.Fatalf("bad resolved URL %q: %v", e.resolved, err)
		}
		tbFile := path.Base(u.Path)
		status, body := gw.get("/npm/" + pkg + "/-/" + tbFile)
		statuses[pkg+"@"+e.version] = status
		if status == http.StatusOK {
			s512 := sha512.Sum512([]byte(body))
			wantInteg := "sha512-" + base64.StdEncoding.EncodeToString(s512[:])
			if e.integrity != "" && e.integrity != wantInteg {
				t.Errorf("%s@%s integrity mismatch: lock=%s actual=%s", pkg, e.version, e.integrity, wantInteg)
			}
		}
	}
	return statuses
}

func TestClampDependabotYarnLockEndToEnd(t *testing.T) {
	env := newClampTestEnv(t, 20)

	hapiOld := env.reg.add(t, "@hapi/hapi", "21.4.10", 60*day, map[string]string{"@hapi/subtext": "^8.1.4"})
	hapiNew := env.reg.add(t, "@hapi/hapi", "21.4.11", 35*day, map[string]string{"@hapi/subtext": "^8.1.4", "@hapi/wreck": "^18.1.2"})
	subOld := env.reg.add(t, "@hapi/subtext", "8.1.4", 50*day, nil)
	subHeld := env.reg.add(t, "@hapi/subtext", "8.1.6", 1*day, map[string]string{"brand-new-dep": "^1.0.0"})
	orphan := env.reg.add(t, "brand-new-dep", "1.0.0", 40*day, nil)
	env.reg.add(t, "@hapi/wreck", "18.1.2", 45*day, nil)
	wreckHeld := env.reg.add(t, "@hapi/wreck", "18.1.3", 2*day, nil)

	pkgJSON := `{"name":"proxy","version":"1.0.0","dependencies":{"@hapi/hapi":"^21.4.11"}}` + "\n"
	baseLock := fmt.Sprintf(`# yarn lockfile v1

"@hapi/hapi@^21.4.10":
  version "21.4.10"
  resolved "https://registry.yarnpkg.com/@hapi/hapi/-/hapi-21.4.10.tgz#%s"
  integrity %s
  dependencies:
    "@hapi/subtext" "^8.1.4"

"@hapi/subtext@^8.1.4":
  version "8.1.4"
  resolved "https://registry.yarnpkg.com/@hapi/subtext/-/subtext-8.1.4.tgz#%s"
  integrity %s
`, hapiOld.shasum, hapiOld.integrity, subOld.shasum, subOld.integrity)

	headLock := fmt.Sprintf(`# yarn lockfile v1

"@hapi/hapi@^21.4.11":
  version "21.4.11"
  resolved "https://registry.yarnpkg.com/@hapi/hapi/-/hapi-21.4.11.tgz#%s"
  integrity %s
  dependencies:
    "@hapi/subtext" "^8.1.4"
    "@hapi/wreck" "^18.1.2"

"@hapi/subtext@^8.1.4":
  version "8.1.6"
  resolved "https://registry.yarnpkg.com/@hapi/subtext/-/subtext-8.1.6.tgz#%s"
  integrity %s
  dependencies:
    brand-new-dep "^1.0.0"

"@hapi/wreck@^18.1.2":
  version "18.1.3"
  resolved "https://registry.yarnpkg.com/@hapi/wreck/-/wreck-18.1.3.tgz#%s"
  integrity %s

brand-new-dep@^1.0.0:
  version "1.0.0"
  resolved "https://registry.yarnpkg.com/brand-new-dep/-/brand-new-dep-1.0.0.tgz#%s"
  integrity %s
`, hapiNew.shasum, hapiNew.integrity, subHeld.shasum, subHeld.integrity, wreckHeld.shasum, wreckHeld.integrity, orphan.shasum, orphan.integrity)

	before := fetchYarnLockTarballs(t, env.gw, headLock)
	if before["@hapi/subtext@8.1.6"] != http.StatusForbidden || before["@hapi/wreck@18.1.3"] != http.StatusForbidden {
		t.Fatalf("unclamped tarballs %v, want 403 on held transitives", before)
	}

	env.gh.repos = []map[string]any{repo("mvdatacenter/app", false)}
	env.gh.prs["mvdatacenter/app"] = []pullRequest{
		makePR(42, "dependabot[bot]", "mvdatacenter/app", "mvdatacenter/app", "dependabot/npm_and_yarn/services/proxy/hapi-21.4.11", "head-sha-1", "base-sha-1"),
	}
	env.gh.prFiles["mvdatacenter/app#42"] = []pullFile{
		{Filename: "services/proxy/package.json", Status: "modified"},
		{Filename: "services/proxy/yarn.lock", Status: "modified"},
	}
	env.gh.files["mvdatacenter/app@head-sha-1:services/proxy/package.json"] = pkgJSON
	env.gh.files["mvdatacenter/app@head-sha-1:services/proxy/yarn.lock"] = headLock
	env.gh.files["mvdatacenter/app@base-sha-1:services/proxy/yarn.lock"] = baseLock

	if err := env.run.run(context.Background()); err != nil {
		t.Fatal(err)
	}

	wantContains(t, env.gh.askedPermissions, `"contents":"write"`, `"pull_requests":"write"`)
	if len(env.gh.refUpdates) != 1 {
		t.Fatalf("refUpdates = %d, want 1", len(env.gh.refUpdates))
	}
	upd := env.gh.refUpdates[0]
	if upd.Force {
		t.Error("ref update used force=true, want force=false")
	}
	if upd.Parent != "head-sha-1" {
		t.Errorf("commit parent = %q, want head-sha-1", upd.Parent)
	}
	if !strings.Contains(upd.Msg, "[dependabot skip]") {
		t.Errorf("commit message %q missing [dependabot skip] marker", upd.Msg)
	}
	if len(upd.Files) != 1 {
		t.Fatalf("committed files = %v, want only yarn.lock (package.json untouched)", upd.Files)
	}
	clampedLock := upd.Files["services/proxy/yarn.lock"]
	if clampedLock == "" {
		t.Fatal("clamped yarn.lock missing from commit")
	}
	if strings.Contains(clampedLock, "brand-new-dep") {
		t.Errorf("orphan brand-new-dep was not pruned:\n%s", clampedLock)
	}
	if !strings.Contains(clampedLock, "https://registry.yarnpkg.com/@hapi/wreck/-/wreck-18.1.2.tgz") {
		t.Errorf("public registry host not preserved for fallback version:\n%s", clampedLock)
	}

	after := fetchYarnLockTarballs(t, env.gw, clampedLock)
	for _, want := range []string{"@hapi/hapi@21.4.11", "@hapi/subtext@8.1.4", "@hapi/wreck@18.1.2"} {
		if after[want] != http.StatusOK {
			t.Errorf("clamped tarball %s status = %d, want 200 (all: %v)", want, after[want], after)
		}
	}
	if len(after) != 3 {
		t.Errorf("clamped lockfile has %d entries %v, want 3", len(after), after)
	}

	if err := env.run.run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(env.gh.refUpdates) != 1 || len(env.gh.comments["mvdatacenter/app#42"]) != 0 {
		t.Errorf("second pass was not idempotent: refUpdates=%d comments=%d", len(env.gh.refUpdates), len(env.gh.comments["mvdatacenter/app#42"]))
	}
}

func TestClampDependabotPackageLockV3AndV2EndToEnd(t *testing.T) {
	for _, lockfileVersion := range []int{3, 2} {
		t.Run(fmt.Sprintf("v%d", lockfileVersion), func(t *testing.T) {
			env := newClampTestEnv(t, 20)
			hapiOld := env.reg.add(t, "@hapi/hapi", "21.4.10", 60*day, map[string]string{"@hapi/subtext": "^8.1.4"})
			hapiNew := env.reg.add(t, "@hapi/hapi", "21.4.11", 35*day, map[string]string{"@hapi/subtext": "^8.1.4"})
			subOld := env.reg.add(t, "@hapi/subtext", "8.1.4", 50*day, nil)
			subHeld := env.reg.add(t, "@hapi/subtext", "8.1.6", 1*day, map[string]string{"orphan-pkg": "^1.0.0"})
			orphan := env.reg.add(t, "orphan-pkg", "1.0.0", 40*day, nil)

			pkgJSON := `{"name":"app","version":"1.0.0","dependencies":{"@hapi/hapi":"^21.4.11"}}` + "\n"
			baseObj := map[string]any{
				"name":            "app",
				"version":         "1.0.0",
				"lockfileVersion": lockfileVersion,
				"packages": map[string]any{
					"": map[string]any{"name": "app", "version": "1.0.0", "dependencies": map[string]string{"@hapi/hapi": "^21.4.10"}},
					"node_modules/@hapi/hapi": map[string]any{
						"version": "21.4.10", "resolved": "https://registry.npmjs.org/@hapi/hapi/-/hapi-21.4.10.tgz", "integrity": hapiOld.integrity,
						"dependencies": map[string]string{"@hapi/subtext": "^8.1.4"},
					},
					"node_modules/@hapi/subtext": map[string]any{
						"version": "8.1.4", "resolved": "https://registry.npmjs.org/@hapi/subtext/-/subtext-8.1.4.tgz", "integrity": subOld.integrity,
					},
				},
			}
			headObj := map[string]any{
				"name":            "app",
				"version":         "1.0.0",
				"lockfileVersion": lockfileVersion,
				"packages": map[string]any{
					"": map[string]any{"name": "app", "version": "1.0.0", "dependencies": map[string]string{"@hapi/hapi": "^21.4.11"}},
					"node_modules/@hapi/hapi": map[string]any{
						"version": "21.4.11", "resolved": "https://registry.npmjs.org/@hapi/hapi/-/hapi-21.4.11.tgz", "integrity": hapiNew.integrity,
						"dependencies": map[string]string{"@hapi/subtext": "^8.1.4"},
					},
					"node_modules/@hapi/subtext": map[string]any{
						"version": "8.1.6", "resolved": "https://registry.npmjs.org/@hapi/subtext/-/subtext-8.1.6.tgz", "integrity": subHeld.integrity,
						"dependencies": map[string]string{"orphan-pkg": "^1.0.0"},
					},
					"node_modules/orphan-pkg": map[string]any{
						"version": "1.0.0", "resolved": "https://registry.npmjs.org/orphan-pkg/-/orphan-pkg-1.0.0.tgz", "integrity": orphan.integrity,
					},
				},
			}
			if lockfileVersion == 2 {
				headObj["dependencies"] = map[string]any{
					"@hapi/hapi":    map[string]any{"version": "21.4.11", "resolved": "https://registry.npmjs.org/@hapi/hapi/-/hapi-21.4.11.tgz", "integrity": hapiNew.integrity},
					"@hapi/subtext": map[string]any{"version": "8.1.6", "resolved": "https://registry.npmjs.org/@hapi/subtext/-/subtext-8.1.6.tgz", "integrity": subHeld.integrity},
					"orphan-pkg":    map[string]any{"version": "1.0.0", "resolved": "https://registry.npmjs.org/orphan-pkg/-/orphan-pkg-1.0.0.tgz", "integrity": orphan.integrity},
				}
			}
			baseLock, _ := marshalJSONNoEscape(baseObj)
			headLock, _ := marshalJSONNoEscape(headObj)

			if st, _ := env.gw.get("/npm/@hapi/subtext/-/subtext-8.1.6.tgz"); st != http.StatusForbidden {
				t.Fatalf("unclamped subtext@8.1.6 status = %d, want 403", st)
			}

			env.gh.repos = []map[string]any{repo("mvdatacenter/app", false)}
			env.gh.prs["mvdatacenter/app"] = []pullRequest{
				makePR(12, "dependabot[bot]", "mvdatacenter/app", "mvdatacenter/app", "dependabot/npm_and_yarn/hapi-21.4.11", "head-1", "base-1"),
			}
			env.gh.prFiles["mvdatacenter/app#12"] = []pullFile{
				{Filename: "package.json", Status: "modified"},
				{Filename: "package-lock.json", Status: "modified"},
			}
			env.gh.files["mvdatacenter/app@head-1:package.json"] = pkgJSON
			env.gh.files["mvdatacenter/app@head-1:package-lock.json"] = headLock
			env.gh.files["mvdatacenter/app@base-1:package-lock.json"] = baseLock

			if err := env.run.run(context.Background()); err != nil {
				t.Fatal(err)
			}
			if len(env.gh.refUpdates) != 1 || env.gh.refUpdates[0].Force {
				t.Fatalf("refUpdates = %+v", env.gh.refUpdates)
			}
			clampedText := env.gh.refUpdates[0].Files["package-lock.json"]
			var clamped map[string]any
			if err := json.Unmarshal([]byte(clampedText), &clamped); err != nil {
				t.Fatal(err)
			}
			pkgs := clamped["packages"].(map[string]any)
			if _, exists := pkgs["node_modules/orphan-pkg"]; exists {
				t.Error("orphan-pkg was not pruned from packages")
			}
			subMeta := pkgs["node_modules/@hapi/subtext"].(map[string]any)
			if subMeta["version"] != "8.1.4" || subMeta["resolved"] != "https://registry.npmjs.org/@hapi/subtext/-/subtext-8.1.4.tgz" {
				t.Errorf("clamped subtext = %+v", subMeta)
			}
			if lockfileVersion == 2 {
				legacy := clamped["dependencies"].(map[string]any)
				if _, exists := legacy["orphan-pkg"]; exists {
					t.Error("orphan-pkg was not pruned from v2 legacy dependencies")
				}
				if legacy["@hapi/subtext"].(map[string]any)["version"] != "8.1.4" {
					t.Errorf("v2 legacy subtext = %+v", legacy["@hapi/subtext"])
				}
			}
			for p, raw := range pkgs {
				if p == "" {
					continue
				}
				m := raw.(map[string]any)
				_, realName := pkgNameForLockPath(p, m)
				u, _ := url.Parse(m["resolved"].(string))
				if st, _ := env.gw.get("/npm/" + realName + "/-/" + path.Base(u.Path)); st != http.StatusOK {
					t.Errorf("clamped tarball %s@%s status = %d, want 200", realName, m["version"], st)
				}
			}
			if err := env.run.run(context.Background()); err != nil {
				t.Fatal(err)
			}
			if len(env.gh.refUpdates) != 1 {
				t.Errorf("second pass wrote again: %d", len(env.gh.refUpdates))
			}
		})
	}
}

func TestClampDependabotFrozenInstallWithNPMCI(t *testing.T) {
	npmBin, err := exec.LookPath("npm")
	if err != nil {
		t.Skip("npm is not installed on PATH")
	}
	env := newClampTestEnv(t, 20)
	hapiOld := env.reg.add(t, "@hapi/hapi", "21.4.10", 60*day, map[string]string{"@hapi/subtext": "^8.1.4"})
	hapiNew := env.reg.add(t, "@hapi/hapi", "21.4.11", 35*day, map[string]string{"@hapi/subtext": "^8.1.4"})
	subOld := env.reg.add(t, "@hapi/subtext", "8.1.4", 50*day, nil)
	subHeld := env.reg.add(t, "@hapi/subtext", "8.1.6", 1*day, nil)

	regBase := env.gw.srv.URL + "/npm"
	pkgJSON := `{"name":"frozen-check","version":"1.0.0","dependencies":{"@hapi/hapi":"^21.4.11"}}` + "\n"
	baseLock, _ := marshalJSONNoEscape(map[string]any{
		"name": "frozen-check", "version": "1.0.0", "lockfileVersion": 3, "requires": true,
		"packages": map[string]any{
			"": map[string]any{"name": "frozen-check", "version": "1.0.0", "dependencies": map[string]string{"@hapi/hapi": "^21.4.10"}},
			"node_modules/@hapi/hapi": map[string]any{
				"version": "21.4.10", "resolved": regBase + "/@hapi/hapi/-/hapi-21.4.10.tgz", "integrity": hapiOld.integrity,
				"dependencies": map[string]string{"@hapi/subtext": "^8.1.4"},
			},
			"node_modules/@hapi/subtext": map[string]any{
				"version": "8.1.4", "resolved": regBase + "/@hapi/subtext/-/subtext-8.1.4.tgz", "integrity": subOld.integrity,
			},
		},
	})
	headLock, _ := marshalJSONNoEscape(map[string]any{
		"name": "frozen-check", "version": "1.0.0", "lockfileVersion": 3, "requires": true,
		"packages": map[string]any{
			"": map[string]any{"name": "frozen-check", "version": "1.0.0", "dependencies": map[string]string{"@hapi/hapi": "^21.4.11"}},
			"node_modules/@hapi/hapi": map[string]any{
				"version": "21.4.11", "resolved": regBase + "/@hapi/hapi/-/hapi-21.4.11.tgz", "integrity": hapiNew.integrity,
				"dependencies": map[string]string{"@hapi/subtext": "^8.1.4"},
			},
			"node_modules/@hapi/subtext": map[string]any{
				"version": "8.1.6", "resolved": regBase + "/@hapi/subtext/-/subtext-8.1.6.tgz", "integrity": subHeld.integrity,
			},
		},
	})

	runNPMCI := func(lockText string) ([]byte, error) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "package.json"), []byte(pkgJSON), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "package-lock.json"), []byte(lockText), 0o600); err != nil {
			t.Fatal(err)
		}
		cacheDir := filepath.Join(dir, "cache")
		cmd := exec.Command(npmBin, "ci", "--ignore-scripts", "--no-audit", "--no-fund", "--offline=false", "--prefer-online")
		cmd.Dir = dir
		cmd.Env = append(os.Environ(),
			"npm_config_registry="+regBase+"/",
			"npm_config_cache="+cacheDir,
			"npm_config_proxy=",
			"npm_config_https_proxy=",
			"HTTP_PROXY=",
			"HTTPS_PROXY=",
			"http_proxy=",
			"https_proxy=",
		)
		return cmd.CombinedOutput()
	}

	outBefore, errBefore := runNPMCI(headLock)
	if errBefore == nil {
		t.Fatalf("expected unclamped npm ci to fail with 403, got success:\n%s", outBefore)
	}
	wantContains(t, string(outBefore), "403")

	clampedLock, changed, clamped, blocking, err := clampPackageLock(context.Background(), env.run.verdicts, pkgJSON, baseLock, headLock)
	if err != nil || !changed || len(blocking) > 0 || len(clamped) != 1 {
		t.Fatalf("clampPackageLock: changed=%v clamped=%v blocking=%v err=%v", changed, clamped, blocking, err)
	}
	outAfter, errAfter := runNPMCI(clampedLock)
	if errAfter != nil {
		t.Fatalf("clamped npm ci failed: %v\n%s", errAfter, outAfter)
	}
}

func TestClampDependabotFrozenInstallWithYarn(t *testing.T) {
	yarnBin := os.Getenv("VIA_MARIS_YARN_BIN")
	if yarnBin == "" {
		var err error
		yarnBin, err = exec.LookPath("yarn")
		if err != nil {
			t.Skip("yarn is not installed on PATH (set VIA_MARIS_YARN_BIN to run)")
		}
	}
	env := newClampTestEnv(t, 20)
	hapiOld := env.reg.add(t, "@hapi/hapi", "21.4.10", 60*day, map[string]string{"@hapi/subtext": "^8.1.4"})
	hapiNew := env.reg.add(t, "@hapi/hapi", "21.4.11", 35*day, map[string]string{"@hapi/subtext": "^8.1.4"})
	subOld := env.reg.add(t, "@hapi/subtext", "8.1.4", 50*day, nil)
	subHeld := env.reg.add(t, "@hapi/subtext", "8.1.6", 1*day, nil)

	regBase := env.gw.srv.URL + "/npm"
	pkgJSON := `{"name":"frozen-yarn","version":"1.0.0","dependencies":{"@hapi/hapi":"^21.4.11"}}` + "\n"
	baseLock := fmt.Sprintf(`# yarn lockfile v1

"@hapi/hapi@^21.4.10":
  version "21.4.10"
  resolved "%s/@hapi/hapi/-/hapi-21.4.10.tgz#%s"
  integrity %s
  dependencies:
    "@hapi/subtext" "^8.1.4"

"@hapi/subtext@^8.1.4":
  version "8.1.4"
  resolved "%s/@hapi/subtext/-/subtext-8.1.4.tgz#%s"
  integrity %s
`, regBase, hapiOld.shasum, hapiOld.integrity, regBase, subOld.shasum, subOld.integrity)
	headLock := fmt.Sprintf(`# yarn lockfile v1

"@hapi/hapi@^21.4.11":
  version "21.4.11"
  resolved "%s/@hapi/hapi/-/hapi-21.4.11.tgz#%s"
  integrity %s
  dependencies:
    "@hapi/subtext" "^8.1.4"

"@hapi/subtext@^8.1.4":
  version "8.1.6"
  resolved "%s/@hapi/subtext/-/subtext-8.1.6.tgz#%s"
  integrity %s
`, regBase, hapiNew.shasum, hapiNew.integrity, regBase, subHeld.shasum, subHeld.integrity)

	runYarn := func(lockText string) ([]byte, error) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "package.json"), []byte(pkgJSON), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "yarn.lock"), []byte(lockText), 0o600); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(yarnBin, "install", "--frozen-lockfile", "--ignore-scripts", "--ignore-engines", "--cache-folder", filepath.Join(dir, "cache"))
		cmd.Dir = dir
		cmd.Env = append(os.Environ(),
			"HTTP_PROXY=",
			"HTTPS_PROXY=",
			"http_proxy=",
			"https_proxy=",
		)
		return cmd.CombinedOutput()
	}

	outBefore, errBefore := runYarn(headLock)
	if errBefore == nil {
		t.Fatalf("expected unclamped yarn install --frozen-lockfile to fail with 403, got success:\n%s", outBefore)
	}
	wantContains(t, string(outBefore), "403")

	clampedLock, changed, clamped, blocking, err := clampYarnLock(context.Background(), env.run.verdicts, pkgJSON, baseLock, headLock)
	if err != nil || !changed || len(blocking) > 0 || len(clamped) != 1 {
		t.Fatalf("clampYarnLock: changed=%v clamped=%v blocking=%v err=%v", changed, clamped, blocking, err)
	}
	outAfter, errAfter := runYarn(clampedLock)
	if errAfter != nil {
		t.Fatalf("clamped yarn install --frozen-lockfile failed: %v\n%s", errAfter, outAfter)
	}
}

func TestClampDependabotUnclampableAndDirectDepComments(t *testing.T) {
	env := newClampTestEnv(t, 20)
	hapiStrict := env.reg.add(t, "@hapi/hapi", "21.5.0", 35*day, map[string]string{"@hapi/subtext": "^8.1.6"})
	hapiHeld := env.reg.add(t, "@hapi/hapi", "21.5.1", 1*day, nil)
	subHeld := env.reg.add(t, "@hapi/subtext", "8.1.6", 1*day, nil)
	env.reg.add(t, "@hapi/subtext", "8.1.4", 50*day, nil)

	env.gh.repos = []map[string]any{repo("mvdatacenter/app", false)}
	env.gh.prs["mvdatacenter/app"] = []pullRequest{
		makePR(1, "dependabot[bot]", "mvdatacenter/app", "mvdatacenter/app", "dependabot/npm_and_yarn/hapi-21.5.0", "sha-unclamp-1", "base-1"),
		makePR(2, "dependabot[bot]", "mvdatacenter/app", "mvdatacenter/app", "dependabot/npm_and_yarn/hapi-21.5.1", "sha-direct-1", "base-1"),
	}
	env.gh.prFiles["mvdatacenter/app#1"] = []pullFile{
		{Filename: "package.json", Status: "modified"},
		{Filename: "yarn.lock", Status: "modified"},
	}
	env.gh.prFiles["mvdatacenter/app#2"] = []pullFile{
		{Filename: "package.json", Status: "modified"},
		{Filename: "yarn.lock", Status: "modified"},
	}
	env.gh.files["mvdatacenter/app@sha-unclamp-1:package.json"] = `{"dependencies":{"@hapi/hapi":"^21.5.0"}}`
	env.gh.files["mvdatacenter/app@sha-unclamp-1:yarn.lock"] = fmt.Sprintf(`# yarn lockfile v1

"@hapi/hapi@^21.5.0":
  version "21.5.0"
  resolved "https://registry.yarnpkg.com/@hapi/hapi/-/hapi-21.5.0.tgz#%s"
  integrity %s
  dependencies:
    "@hapi/subtext" "^8.1.6"

"@hapi/subtext@^8.1.6":
  version "8.1.6"
  resolved "https://registry.yarnpkg.com/@hapi/subtext/-/subtext-8.1.6.tgz#%s"
  integrity %s
`, hapiStrict.shasum, hapiStrict.integrity, subHeld.shasum, subHeld.integrity)

	env.gh.files["mvdatacenter/app@sha-direct-1:package.json"] = `{"dependencies":{"@hapi/hapi":"^21.5.1"}}`
	env.gh.files["mvdatacenter/app@sha-direct-1:yarn.lock"] = fmt.Sprintf(`# yarn lockfile v1

"@hapi/hapi@^21.5.1":
  version "21.5.1"
  resolved "https://registry.yarnpkg.com/@hapi/hapi/-/hapi-21.5.1.tgz#%s"
  integrity %s
`, hapiHeld.shasum, hapiHeld.integrity)

	if err := env.run.run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(env.gh.refUpdates) != 0 {
		t.Fatalf("expected 0 commits for unclampable/direct-held PRs, got %d", len(env.gh.refUpdates))
	}
	c1 := env.gh.comments["mvdatacenter/app#1"]
	if len(c1) != 1 {
		t.Fatalf("PR #1 comments = %d, want 1", len(c1))
	}
	wantContains(t, c1[0].Body, "<!-- via-maris-clamp: head=sha-unclamp-1 -->", "@hapi/subtext@8.1.6", "release-age hold until ")

	c2 := env.gh.comments["mvdatacenter/app#2"]
	if len(c2) != 1 {
		t.Fatalf("PR #2 comments = %d, want 1", len(c2))
	}
	wantContains(t, c2[0].Body, "<!-- via-maris-clamp: head=sha-direct-1 -->", "direct dependency @hapi/hapi@21.5.1", "release-age hold until ")

	if err := env.run.run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(env.gh.comments["mvdatacenter/app#1"]) != 1 || len(env.gh.comments["mvdatacenter/app#2"]) != 1 {
		t.Fatalf("duplicate comments created on second pass")
	}

	env.gh.prs["mvdatacenter/app"][0].Head.SHA = "sha-unclamp-2"
	env.gh.files["mvdatacenter/app@sha-unclamp-2:package.json"] = env.gh.files["mvdatacenter/app@sha-unclamp-1:package.json"]
	env.gh.files["mvdatacenter/app@sha-unclamp-2:yarn.lock"] = env.gh.files["mvdatacenter/app@sha-unclamp-1:yarn.lock"]
	if err := env.run.run(context.Background()); err != nil {
		t.Fatal(err)
	}
	c1 = env.gh.comments["mvdatacenter/app#1"]
	if len(c1) != 1 {
		t.Fatalf("PR #1 after rebase has %d comments, want 1 updated in place", len(c1))
	}
	wantContains(t, c1[0].Body, "<!-- via-maris-clamp: head=sha-unclamp-2 -->")
}

func TestClampDependabotFilteringRefMovedCapAndFailClosed(t *testing.T) {
	env := newClampTestEnv(t, 1)
	hapiNew := env.reg.add(t, "@hapi/hapi", "21.4.11", 35*day, map[string]string{"@hapi/subtext": "^8.1.4"})
	env.reg.add(t, "@hapi/subtext", "8.1.4", 50*day, nil)
	subHeld := env.reg.add(t, "@hapi/subtext", "8.1.6", 1*day, nil)

	pkgJSON := `{"dependencies":{"@hapi/hapi":"^21.4.11"}}`
	heldLock := fmt.Sprintf(`# yarn lockfile v1

"@hapi/hapi@^21.4.11":
  version "21.4.11"
  resolved "https://registry.yarnpkg.com/@hapi/hapi/-/hapi-21.4.11.tgz#%s"
  integrity %s
  dependencies:
    "@hapi/subtext" "^8.1.4"

"@hapi/subtext@^8.1.4":
  version "8.1.6"
  resolved "https://registry.yarnpkg.com/@hapi/subtext/-/subtext-8.1.6.tgz#%s"
  integrity %s
`, hapiNew.shasum, hapiNew.integrity, subHeld.shasum, subHeld.integrity)

	env.gh.repos = []map[string]any{
		repo("mvdatacenter/app", false),
		repo("mvdatacenter/archived", true),
		repo("other-org/app", false),
	}
	env.gh.prs["mvdatacenter/app"] = []pullRequest{
		makePR(10, "alice", "mvdatacenter/app", "mvdatacenter/app", "feat/deps", "s10", "b"),
		makePR(11, "dependabot[bot]", "fork/app", "mvdatacenter/app", "dependabot/hapi", "s11", "b"),
		makePR(12, "dependabot[bot]", "mvdatacenter/app", "mvdatacenter/app", "dependabot/code", "s12", "b"),
		makePR(13, "dependabot[bot]", "mvdatacenter/app", "mvdatacenter/app", "dependabot/pkgonly", "s13", "b"),
		makePR(14, "dependabot[bot]", "mvdatacenter/app", "mvdatacenter/app", "dependabot/race", "s14", "b"),
		makePR(15, "dependabot[bot]", "mvdatacenter/app", "mvdatacenter/app", "dependabot/ok1", "s15", "b"),
		makePR(16, "dependabot[bot]", "mvdatacenter/app", "mvdatacenter/app", "dependabot/ok2", "s16", "b"),
	}
	env.gh.prFiles["mvdatacenter/app#12"] = []pullFile{
		{Filename: "yarn.lock", Status: "modified"},
		{Filename: "src/index.js", Status: "modified"},
	}
	env.gh.prFiles["mvdatacenter/app#13"] = []pullFile{
		{Filename: "package.json", Status: "modified"},
	}
	for _, n := range []int{14, 15, 16} {
		env.gh.prFiles[fmt.Sprintf("mvdatacenter/app#%d", n)] = []pullFile{
			{Filename: "package.json", Status: "modified"},
			{Filename: "yarn.lock", Status: "modified"},
		}
		sha := fmt.Sprintf("s%d", n)
		env.gh.files["mvdatacenter/app@"+sha+":package.json"] = pkgJSON
		env.gh.files["mvdatacenter/app@"+sha+":yarn.lock"] = heldLock
	}

	env.gh.rejectNextRef422 = true
	if err := env.run.run(context.Background()); err != nil {
		t.Fatalf("run with 422 race and write cap failed: %v", err)
	}
	committedRefs := []string{}
	for _, u := range env.gh.refUpdates {
		if u.Ref != "" {
			committedRefs = append(committedRefs, u.Ref)
		}
	}
	if len(committedRefs) != 1 || committedRefs[0] != "dependabot/ok1" {
		t.Fatalf("committed refs = %v, want [dependabot/ok1]", committedRefs)
	}

	unreadyGW := newTestEnv(t, Upstream{Name: "npm", Ecosystem: "npm", URL: env.reg.srv.URL, Hold: Duration{30 * day}, Advisories: "malicious"})
	env.cfg.Gateway = unreadyGW.srv.URL
	failRun, err := newClampRun(env.cfg, http.DefaultClient)
	if err != nil {
		t.Fatal(err)
	}
	if err := failRun.run(context.Background()); err == nil || !strings.Contains(err.Error(), "503") {
		t.Fatalf("expected 503 error on unready gateway, got %v", err)
	}
	if len(env.gh.comments["mvdatacenter/app#16"]) != 0 {
		t.Errorf("unready gateway wrote comments on PR #16")
	}

	env.cfg.Gateway = env.gw.srv.URL
	ghErrRun, err := newClampRun(env.cfg, http.DefaultClient)
	if err != nil {
		t.Fatal(err)
	}
	env.gh.failNextPRs500 = true
	if err := ghErrRun.run(context.Background()); err == nil || !strings.Contains(err.Error(), "500") || !strings.Contains(err.Error(), "github outage") {
		t.Fatalf("expected 500 github outage error, got %v", err)
	}
}

func makePullCommit(sha, login, typ, message string) pullCommit {
	var c pullCommit
	c.SHA = sha
	c.Commit.Message = message
	c.Commit.Committer = &struct {
		Date time.Time `json:"date"`
	}{Date: time.Now()}
	c.Author = &struct {
		Login string `json:"login"`
		Type  string `json:"type"`
	}{Login: login, Type: typ}
	return c
}

func TestClampDependabotReleasesClampedPRWhoseBaseMoved(t *testing.T) {
	env := newClampTestEnv(t, 20)
	hapi := env.reg.add(t, "@hapi/hapi", "21.4.12", 35*day, map[string]string{"@hapi/pez": "^6.1.2"})
	env.reg.add(t, "@hapi/pez", "6.1.1", 90*day, nil)
	pezServed := env.reg.add(t, "@hapi/pez", "6.1.2", 60*day, nil)
	pezHeld := env.reg.add(t, "@hapi/pez", "6.1.3", 2*day, nil)

	pkgJSON := `{"dependencies":{"@hapi/hapi":"^21.4.12"}}`
	lockWithPez := func(pezVersion string, pez *richNPMVersion) string {
		return fmt.Sprintf(`# yarn lockfile v1

"@hapi/hapi@^21.4.12":
  version "21.4.12"
  resolved "https://registry.yarnpkg.com/@hapi/hapi/-/hapi-21.4.12.tgz#%s"
  integrity %s
  dependencies:
    "@hapi/pez" "^6.1.2"

"@hapi/pez@^6.1.2":
  version "%s"
  resolved "https://registry.yarnpkg.com/@hapi/pez/-/pez-%s.tgz#%s"
  integrity %s
`, hapi.shasum, hapi.integrity, pezVersion, pezVersion, pez.shasum, pez.integrity)
	}
	heldLock := lockWithPez("6.1.3", pezHeld)

	const repoName = "mvdatacenter/app"
	const ref = "dependabot/npm_and_yarn/roles/proxy/files/hapi/hapi-21.4.12"
	env.gh.repos = []map[string]any{repo(repoName, false)}
	env.gh.prs[repoName] = []pullRequest{
		makePR(52, dependabotLogin, repoName, repoName, ref, "clamp-sha", "base-before-revert"),
		makePR(53, dependabotLogin, repoName, repoName, "dependabot/edited", "human-sha", "base-before-revert"),
		makePR(54, dependabotLogin, repoName, repoName, "dependabot/unclamped", "dep-54", "base-before-revert"),
	}
	conflicting := false
	for _, n := range []int{52, 53, 54} {
		key := fmt.Sprintf("%s#%d", repoName, n)
		env.gh.mergeable[key] = &conflicting
		env.gh.prFiles[key] = []pullFile{
			{Filename: "roles/proxy/files/package.json", Status: "modified"},
			{Filename: "roles/proxy/files/yarn.lock", Status: "modified"},
		}
	}
	for _, sha := range []string{"clamp-sha", "human-sha", "dep-54", "base-before-revert"} {
		env.gh.files[repoName+"@"+sha+":roles/proxy/files/package.json"] = pkgJSON
		env.gh.files[repoName+"@"+sha+":roles/proxy/files/yarn.lock"] = heldLock
	}
	clampMsg := clampCommitHeadline + "\n\nClamped transitive lockfile entries refused by via-maris:\n"
	env.gh.prCommits[repoName+"#52"] = []pullCommit{
		makePullCommit("dep-sha", dependabotLogin, "Bot", "build(deps): bump @hapi/hapi in /roles/proxy/files"),
		makePullCommit("clamp-sha", "clamp-app[bot]", "Bot", clampMsg),
	}
	env.gh.prCommits[repoName+"#53"] = []pullCommit{
		makePullCommit("dep-53", dependabotLogin, "Bot", "build(deps): bump @hapi/hapi"),
		makePullCommit("human-sha", "alice", "User", "fix the lockfile by hand"),
	}
	env.gh.prCommits[repoName+"#54"] = []pullCommit{
		makePullCommit("dep-54", dependabotLogin, "Bot", "build(deps): bump @hapi/hapi"),
	}

	if err := env.run.run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(env.gh.refUpdates) != 1 {
		t.Fatalf("ref updates = %+v, want exactly the reset of #52", env.gh.refUpdates)
	}
	if got := env.gh.refUpdates[0]; got.Ref != ref || got.SHA != "dep-sha" || !got.Force {
		t.Fatalf("ref update = %+v, want %s forced back to Dependabot's dep-sha", got, ref)
	}
	for _, n := range []int{52, 53, 54} {
		if c := env.gh.comments[fmt.Sprintf("%s#%d", repoName, n)]; len(c) != 0 {
			t.Errorf("#%d got comments %v, want none", n, c)
		}
	}

	env.gh.prs[repoName][0].Head.SHA = "dep-sha"
	env.gh.prCommits[repoName+"#52"] = env.gh.prCommits[repoName+"#52"][:1]
	env.gh.files[repoName+"@dep-sha:roles/proxy/files/package.json"] = pkgJSON
	env.gh.files[repoName+"@dep-sha:roles/proxy/files/yarn.lock"] = heldLock
	if err := env.run.run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(env.gh.refUpdates) != 1 {
		t.Fatalf("second pass wrote %+v, want nothing while #52 waits for Dependabot", env.gh.refUpdates[1:])
	}
	for _, n := range []int{52, 53, 54} {
		if c := env.gh.comments[fmt.Sprintf("%s#%d", repoName, n)]; len(c) != 0 {
			t.Errorf("#%d got comments %v after second pass, want none", n, c)
		}
	}

	baseAfterRevert := lockWithPez("6.1.2", pezServed)
	env.gh.prs[repoName] = env.gh.prs[repoName][:1]
	env.gh.prs[repoName][0].Head.SHA = "rebased-sha"
	env.gh.prs[repoName][0].Base.SHA = "base-after-revert"
	mergeable := true
	env.gh.mergeable[repoName+"#52"] = &mergeable
	env.gh.files[repoName+"@rebased-sha:roles/proxy/files/package.json"] = pkgJSON
	env.gh.files[repoName+"@rebased-sha:roles/proxy/files/yarn.lock"] = heldLock
	env.gh.files[repoName+"@base-after-revert:roles/proxy/files/yarn.lock"] = baseAfterRevert
	if err := env.run.run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(env.gh.refUpdates) != 2 {
		t.Fatalf("ref updates after rebase = %+v, want a clamp commit", env.gh.refUpdates)
	}
	clamp := env.gh.refUpdates[1]
	if clamp.Ref != ref || clamp.Force || clamp.Parent != "rebased-sha" {
		t.Fatalf("clamp update = %+v, want a non-force commit on rebased-sha", clamp)
	}
	if lock := clamp.Files["roles/proxy/files/yarn.lock"]; !strings.Contains(lock, `version "6.1.2"`) || strings.Contains(lock, "6.1.3") {
		t.Errorf("clamped lockfile does not pin served pez 6.1.2:\n%s", lock)
	}
}

func TestClampDependabotWaitsWhileMergeabilityIsUnknown(t *testing.T) {
	env := newClampTestEnv(t, 20)
	hapi := env.reg.add(t, "@hapi/hapi", "21.4.12", 35*day, map[string]string{"@hapi/pez": "^6.1.2"})
	env.reg.add(t, "@hapi/pez", "6.1.2", 60*day, nil)
	pezHeld := env.reg.add(t, "@hapi/pez", "6.1.3", 2*day, nil)

	pkgJSON := `{"dependencies":{"@hapi/hapi":"^21.4.12"}}`
	heldLock := fmt.Sprintf(`# yarn lockfile v1

"@hapi/hapi@^21.4.12":
  version "21.4.12"
  resolved "https://registry.yarnpkg.com/@hapi/hapi/-/hapi-21.4.12.tgz#%s"
  integrity %s
  dependencies:
    "@hapi/pez" "^6.1.2"

"@hapi/pez@^6.1.2":
  version "6.1.3"
  resolved "https://registry.yarnpkg.com/@hapi/pez/-/pez-6.1.3.tgz#%s"
  integrity %s
`, hapi.shasum, hapi.integrity, pezHeld.shasum, pezHeld.integrity)

	const repoName = "mvdatacenter/app"
	const ref = "dependabot/npm_and_yarn/roles/proxy/files/hapi/hapi-21.4.12"
	env.gh.repos = []map[string]any{repo(repoName, false)}
	env.gh.prs[repoName] = []pullRequest{makePR(52, dependabotLogin, repoName, repoName, ref, "dep-sha", "base-sha")}
	env.gh.mergeable[repoName+"#52"] = nil
	env.gh.prFiles[repoName+"#52"] = []pullFile{
		{Filename: "roles/proxy/files/package.json", Status: "modified"},
		{Filename: "roles/proxy/files/yarn.lock", Status: "modified"},
	}
	env.gh.prCommits[repoName+"#52"] = []pullCommit{
		makePullCommit("dep-sha", dependabotLogin, "Bot", "build(deps): bump @hapi/hapi in /roles/proxy/files"),
	}
	for _, sha := range []string{"dep-sha", "base-sha"} {
		env.gh.files[repoName+"@"+sha+":roles/proxy/files/package.json"] = pkgJSON
		env.gh.files[repoName+"@"+sha+":roles/proxy/files/yarn.lock"] = heldLock
	}

	if err := env.run.run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(env.gh.refUpdates) != 0 {
		t.Fatalf("ref updates = %+v, want none while GitHub has not computed mergeability", env.gh.refUpdates)
	}
	if c := env.gh.comments[repoName+"#52"]; len(c) != 0 {
		t.Errorf("got comments %v, want none", c)
	}

	conflicting := false
	env.gh.mergeable[repoName+"#52"] = &conflicting
	if err := env.run.run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(env.gh.refUpdates) != 0 {
		t.Fatalf("ref updates = %+v, want none on a conflicting branch carrying only Dependabot's commit", env.gh.refUpdates)
	}

	clean := true
	env.gh.mergeable[repoName+"#52"] = &clean
	if err := env.run.run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(env.gh.refUpdates) != 1 || env.gh.refUpdates[0].Parent != "dep-sha" || env.gh.refUpdates[0].Force {
		t.Fatalf("ref updates = %+v, want one clamp commit on dep-sha once the branch merges cleanly", env.gh.refUpdates)
	}
}

func TestClampedDependabotTip(t *testing.T) {
	dep := func(sha string) pullCommit { return makePullCommit(sha, dependabotLogin, "Bot", "build(deps): bump x") }
	clamp := func(sha string) pullCommit {
		return makePullCommit(sha, "clamp-app[bot]", "Bot", clampCommitHeadline+"\n\nbody")
	}
	cases := []struct {
		name    string
		commits []pullCommit
		want    string
	}{
		{"dependabot then clamp", []pullCommit{dep("d1"), clamp("c1")}, "d1"},
		{"two clamps", []pullCommit{dep("d1"), dep("d2"), clamp("c1"), clamp("c2")}, "d2"},
		{"no clamp", []pullCommit{dep("d1")}, ""},
		{"only clamp", []pullCommit{clamp("c1")}, ""},
		{"person after clamp", []pullCommit{dep("d1"), clamp("c1"), makePullCommit("h", "alice", "User", "edit")}, ""},
		{"person before clamp", []pullCommit{dep("d1"), makePullCommit("h", "alice", "User", "edit"), clamp("c1")}, ""},
		{"person using the headline", []pullCommit{dep("d1"), makePullCommit("h", "alice", "User", clampCommitHeadline)}, ""},
		{"no author", []pullCommit{{SHA: "x"}, clamp("c1")}, ""},
	}
	for _, tc := range cases {
		got, ok := clampedDependabotTip(tc.commits)
		if got != tc.want || ok != (tc.want != "") {
			t.Errorf("%s: got %q %v, want %q", tc.name, got, ok, tc.want)
		}
	}
}

func TestClampDependabotResetRefusedOrHeadMoved(t *testing.T) {
	env := newClampTestEnv(t, 20)
	const repoName = "mvdatacenter/app"
	env.gh.repos = []map[string]any{repo(repoName, false)}
	env.gh.prs[repoName] = []pullRequest{
		makePR(60, dependabotLogin, repoName, repoName, "dependabot/refused", "clamp-60", "b"),
	}
	conflicting := false
	env.gh.mergeable[repoName+"#60"] = &conflicting
	env.gh.prFiles[repoName+"#60"] = []pullFile{{Filename: "package.json", Status: "modified"}, {Filename: "yarn.lock", Status: "modified"}}
	env.gh.prCommits[repoName+"#60"] = []pullCommit{
		makePullCommit("dep-60", dependabotLogin, "Bot", "build(deps): bump x"),
		makePullCommit("clamp-60", "clamp-app[bot]", "Bot", clampCommitHeadline),
	}

	env.gh.rejectNextRef422 = true
	if err := env.run.run(context.Background()); err != nil {
		t.Fatalf("a refused reset failed the pass: %v", err)
	}
	if len(env.gh.refUpdates) != 0 {
		t.Fatalf("ref updates = %+v, want none after the refusal", env.gh.refUpdates)
	}

	env.gh.headMovedTo = "rebased-60"
	if err := env.run.run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(env.gh.refUpdates) != 0 {
		t.Fatalf("ref updates = %+v, want none while the head moved under the read", env.gh.refUpdates)
	}

	env.gh.headMovedTo = ""
	if err := env.run.run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(env.gh.refUpdates) != 1 || env.gh.refUpdates[0].SHA != "dep-60" || !env.gh.refUpdates[0].Force {
		t.Fatalf("ref updates = %+v, want the reset to dep-60 on the next pass", env.gh.refUpdates)
	}
}

func TestClampDependabotFailsPassOnBranchDependabotLeftConflicting(t *testing.T) {
	env := newClampTestEnv(t, 20)
	const repoName = "mvdatacenter/app"
	env.gh.repos = []map[string]any{repo(repoName, false)}
	fresh := makePR(70, dependabotLogin, repoName, repoName, "dependabot/fresh", "dep-70", "b")
	stale := makePR(71, dependabotLogin, repoName, repoName, "dependabot/stale", "dep-71", "b")
	edited := makePR(72, dependabotLogin, repoName, repoName, "dependabot/edited", "human-72", "b")
	edited.UpdatedAt = time.Now().Add(-25 * time.Hour)
	env.gh.prs[repoName] = []pullRequest{fresh, stale, edited}
	conflicting := false
	for _, n := range []int{70, 71, 72} {
		key := fmt.Sprintf("%s#%d", repoName, n)
		env.gh.mergeable[key] = &conflicting
		env.gh.prFiles[key] = []pullFile{{Filename: "package.json", Status: "modified"}, {Filename: "yarn.lock", Status: "modified"}}
	}
	env.gh.prCommits[repoName+"#70"] = []pullCommit{makePullCommit("dep-70", dependabotLogin, "Bot", "build(deps): bump x")}
	env.gh.prCommits[repoName+"#71"] = []pullCommit{makePullCommit("dep-71", dependabotLogin, "Bot", "build(deps): bump y")}
	env.gh.prCommits[repoName+"#71"][0].Commit.Committer.Date = time.Now().Add(-25 * time.Hour)
	env.gh.prCommits[repoName+"#72"] = []pullCommit{
		makePullCommit("dep-72", dependabotLogin, "Bot", "build(deps): bump z"),
		makePullCommit("human-72", "alice", "User", "edit"),
	}

	err := env.run.run(context.Background())
	if err == nil || !strings.Contains(err.Error(), repoName+"#71") || strings.Contains(err.Error(), "#70") || strings.Contains(err.Error(), "#72") || !strings.Contains(err.Error(), "24h") {
		t.Fatalf("err = %v, want a pass failure naming only %s#71 and the 24h wait", err, repoName)
	}
	if len(env.gh.refUpdates) != 0 {
		t.Fatalf("ref updates = %+v, want none", env.gh.refUpdates)
	}
	for _, n := range []int{70, 71, 72} {
		if c := env.gh.comments[fmt.Sprintf("%s#%d", repoName, n)]; len(c) != 0 {
			t.Fatalf("#%d got comments %+v, want none (Dependabot rejects GitHub App rebase comments)", n, c)
		}
	}

	env.gh.prs[repoName] = []pullRequest{fresh, edited}
	if err := env.run.run(context.Background()); err != nil {
		t.Fatalf("pass failed with no stale Dependabot branch: %v", err)
	}
}

func TestDependabotClampRebaseWaitDefault(t *testing.T) {
	for _, tc := range []struct {
		in, want int
		ok       bool
	}{{0, defaultRebaseWaitHours, true}, {6, 6, true}, {-1, 0, false}} {
		c := DependabotClampConfig{RebaseWaitHours: tc.in}
		err := c.validateRebaseWait()
		if (err == nil) != tc.ok || (tc.ok && c.RebaseWaitHours != tc.want) {
			t.Errorf("rebaseWaitHours %d: got %d err=%v, want %d ok=%v", tc.in, c.RebaseWaitHours, err, tc.want, tc.ok)
		}
	}
}

// See docs/configuration.md, "Clamping Dependabot lockfiles", step 4.
func TestClampDependabotRelocksHeldEntryInheritedFromBase(t *testing.T) {
	t.Run("yarn.lock", func(t *testing.T) {
		env := newClampTestEnv(t, 20)
		hapiOld := env.reg.add(t, "@hapi/hapi", "21.4.11", 60*day, map[string]string{"@hapi/pez": "^6.1.2"})
		hapiNew := env.reg.add(t, "@hapi/hapi", "21.4.12", 35*day, map[string]string{"@hapi/pez": "^6.1.2"})
		env.reg.add(t, "@hapi/pez", "6.1.2", 50*day, nil)
		pezHeld := env.reg.add(t, "@hapi/pez", "6.1.3", 3*day, nil)

		pkgJSON := `{"name":"worker","version":"1.0.0","dependencies":{"@hapi/hapi":"^21.4.12"}}` + "\n"
		pezEntry := fmt.Sprintf(`
"@hapi/pez@^6.1.2":
  version "6.1.3"
  resolved "https://registry.yarnpkg.com/@hapi/pez/-/pez-6.1.3.tgz#%s"
  integrity %s
`, pezHeld.shasum, pezHeld.integrity)
		baseLock := fmt.Sprintf(`# yarn lockfile v1

"@hapi/hapi@^21.4.11":
  version "21.4.11"
  resolved "https://registry.yarnpkg.com/@hapi/hapi/-/hapi-21.4.11.tgz#%s"
  integrity %s
  dependencies:
    "@hapi/pez" "^6.1.2"
`, hapiOld.shasum, hapiOld.integrity) + pezEntry
		headLock := fmt.Sprintf(`# yarn lockfile v1

"@hapi/hapi@^21.4.12":
  version "21.4.12"
  resolved "https://registry.yarnpkg.com/@hapi/hapi/-/hapi-21.4.12.tgz#%s"
  integrity %s
  dependencies:
    "@hapi/pez" "^6.1.2"
`, hapiNew.shasum, hapiNew.integrity) + pezEntry

		env.gh.repos = []map[string]any{repo("mvdatacenter/app", false)}
		env.gh.prs["mvdatacenter/app"] = []pullRequest{
			makePR(50, "dependabot[bot]", "mvdatacenter/app", "mvdatacenter/app", "dependabot/npm_and_yarn/hapi-21.4.12", "head-50", "base-50"),
		}
		env.gh.prFiles["mvdatacenter/app#50"] = []pullFile{
			{Filename: "package.json", Status: "modified"},
			{Filename: "yarn.lock", Status: "modified"},
		}
		env.gh.files["mvdatacenter/app@head-50:package.json"] = pkgJSON
		env.gh.files["mvdatacenter/app@head-50:yarn.lock"] = headLock
		env.gh.files["mvdatacenter/app@base-50:yarn.lock"] = baseLock

		if err := env.run.run(context.Background()); err != nil {
			t.Fatal(err)
		}
		if len(env.gh.refUpdates) != 1 {
			t.Fatalf("refUpdates = %d, want 1 (comments: %v)", len(env.gh.refUpdates), env.gh.comments["mvdatacenter/app#50"])
		}
		after := fetchYarnLockTarballs(t, env.gw, env.gh.refUpdates[0].Files["yarn.lock"])
		if after["@hapi/pez@6.1.2"] != http.StatusOK || after["@hapi/hapi@21.4.12"] != http.StatusOK || len(after) != 2 {
			t.Errorf("clamped tarballs = %v, want @hapi/hapi@21.4.12 and @hapi/pez@6.1.2 served", after)
		}
	})

	t.Run("package-lock.json", func(t *testing.T) {
		env := newClampTestEnv(t, 20)
		hapiOld := env.reg.add(t, "@hapi/hapi", "21.4.11", 60*day, map[string]string{"@hapi/pez": "^6.1.2"})
		hapiNew := env.reg.add(t, "@hapi/hapi", "21.4.12", 35*day, map[string]string{"@hapi/pez": "^6.1.2"})
		env.reg.add(t, "@hapi/pez", "6.1.2", 50*day, nil)
		pezHeld := env.reg.add(t, "@hapi/pez", "6.1.3", 3*day, nil)

		pez := map[string]any{"version": "6.1.3", "resolved": "https://registry.npmjs.org/@hapi/pez/-/pez-6.1.3.tgz", "integrity": pezHeld.integrity}
		lock := func(hapiVer, hapiInteg string) string {
			text, _ := marshalJSONNoEscape(map[string]any{
				"name": "app", "version": "1.0.0", "lockfileVersion": 3,
				"packages": map[string]any{
					"": map[string]any{"name": "app", "version": "1.0.0", "dependencies": map[string]string{"@hapi/hapi": "^" + hapiVer}},
					"node_modules/@hapi/hapi": map[string]any{
						"version": hapiVer, "resolved": "https://registry.npmjs.org/@hapi/hapi/-/hapi-" + hapiVer + ".tgz", "integrity": hapiInteg,
						"dependencies": map[string]string{"@hapi/pez": "^6.1.2"},
					},
					"node_modules/@hapi/pez": pez,
				},
			})
			return text
		}

		env.gh.repos = []map[string]any{repo("mvdatacenter/app", false)}
		env.gh.prs["mvdatacenter/app"] = []pullRequest{
			makePR(51, "dependabot[bot]", "mvdatacenter/app", "mvdatacenter/app", "dependabot/npm_and_yarn/hapi-21.4.12", "head-51", "base-51"),
		}
		env.gh.prFiles["mvdatacenter/app#51"] = []pullFile{
			{Filename: "package.json", Status: "modified"},
			{Filename: "package-lock.json", Status: "modified"},
		}
		env.gh.files["mvdatacenter/app@head-51:package.json"] = `{"name":"app","version":"1.0.0","dependencies":{"@hapi/hapi":"^21.4.12"}}` + "\n"
		env.gh.files["mvdatacenter/app@head-51:package-lock.json"] = lock("21.4.12", hapiNew.integrity)
		env.gh.files["mvdatacenter/app@base-51:package-lock.json"] = lock("21.4.11", hapiOld.integrity)

		if err := env.run.run(context.Background()); err != nil {
			t.Fatal(err)
		}
		if len(env.gh.refUpdates) != 1 {
			t.Fatalf("refUpdates = %d, want 1 (comments: %v)", len(env.gh.refUpdates), env.gh.comments["mvdatacenter/app#51"])
		}
		var clamped map[string]any
		if err := json.Unmarshal([]byte(env.gh.refUpdates[0].Files["package-lock.json"]), &clamped); err != nil {
			t.Fatal(err)
		}
		pezMeta := clamped["packages"].(map[string]any)["node_modules/@hapi/pez"].(map[string]any)
		if pezMeta["version"] != "6.1.2" {
			t.Errorf("clamped @hapi/pez = %+v, want 6.1.2", pezMeta)
		}
	})

	t.Run("inherited direct dependency", func(t *testing.T) {
		env := newClampTestEnv(t, 20)
		hapiOld := env.reg.add(t, "@hapi/hapi", "21.4.11", 60*day, nil)
		hapiNew := env.reg.add(t, "@hapi/hapi", "21.4.12", 35*day, nil)
		pezHeld := env.reg.add(t, "@hapi/pez", "6.1.3", 3*day, nil)

		pezEntry := fmt.Sprintf(`
"@hapi/pez@^6.1.3":
  version "6.1.3"
  resolved "https://registry.yarnpkg.com/@hapi/pez/-/pez-6.1.3.tgz#%s"
  integrity %s
`, pezHeld.shasum, pezHeld.integrity)
		hapiEntry := func(ver string, p *richNPMVersion) string {
			return fmt.Sprintf(`# yarn lockfile v1

"@hapi/hapi@^%s":
  version "%s"
  resolved "https://registry.yarnpkg.com/@hapi/hapi/-/hapi-%s.tgz#%s"
  integrity %s
`, ver, ver, ver, p.shasum, p.integrity)
		}

		env.gh.repos = []map[string]any{repo("mvdatacenter/app", false)}
		env.gh.prs["mvdatacenter/app"] = []pullRequest{
			makePR(52, "dependabot[bot]", "mvdatacenter/app", "mvdatacenter/app", "dependabot/npm_and_yarn/hapi-21.4.12", "head-52", "base-52"),
		}
		env.gh.prFiles["mvdatacenter/app#52"] = []pullFile{
			{Filename: "package.json", Status: "modified"},
			{Filename: "yarn.lock", Status: "modified"},
		}
		env.gh.files["mvdatacenter/app@head-52:package.json"] = `{"dependencies":{"@hapi/hapi":"^21.4.12","@hapi/pez":"^6.1.3"}}`
		env.gh.files["mvdatacenter/app@head-52:yarn.lock"] = hapiEntry("21.4.12", hapiNew) + pezEntry
		env.gh.files["mvdatacenter/app@base-52:yarn.lock"] = hapiEntry("21.4.11", hapiOld) + pezEntry

		if err := env.run.run(context.Background()); err != nil {
			t.Fatal(err)
		}
		if len(env.gh.refUpdates) != 0 {
			t.Fatalf("refUpdates = %d, want 0 for a held direct dependency", len(env.gh.refUpdates))
		}
		c := env.gh.comments["mvdatacenter/app#52"]
		if len(c) != 1 {
			t.Fatalf("PR #52 comments = %d, want 1", len(c))
		}
		wantContains(t, c[0].Body, "<!-- via-maris-clamp: head=head-52 -->", "direct dependency @hapi/pez@6.1.3", "release-age hold until ")
	})
}

func TestParseNPMSelector(t *testing.T) {
	cases := []struct {
		sel     string
		wantPkg string
		wantRng string
		wantReg bool
		wantOK  bool
	}{
		{"lodash@^4.17.21", "lodash", "^4.17.21", true, true},
		{"@hapi/hapi@^21.4.11", "@hapi/hapi", "^21.4.11", true, true},
		{"string-width-cjs@npm:string-width@^4.2.0", "string-width", "^4.2.0", true, true},
		{"@jest/react-is-18@npm:react-is@^18.3.1", "react-is", "^18.3.1", true, true},
		{"@jest/foo@npm:@scope/bar@^1.0.0", "@scope/bar", "^1.0.0", true, true},
		{"foo@npm:@scope/bar", "@scope/bar", "*", true, true},
		{"foo@npm:bar", "bar", "*", true, true},
		{"foo@git+https://user@github.com/org/repo.git", "foo", "git+https://user@github.com/org/repo.git", false, true},
		{"", "", "", false, false},
		{"@", "", "", false, false},
		{"foo", "", "", false, false},
		{"@scope/pkg", "", "", false, false},
		{"foo@npm:@badscope", "", "", false, false},
		{"foo@npm:@badscope@1.0.0", "", "", false, false},
	}
	for _, tc := range cases {
		pkg, rng, reg, ok := parseNPMSelector(tc.sel)
		if pkg != tc.wantPkg || rng != tc.wantRng || reg != tc.wantReg || ok != tc.wantOK {
			t.Errorf("parseNPMSelector(%q) = (%q, %q, %v, %v), want (%q, %q, %v, %v)",
				tc.sel, pkg, rng, reg, ok, tc.wantPkg, tc.wantRng, tc.wantReg, tc.wantOK)
		}
	}
}

func TestClampDependabotYarnLockNPMAlias(t *testing.T) {
	env := newClampTestEnv(t, 20)

	toolOld := env.reg.add(t, "app-tool", "1.0.0", 60*day, map[string]string{
		"held-dep":            "^1.0.0",
		"@alias/react-is-18":  "npm:react-is@^18.3.1",
		"string-width-cjs":    "npm:string-width@^4.2.0",
		"string-width":        "^4.2.0",
		"@alias/scoped-entry": "npm:@scope/lib@^2.0.0",
	})
	toolNew := env.reg.add(t, "app-tool", "2.0.0", 35*day, map[string]string{
		"held-dep":            "^1.0.0",
		"@alias/react-is-18":  "npm:react-is@^18.3.1",
		"string-width-cjs":    "npm:string-width@^4.2.0",
		"string-width":        "^4.2.0",
		"@alias/scoped-entry": "npm:@scope/lib@^2.0.0",
	})
	heldOld := env.reg.add(t, "held-dep", "1.0.0", 50*day, nil)
	heldNew := env.reg.add(t, "held-dep", "1.0.2", 2*day, nil)
	reactIs := env.reg.add(t, "react-is", "18.3.1", 50*day, nil)
	strWidth := env.reg.add(t, "string-width", "4.2.3", 50*day, nil)
	scopeOld := env.reg.add(t, "@scope/lib", "2.0.0", 50*day, nil)
	scopeHeld := env.reg.add(t, "@scope/lib", "2.0.2", 1*day, nil)

	pkgJSON := `{"name":"app","version":"1.0.0","dependencies":{"app-tool":"^2.0.0"}}` + "\n"
	mkLock := func(toolVer string, tool *richNPMVersion, depVer string, dep *richNPMVersion, scopeVer string, scope *richNPMVersion) string {
		return fmt.Sprintf(`# yarn lockfile v1

"@alias/react-is-18@npm:react-is@^18.3.1":
  version "18.3.1"
  resolved "https://registry.yarnpkg.com/react-is/-/react-is-18.3.1.tgz#%s"
  integrity %s

"@alias/scoped-entry@npm:@scope/lib@^2.0.0":
  version "%s"
  resolved "https://registry.yarnpkg.com/@scope/lib/-/lib-%s.tgz#%s"
  integrity %s

app-tool@^%s:
  version "%s"
  resolved "https://registry.yarnpkg.com/app-tool/-/app-tool-%s.tgz#%s"
  integrity %s
  dependencies:
    "@alias/react-is-18" "npm:react-is@^18.3.1"
    "@alias/scoped-entry" "npm:@scope/lib@^2.0.0"
    held-dep "^1.0.0"
    string-width "^4.2.0"
    string-width-cjs "npm:string-width@^4.2.0"

held-dep@^1.0.0:
  version "%s"
  resolved "https://registry.yarnpkg.com/held-dep/-/held-dep-%s.tgz#%s"
  integrity %s

"string-width-cjs@npm:string-width@^4.2.0":
  version "4.2.3"
  resolved "https://registry.yarnpkg.com/string-width/-/string-width-4.2.3.tgz#%s"
  integrity %s

string-width@^4.2.0:
  version "4.2.3"
  resolved "https://registry.yarnpkg.com/string-width/-/string-width-4.2.3.tgz#%s"
  integrity %s
`, reactIs.shasum, reactIs.integrity,
			scopeVer, scopeVer, scope.shasum, scope.integrity,
			toolVer, toolVer, toolVer, tool.shasum, tool.integrity,
			depVer, depVer, dep.shasum, dep.integrity,
			strWidth.shasum, strWidth.integrity,
			strWidth.shasum, strWidth.integrity)
	}

	baseLock := mkLock("1.0.0", toolOld, "1.0.0", heldOld, "2.0.0", scopeOld)
	headLock := mkLock("2.0.0", toolNew, "1.0.2", heldNew, "2.0.2", scopeHeld)

	env.gh.repos = []map[string]any{repo("mvdatacenter/app", false)}
	env.gh.prs["mvdatacenter/app"] = []pullRequest{
		makePR(80, "dependabot[bot]", "mvdatacenter/app", "mvdatacenter/app", "dependabot/npm_and_yarn/app-tool-2.0.0", "head-80", "base-80"),
	}
	env.gh.prFiles["mvdatacenter/app#80"] = []pullFile{
		{Filename: "package.json", Status: "modified"},
		{Filename: "yarn.lock", Status: "modified"},
	}
	env.gh.files["mvdatacenter/app@head-80:package.json"] = pkgJSON
	env.gh.files["mvdatacenter/app@head-80:yarn.lock"] = headLock
	env.gh.files["mvdatacenter/app@base-80:yarn.lock"] = baseLock

	if err := env.run.run(context.Background()); err != nil {
		t.Fatalf("clamp pass failed on npm: alias selectors: %v", err)
	}
	if len(env.gh.refUpdates) != 1 {
		t.Fatalf("refUpdates = %d, want 1 (comments: %v)", len(env.gh.refUpdates), env.gh.comments["mvdatacenter/app#80"])
	}
	clampedLock := env.gh.refUpdates[0].Files["yarn.lock"]
	after := fetchYarnLockTarballs(t, env.gw, clampedLock)
	for _, want := range []string{"app-tool@2.0.0", "held-dep@1.0.0", "react-is@18.3.1", "string-width@4.2.3", "@scope/lib@2.0.0"} {
		if after[want] != http.StatusOK {
			t.Errorf("tarball %s status = %d, want 200 (all: %v)", want, after[want], after)
		}
	}
	if strings.Contains(clampedLock, `"string-width-cjs@npm:string-width@^4.2.0", string-width@^4.2.0`) {
		t.Errorf("serializeYarnLock merged alias selector with non-alias selector:\n%s", clampedLock)
	}
	wantContains(t, clampedLock,
		`"@alias/react-is-18@npm:react-is@^18.3.1":`,
		`"@alias/scoped-entry@npm:@scope/lib@^2.0.0":`,
		`"string-width-cjs@npm:string-width@^4.2.0":`,
		`string-width@^4.2.0:`,
	)
}

func TestVerdictClientPrefetchStatus(t *testing.T) {
	var (
		mu         sync.Mutex
		inFlight   int
		maxSeen    int
		gateClosed bool
		calls      = map[string]int{}
	)
	gate := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		pkg := strings.TrimPrefix(r.URL.Path, "/verdicts/npm/")
		mu.Lock()
		calls[pkg]++
		inFlight++
		if inFlight > maxSeen {
			maxSeen = inFlight
		}
		if inFlight >= 4 && !gateClosed {
			gateClosed = true
			close(gate)
		}
		mu.Unlock()
		select {
		case <-gate:
		case <-time.After(2 * time.Second):
		}
		mu.Lock()
		inFlight--
		mu.Unlock()
		if pkg == "missing-pkg" {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"name":%q,"upstream":"npm","versions":{"1.0.0":{"served":true,"dependencies":{"a":"^1.0.0"}}}}`, pkg)
	}))
	defer srv.Close()

	vc := &verdictClient{
		gateway:  srv.URL,
		upstream: "npm",
		client:   srv.Client(),
		cache:    map[string]*npmVerdictsResponse{},
		statuses: map[string]map[string]npmVersionStatus{},
	}
	pkgs := make([]string, 0, 16)
	for i := range 12 {
		name := fmt.Sprintf("pkg-%02d", i)
		pkgs = append(pkgs, name, name)
	}
	if err := vc.prefetchStatus(context.Background(), pkgs); err != nil {
		t.Fatalf("prefetchStatus failed: %v", err)
	}
	if maxSeen < 2 || maxSeen > verdictPrefetchConcurrency {
		t.Errorf("max concurrent verdict fetches = %d, want in [2, %d]", maxSeen, verdictPrefetchConcurrency)
	}
	if len(vc.statuses) != 12 || len(vc.cache) != 0 {
		t.Errorf("statuses=%d fullCache=%d, want 12 and 0", len(vc.statuses), len(vc.cache))
	}
	for i := range 12 {
		name := fmt.Sprintf("pkg-%02d", i)
		if calls[name] != 1 {
			t.Errorf("calls[%s] = %d, want 1", name, calls[name])
		}
	}
	if err := vc.prefetchStatus(context.Background(), pkgs); err != nil {
		t.Fatalf("cached prefetchStatus failed: %v", err)
	}
	if calls["pkg-00"] != 1 {
		t.Errorf("cached prefetch re-fetched pkg-00: calls=%d", calls["pkg-00"])
	}
	if err := vc.prefetchStatus(context.Background(), []string{"missing-pkg"}); err == nil || !strings.Contains(err.Error(), "404") {
		t.Errorf("prefetchStatus(missing-pkg) = %v, want 404 error", err)
	}
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := vc.prefetchStatus(canceledCtx, []string{"uncached-pkg"}); err != context.Canceled {
		t.Errorf("prefetchStatus(canceledCtx) = %v, want context.Canceled", err)
	}
}

func TestClampDependabotClampsHeldDirectDependencyWhenServedVersionSatisfiesRange(t *testing.T) {
	t.Run("yarn.lock direct and transitive share held version", func(t *testing.T) {
		env := newClampTestEnv(t, 20)
		ocOld := env.reg.add(t, "openid-client", "6.8.8", 60*day, map[string]string{"jose": "^6.2.12"})
		ocNew := env.reg.add(t, "openid-client", "6.8.9", 35*day, map[string]string{"jose": "^6.2.15"})
		joseBase := env.reg.add(t, "jose", "6.2.14", 60*day, nil)
		env.reg.add(t, "jose", "6.2.15", 36*day, nil)
		joseHeld := env.reg.add(t, "jose", "6.3.0", 2*day, nil)

		pkgJSON := `{"name":"api","version":"1.0.0","dependencies":{"jose":"^6.2.14","openid-client":"^6.8.9"}}` + "\n"
		baseLock := fmt.Sprintf(`# yarn lockfile v1

jose@^6.2.12, jose@^6.2.14:
  version "6.2.14"
  resolved "https://registry.yarnpkg.com/jose/-/jose-6.2.14.tgz#%s"
  integrity %s

openid-client@^6.8.8:
  version "6.8.8"
  resolved "https://registry.yarnpkg.com/openid-client/-/openid-client-6.8.8.tgz#%s"
  integrity %s
  dependencies:
    jose "^6.2.12"
`, joseBase.shasum, joseBase.integrity, ocOld.shasum, ocOld.integrity)
		headLock := fmt.Sprintf(`# yarn lockfile v1

jose@^6.2.14, jose@^6.2.15:
  version "6.3.0"
  resolved "https://registry.yarnpkg.com/jose/-/jose-6.3.0.tgz#%s"
  integrity %s

openid-client@^6.8.9:
  version "6.8.9"
  resolved "https://registry.yarnpkg.com/openid-client/-/openid-client-6.8.9.tgz#%s"
  integrity %s
  dependencies:
    jose "^6.2.15"
`, joseHeld.shasum, joseHeld.integrity, ocNew.shasum, ocNew.integrity)

		before := fetchYarnLockTarballs(t, env.gw, headLock)
		if before["jose@6.3.0"] != http.StatusForbidden {
			t.Fatalf("unclamped tarballs = %v, want 403 on held jose@6.3.0", before)
		}

		env.gh.repos = []map[string]any{repo("mvdatacenter/app", false)}
		env.gh.prs["mvdatacenter/app"] = []pullRequest{
			makePR(90, dependabotLogin, "mvdatacenter/app", "mvdatacenter/app", "dependabot/npm_and_yarn/openid-client-6.8.9", "head-90", "base-90"),
		}
		env.gh.prFiles["mvdatacenter/app#90"] = []pullFile{
			{Filename: "package.json", Status: "modified"},
			{Filename: "yarn.lock", Status: "modified"},
		}
		env.gh.files["mvdatacenter/app@head-90:package.json"] = pkgJSON
		env.gh.files["mvdatacenter/app@head-90:yarn.lock"] = headLock
		env.gh.files["mvdatacenter/app@base-90:yarn.lock"] = baseLock

		if err := env.run.run(context.Background()); err != nil {
			t.Fatal(err)
		}
		if len(env.gh.refUpdates) != 1 || env.gh.refUpdates[0].Force {
			t.Fatalf("refUpdates = %+v, want 1 non-force clamp commit (comments: %+v)", env.gh.refUpdates, env.gh.comments["mvdatacenter/app#90"])
		}
		if c := env.gh.comments["mvdatacenter/app#90"]; len(c) != 0 {
			t.Fatalf("comments = %+v, want none when unheld version satisfies declared ranges", c)
		}
		clampedLock := env.gh.refUpdates[0].Files["yarn.lock"]
		wantContains(t, clampedLock, `jose@^6.2.14, jose@^6.2.15:`, `version "6.2.15"`)
		if strings.Contains(clampedLock, "6.3.0") {
			t.Errorf("clamped yarn.lock still references held jose 6.3.0:\n%s", clampedLock)
		}
		after := fetchYarnLockTarballs(t, env.gw, clampedLock)
		if after["jose@6.2.15"] != http.StatusOK || after["openid-client@6.8.9"] != http.StatusOK || len(after) != 2 {
			t.Errorf("clamped tarballs = %v, want jose@6.2.15 and openid-client@6.8.9 served", after)
		}

		if err := env.run.run(context.Background()); err != nil {
			t.Fatal(err)
		}
		if len(env.gh.refUpdates) != 1 {
			t.Errorf("second pass wrote again: %d refUpdates", len(env.gh.refUpdates))
		}

		if yarnBin, err := exec.LookPath("yarn"); err == nil {
			regBase := env.gw.srv.URL + "/npm"
			localHead := strings.ReplaceAll(headLock, "https://registry.yarnpkg.com", regBase)
			localBase := strings.ReplaceAll(baseLock, "https://registry.yarnpkg.com", regBase)
			runYarn := func(lockText string) ([]byte, error) {
				dir := t.TempDir()
				if err := os.WriteFile(filepath.Join(dir, "package.json"), []byte(pkgJSON), 0o600); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(dir, "yarn.lock"), []byte(lockText), 0o600); err != nil {
					t.Fatal(err)
				}
				cmd := exec.Command(yarnBin, "install", "--frozen-lockfile", "--ignore-scripts", "--ignore-engines", "--cache-folder", filepath.Join(dir, "cache"))
				cmd.Dir = dir
				cmd.Env = append(os.Environ(), "HTTP_PROXY=", "HTTPS_PROXY=", "http_proxy=", "https_proxy=")
				return cmd.CombinedOutput()
			}
			outBefore, errBefore := runYarn(localHead)
			if errBefore == nil {
				t.Fatalf("expected unclamped yarn install to fail with 403:\n%s", outBefore)
			}
			wantContains(t, string(outBefore), "403")
			clampedLocal, changed, _, blocking, err := clampYarnLock(context.Background(), env.run.verdicts, pkgJSON, localBase, localHead)
			if err != nil || !changed || len(blocking) > 0 {
				t.Fatalf("clampYarnLock: changed=%v blocking=%v err=%v", changed, blocking, err)
			}
			if outAfter, errAfter := runYarn(clampedLocal); errAfter != nil {
				t.Fatalf("clamped yarn install --frozen-lockfile failed: %v\n%s", errAfter, outAfter)
			}
		}
	})

	t.Run("yarn.lock direct dep prefers served version from base", func(t *testing.T) {
		env := newClampTestEnv(t, 20)
		otherOld := env.reg.add(t, "other", "1.0.0", 60*day, nil)
		otherNew := env.reg.add(t, "other", "1.1.0", 35*day, nil)
		joseBase := env.reg.add(t, "jose", "6.2.14", 60*day, nil)
		env.reg.add(t, "jose", "6.2.15", 36*day, nil)
		joseHeld := env.reg.add(t, "jose", "6.3.0", 2*day, nil)

		pkgJSON := `{"name":"api","version":"1.0.0","dependencies":{"jose":"^6.2.14","other":"^1.1.0"}}` + "\n"
		baseLock := fmt.Sprintf(`# yarn lockfile v1

jose@^6.2.14:
  version "6.2.14"
  resolved "https://registry.yarnpkg.com/jose/-/jose-6.2.14.tgz#%s"
  integrity %s

other@^1.0.0:
  version "1.0.0"
  resolved "https://registry.yarnpkg.com/other/-/other-1.0.0.tgz#%s"
  integrity %s
`, joseBase.shasum, joseBase.integrity, otherOld.shasum, otherOld.integrity)
		headLock := fmt.Sprintf(`# yarn lockfile v1

jose@^6.2.14:
  version "6.3.0"
  resolved "https://registry.yarnpkg.com/jose/-/jose-6.3.0.tgz#%s"
  integrity %s

other@^1.1.0:
  version "1.1.0"
  resolved "https://registry.yarnpkg.com/other/-/other-1.1.0.tgz#%s"
  integrity %s
`, joseHeld.shasum, joseHeld.integrity, otherNew.shasum, otherNew.integrity)

		clampedLock, changed, clamped, blocking, err := clampYarnLock(context.Background(), env.run.verdicts, pkgJSON, baseLock, headLock)
		if err != nil || !changed || len(blocking) > 0 || len(clamped) != 1 {
			t.Fatalf("clampYarnLock: changed=%v clamped=%v blocking=%v err=%v", changed, clamped, blocking, err)
		}
		wantContains(t, clampedLock, `version "6.2.14"`)
		if strings.Contains(clampedLock, "6.3.0") {
			t.Errorf("clamped yarn.lock still references 6.3.0:\n%s", clampedLock)
		}
	})

	t.Run("package-lock.json direct and transitive share held version", func(t *testing.T) {
		env := newClampTestEnv(t, 20)
		ocOld := env.reg.add(t, "openid-client", "6.8.8", 60*day, map[string]string{"jose": "^6.2.12"})
		ocNew := env.reg.add(t, "openid-client", "6.8.9", 35*day, map[string]string{"jose": "^6.2.15"})
		joseBase := env.reg.add(t, "jose", "6.2.14", 60*day, nil)
		env.reg.add(t, "jose", "6.2.15", 36*day, nil)
		joseHeld := env.reg.add(t, "jose", "6.3.0", 2*day, nil)

		pkgJSON := `{"name":"api","version":"1.0.0","dependencies":{"jose":"^6.2.14","openid-client":"^6.8.9"}}` + "\n"
		baseLock, _ := marshalJSONNoEscape(map[string]any{
			"name": "api", "version": "1.0.0", "lockfileVersion": 3, "requires": true,
			"packages": map[string]any{
				"": map[string]any{"name": "api", "version": "1.0.0", "dependencies": map[string]string{"jose": "^6.2.14", "openid-client": "^6.8.8"}},
				"node_modules/openid-client": map[string]any{
					"version": "6.8.8", "resolved": "https://registry.npmjs.org/openid-client/-/openid-client-6.8.8.tgz", "integrity": ocOld.integrity,
					"dependencies": map[string]string{"jose": "^6.2.12"},
				},
				"node_modules/jose": map[string]any{
					"version": "6.2.14", "resolved": "https://registry.npmjs.org/jose/-/jose-6.2.14.tgz", "integrity": joseBase.integrity,
				},
			},
		})
		headLock, _ := marshalJSONNoEscape(map[string]any{
			"name": "api", "version": "1.0.0", "lockfileVersion": 3, "requires": true,
			"packages": map[string]any{
				"": map[string]any{"name": "api", "version": "1.0.0", "dependencies": map[string]string{"jose": "^6.2.14", "openid-client": "^6.8.9"}},
				"node_modules/openid-client": map[string]any{
					"version": "6.8.9", "resolved": "https://registry.npmjs.org/openid-client/-/openid-client-6.8.9.tgz", "integrity": ocNew.integrity,
					"dependencies": map[string]string{"jose": "^6.2.15"},
				},
				"node_modules/jose": map[string]any{
					"version": "6.3.0", "resolved": "https://registry.npmjs.org/jose/-/jose-6.3.0.tgz", "integrity": joseHeld.integrity,
				},
			},
		})

		env.gh.repos = []map[string]any{repo("mvdatacenter/app", false)}
		env.gh.prs["mvdatacenter/app"] = []pullRequest{
			makePR(91, dependabotLogin, "mvdatacenter/app", "mvdatacenter/app", "dependabot/npm_and_yarn/openid-client-6.8.9", "head-91", "base-91"),
		}
		env.gh.prFiles["mvdatacenter/app#91"] = []pullFile{
			{Filename: "package.json", Status: "modified"},
			{Filename: "package-lock.json", Status: "modified"},
		}
		env.gh.files["mvdatacenter/app@head-91:package.json"] = pkgJSON
		env.gh.files["mvdatacenter/app@head-91:package-lock.json"] = headLock
		env.gh.files["mvdatacenter/app@base-91:package-lock.json"] = baseLock

		if err := env.run.run(context.Background()); err != nil {
			t.Fatal(err)
		}
		if len(env.gh.refUpdates) != 1 || env.gh.refUpdates[0].Force {
			t.Fatalf("refUpdates = %+v, want 1 non-force clamp commit (comments: %+v)", env.gh.refUpdates, env.gh.comments["mvdatacenter/app#91"])
		}
		if c := env.gh.comments["mvdatacenter/app#91"]; len(c) != 0 {
			t.Fatalf("comments = %+v, want none", c)
		}
		var clamped map[string]any
		if err := json.Unmarshal([]byte(env.gh.refUpdates[0].Files["package-lock.json"]), &clamped); err != nil {
			t.Fatal(err)
		}
		joseMeta := clamped["packages"].(map[string]any)["node_modules/jose"].(map[string]any)
		if joseMeta["version"] != "6.2.15" {
			t.Errorf("clamped jose = %+v, want version 6.2.15", joseMeta)
		}

		if npmBin, err := exec.LookPath("npm"); err == nil {
			regBase := env.gw.srv.URL + "/npm"
			localHead := strings.ReplaceAll(headLock, "https://registry.npmjs.org", regBase)
			localBase := strings.ReplaceAll(baseLock, "https://registry.npmjs.org", regBase)
			runNPMCI := func(lockText string) ([]byte, error) {
				dir := t.TempDir()
				if err := os.WriteFile(filepath.Join(dir, "package.json"), []byte(pkgJSON), 0o600); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(dir, "package-lock.json"), []byte(lockText), 0o600); err != nil {
					t.Fatal(err)
				}
				cmd := exec.Command(npmBin, "ci", "--ignore-scripts", "--no-audit", "--no-fund", "--offline=false", "--prefer-online")
				cmd.Dir = dir
				cmd.Env = append(os.Environ(),
					"npm_config_registry="+regBase+"/",
					"npm_config_cache="+filepath.Join(dir, "cache"),
					"npm_config_proxy=", "npm_config_https_proxy=",
					"HTTP_PROXY=", "HTTPS_PROXY=", "http_proxy=", "https_proxy=",
				)
				return cmd.CombinedOutput()
			}
			outBefore, errBefore := runNPMCI(localHead)
			if errBefore == nil {
				t.Fatalf("expected unclamped npm ci to fail with 403:\n%s", outBefore)
			}
			wantContains(t, string(outBefore), "403")
			clampedLocal, changed, _, blocking, err := clampPackageLock(context.Background(), env.run.verdicts, pkgJSON, localBase, localHead)
			if err != nil || !changed || len(blocking) > 0 {
				t.Fatalf("clampPackageLock: changed=%v blocking=%v err=%v", changed, blocking, err)
			}
			if outAfter, errAfter := runNPMCI(clampedLocal); errAfter != nil {
				t.Fatalf("clamped npm ci failed: %v\n%s", errAfter, outAfter)
			}
		}
	})

	t.Run("package-lock.json unclampable direct dep still blocks", func(t *testing.T) {
		env := newClampTestEnv(t, 20)
		env.reg.add(t, "jose", "6.2.15", 36*day, nil)
		joseHeld := env.reg.add(t, "jose", "6.3.0", 2*day, nil)

		pkgJSON := `{"name":"api","version":"1.0.0","dependencies":{"jose":"^6.3.0"}}` + "\n"
		headLock, _ := marshalJSONNoEscape(map[string]any{
			"name": "api", "version": "1.0.0", "lockfileVersion": 3,
			"packages": map[string]any{
				"":                  map[string]any{"name": "api", "version": "1.0.0", "dependencies": map[string]string{"jose": "^6.3.0"}},
				"node_modules/jose": map[string]any{"version": "6.3.0", "resolved": "https://registry.npmjs.org/jose/-/jose-6.3.0.tgz", "integrity": joseHeld.integrity},
			},
		})
		_, changed, _, blocking, err := clampPackageLock(context.Background(), env.run.verdicts, pkgJSON, "", headLock)
		if err != nil || changed || len(blocking) != 1 {
			t.Fatalf("clampPackageLock: changed=%v blocking=%v err=%v", changed, blocking, err)
		}
		wantContains(t, blocking[0], "direct dependency jose@6.3.0", "release-age hold until ")
	})
}

func TestClampDependabotLogsReasonForEverySkippedPR(t *testing.T) {
	var logBuf bytes.Buffer
	origOut := log.Writer()
	log.SetOutput(&logBuf)
	t.Cleanup(func() { log.SetOutput(origOut) })

	env := newClampTestEnv(t, 20)
	served := env.reg.add(t, "served-pkg", "1.0.0", 60*day, nil)
	held := env.reg.add(t, "held-pkg", "2.0.0", 1*day, nil)

	servedPkgJSON := `{"dependencies":{"served-pkg":"^1.0.0"}}`
	servedLock := fmt.Sprintf(`# yarn lockfile v1

served-pkg@^1.0.0:
  version "1.0.0"
  resolved "https://registry.yarnpkg.com/served-pkg/-/served-pkg-1.0.0.tgz#%s"
  integrity %s
`, served.shasum, served.integrity)

	heldPkgJSON := `{"dependencies":{"held-pkg":"^2.0.0"}}`
	heldLock := fmt.Sprintf(`# yarn lockfile v1

held-pkg@^2.0.0:
  version "2.0.0"
  resolved "https://registry.yarnpkg.com/held-pkg/-/held-pkg-2.0.0.tgz#%s"
  integrity %s
`, held.shasum, held.integrity)

	const repoName = "mvdatacenter/app"
	env.gh.repos = []map[string]any{repo(repoName, false)}
	env.gh.prs[repoName] = []pullRequest{
		makePR(100, "alice", repoName, repoName, "feat/human", "s100", "b"),
		makePR(101, dependabotLogin, "fork/app", repoName, "dependabot/fork", "s101", "b"),
		makePR(102, dependabotLogin, repoName, repoName, "dependabot/extra-file", "s102", "b"),
		makePR(103, dependabotLogin, repoName, repoName, "dependabot/pkg-only", "s103", "b"),
		makePR(104, dependabotLogin, repoName, repoName, "dependabot/actions", "s104", "b"),
		makePR(105, dependabotLogin, repoName, repoName, "dependabot/all-served", "s105", "b"),
		makePR(106, dependabotLogin, repoName, repoName, "dependabot/unclampable", "s106", "b"),
		makePR(107, dependabotLogin, repoName, repoName, "dependabot/berry", "s107", "b"),
		makePR(108, dependabotLogin, repoName, repoName, "dependabot/missing-pkg", "s108", "b"),
		makePR(109, dependabotLogin, repoName, repoName, "dependabot/mergeable-nil", "s109", "b"),
		makePR(110, dependabotLogin, repoName, repoName, "dependabot/conflicting", "s110", "b"),
	}
	env.gh.prFiles[repoName+"#102"] = []pullFile{
		{Filename: "package.json", Status: "modified"},
		{Filename: "yarn.lock", Status: "modified"},
		{Filename: "src/index.js", Status: "modified"},
	}
	env.gh.prFiles[repoName+"#103"] = []pullFile{
		{Filename: "package.json", Status: "modified"},
	}
	env.gh.prFiles[repoName+"#104"] = []pullFile{
		{Filename: ".github/workflows/ci.yml", Status: "modified"},
	}
	for _, n := range []int{105, 106, 107, 108, 109, 110} {
		env.gh.prFiles[fmt.Sprintf("%s#%d", repoName, n)] = []pullFile{
			{Filename: "package.json", Status: "modified"},
			{Filename: "yarn.lock", Status: "modified"},
		}
	}
	env.gh.files[repoName+"@s105:package.json"] = servedPkgJSON
	env.gh.files[repoName+"@s105:yarn.lock"] = servedLock
	env.gh.files[repoName+"@s106:package.json"] = heldPkgJSON
	env.gh.files[repoName+"@s106:yarn.lock"] = heldLock
	env.gh.files[repoName+"@s107:package.json"] = servedPkgJSON
	env.gh.files[repoName+"@s107:yarn.lock"] = "__metadata:\n  version: 6\n"
	env.gh.files[repoName+"@s108:yarn.lock"] = servedLock
	env.gh.mergeable[repoName+"#109"] = nil
	conflicting := false
	env.gh.mergeable[repoName+"#110"] = &conflicting
	env.gh.prCommits[repoName+"#110"] = []pullCommit{
		makePullCommit("s110", dependabotLogin, "Bot", "build(deps): bump x"),
	}

	if err := env.run.run(context.Background()); err != nil {
		t.Fatal(err)
	}
	pass1Log := logBuf.String()
	if strings.Contains(pass1Log, repoName+"#100") {
		t.Errorf("non-Dependabot PR #100 should not be logged:\n%s", pass1Log)
	}
	wantLogLines := map[string]string{
		repoName + "#101": "head repository",
		repoName + "#102": "src/index.js",
		repoName + "#103": "no yarn.lock or package-lock.json",
		repoName + "#104": ".github/workflows/ci.yml",
		repoName + "#105": "all locked versions served",
		repoName + "#107": "unsupported lockfile format",
		repoName + "#108": "missing package.json",
		repoName + "#109": "GitHub has not yet computed",
		repoName + "#110": "waiting for Dependabot to rebase",
	}
	for prRef, wantReason := range wantLogLines {
		found := false
		for _, line := range strings.Split(pass1Log, "\n") {
			if strings.Contains(line, prRef) && strings.Contains(line, wantReason) {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("pass 1 log missing skip reason %q for %s:\n%s", wantReason, prRef, pass1Log)
		}
	}

	logBuf.Reset()
	if err := env.run.run(context.Background()); err != nil {
		t.Fatal(err)
	}
	pass2Log := logBuf.String()
	for prRef, wantReason := range map[string]string{
		repoName + "#105": "all locked versions served",
		repoName + "#106": "already commented unclampable",
	} {
		found := false
		for _, line := range strings.Split(pass2Log, "\n") {
			if strings.Contains(line, prRef) && strings.Contains(line, wantReason) {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("pass 2 log missing skip reason %q for %s:\n%s", wantReason, prRef, pass2Log)
		}
	}
	if !strings.Contains(pass2Log, "direct dependency held-pkg@2.0.0") {
		t.Errorf("pass 2 log for #106 missing blocking reason:\n%s", pass2Log)
	}
}

func TestClampDependabotDoesNotRevertLockfileOnlyPRToBase(t *testing.T) {
	t.Run("yarn.lock lockfile-only bump to held direct dep blocks instead of reverting", func(t *testing.T) {
		env := newClampTestEnv(t, 20)
		fooBase := env.reg.add(t, "foo", "1.2.2", 60*day, nil)
		fooHeld := env.reg.add(t, "foo", "1.2.3", 1*day, nil)

		pkgJSON := `{"name":"app","version":"1.0.0","dependencies":{"foo":"^1.0.0"}}` + "\n"
		baseLock := fmt.Sprintf(`# yarn lockfile v1

foo@^1.0.0:
  version "1.2.2"
  resolved "https://registry.yarnpkg.com/foo/-/foo-1.2.2.tgz#%s"
  integrity %s
`, fooBase.shasum, fooBase.integrity)
		headLock := fmt.Sprintf(`# yarn lockfile v1


foo@^1.0.0:
  version "1.2.3"
  resolved "https://registry.yarnpkg.com/foo/-/foo-1.2.3.tgz#%s"
  integrity %s
`, fooHeld.shasum, fooHeld.integrity)

		env.gh.repos = []map[string]any{repo("mvdatacenter/app", false)}
		env.gh.prs["mvdatacenter/app"] = []pullRequest{
			makePR(95, dependabotLogin, "mvdatacenter/app", "mvdatacenter/app", "dependabot/npm_and_yarn/foo-1.2.3", "head-95", "base-95"),
		}
		env.gh.prFiles["mvdatacenter/app#95"] = []pullFile{
			{Filename: "yarn.lock", Status: "modified"},
		}
		env.gh.files["mvdatacenter/app@head-95:package.json"] = pkgJSON
		env.gh.files["mvdatacenter/app@head-95:yarn.lock"] = headLock
		env.gh.files["mvdatacenter/app@base-95:yarn.lock"] = baseLock

		if err := env.run.run(context.Background()); err != nil {
			t.Fatal(err)
		}
		if len(env.gh.refUpdates) != 0 {
			t.Fatalf("refUpdates = %+v, want 0 (must not revert lockfile-only PR to base)", env.gh.refUpdates)
		}
		c := env.gh.comments["mvdatacenter/app#95"]
		if len(c) != 1 {
			t.Fatalf("comments = %+v, want 1 blocking notice", c)
		}
		wantContains(t, c[0].Body, "<!-- via-maris-clamp: head=head-95 -->", "foo@1.2.3", "revert", "release-age hold until ")
	})

	t.Run("package-lock.json lockfile-only bump to held direct dep blocks instead of reverting", func(t *testing.T) {
		env := newClampTestEnv(t, 20)
		fooBase := env.reg.add(t, "foo", "1.2.2", 60*day, nil)
		fooHeld := env.reg.add(t, "foo", "1.2.3", 1*day, nil)

		pkgJSON := `{"name":"app","version":"1.0.0","dependencies":{"foo":"^1.0.0"}}` + "\n"
		baseLock, _ := marshalJSONNoEscape(map[string]any{
			"name": "app", "version": "1.0.0", "lockfileVersion": 3,
			"packages": map[string]any{
				"":                 map[string]any{"name": "app", "version": "1.0.0", "dependencies": map[string]string{"foo": "^1.0.0"}},
				"node_modules/foo": map[string]any{"version": "1.2.2", "resolved": "https://registry.npmjs.org/foo/-/foo-1.2.2.tgz", "integrity": fooBase.integrity},
			},
		})
		headLock, _ := marshalJSONNoEscape(map[string]any{
			"name": "app", "version": "1.0.0", "lockfileVersion": 3,
			"packages": map[string]any{
				"":                 map[string]any{"name": "app", "version": "1.0.0", "dependencies": map[string]string{"foo": "^1.0.0"}},
				"node_modules/foo": map[string]any{"version": "1.2.3", "resolved": "https://registry.npmjs.org/foo/-/foo-1.2.3.tgz", "integrity": fooHeld.integrity},
			},
		})

		env.gh.repos = []map[string]any{repo("mvdatacenter/app", false)}
		env.gh.prs["mvdatacenter/app"] = []pullRequest{
			makePR(96, dependabotLogin, "mvdatacenter/app", "mvdatacenter/app", "dependabot/npm_and_yarn/foo-1.2.3", "head-96", "base-96"),
		}
		env.gh.prFiles["mvdatacenter/app#96"] = []pullFile{
			{Filename: "package-lock.json", Status: "modified"},
		}
		env.gh.files["mvdatacenter/app@head-96:package.json"] = pkgJSON
		env.gh.files["mvdatacenter/app@head-96:package-lock.json"] = headLock
		env.gh.files["mvdatacenter/app@base-96:package-lock.json"] = baseLock

		if err := env.run.run(context.Background()); err != nil {
			t.Fatal(err)
		}
		if len(env.gh.refUpdates) != 0 {
			t.Fatalf("refUpdates = %+v, want 0 (must not revert lockfile-only PR to base)", env.gh.refUpdates)
		}
		c := env.gh.comments["mvdatacenter/app#96"]
		if len(c) != 1 {
			t.Fatalf("comments = %+v, want 1 blocking notice", c)
		}
		wantContains(t, c[0].Body, "<!-- via-maris-clamp: head=head-96 -->", "foo@1.2.3", "revert", "release-age hold until ")
	})

	t.Run("lockfile-only PR keeping a served bump still clamps a held shared dep", func(t *testing.T) {
		env := newClampTestEnv(t, 20)
		ocOld := env.reg.add(t, "openid-client", "6.8.8", 60*day, map[string]string{"jose": "^6.2.12"})
		ocNew := env.reg.add(t, "openid-client", "6.8.9", 35*day, map[string]string{"jose": "^6.2.15"})
		joseBase := env.reg.add(t, "jose", "6.2.14", 60*day, nil)
		env.reg.add(t, "jose", "6.2.15", 36*day, nil)
		joseHeld := env.reg.add(t, "jose", "6.3.0", 2*day, nil)

		pkgJSON := `{"name":"app","version":"1.0.0","dependencies":{"jose":"^6.2.14","openid-client":"^6.8.0"}}` + "\n"
		baseLock := fmt.Sprintf(`# yarn lockfile v1

jose@^6.2.12, jose@^6.2.14:
  version "6.2.14"
  resolved "https://registry.yarnpkg.com/jose/-/jose-6.2.14.tgz#%s"
  integrity %s

openid-client@^6.8.0:
  version "6.8.8"
  resolved "https://registry.yarnpkg.com/openid-client/-/openid-client-6.8.8.tgz#%s"
  integrity %s
  dependencies:
    jose "^6.2.12"
`, joseBase.shasum, joseBase.integrity, ocOld.shasum, ocOld.integrity)
		headLock := fmt.Sprintf(`# yarn lockfile v1

jose@^6.2.14, jose@^6.2.15:
  version "6.3.0"
  resolved "https://registry.yarnpkg.com/jose/-/jose-6.3.0.tgz#%s"
  integrity %s

openid-client@^6.8.0:
  version "6.8.9"
  resolved "https://registry.yarnpkg.com/openid-client/-/openid-client-6.8.9.tgz#%s"
  integrity %s
  dependencies:
    jose "^6.2.15"
`, joseHeld.shasum, joseHeld.integrity, ocNew.shasum, ocNew.integrity)

		env.gh.repos = []map[string]any{repo("mvdatacenter/app", false)}
		env.gh.prs["mvdatacenter/app"] = []pullRequest{
			makePR(97, dependabotLogin, "mvdatacenter/app", "mvdatacenter/app", "dependabot/npm_and_yarn/openid-client-6.8.9", "head-97", "base-97"),
		}
		env.gh.prFiles["mvdatacenter/app#97"] = []pullFile{
			{Filename: "yarn.lock", Status: "modified"},
		}
		env.gh.files["mvdatacenter/app@head-97:package.json"] = pkgJSON
		env.gh.files["mvdatacenter/app@head-97:yarn.lock"] = headLock
		env.gh.files["mvdatacenter/app@base-97:yarn.lock"] = baseLock

		if err := env.run.run(context.Background()); err != nil {
			t.Fatal(err)
		}
		if len(env.gh.refUpdates) != 1 {
			t.Fatalf("refUpdates = %+v, want 1 clamp commit preserving openid-client@6.8.9", env.gh.refUpdates)
		}
		after := fetchYarnLockTarballs(t, env.gw, env.gh.refUpdates[0].Files["yarn.lock"])
		if after["openid-client@6.8.9"] != http.StatusOK || after["jose@6.2.15"] != http.StatusOK || len(after) != 2 {
			t.Errorf("clamped tarballs = %v, want openid-client@6.8.9 and jose@6.2.15 served", after)
		}
	})

	t.Run("workspace manifest change under lockfile dir still commits clamp matching base versions", func(t *testing.T) {
		env := newClampTestEnv(t, 20)
		fooBase := env.reg.add(t, "foo", "1.2.2", 60*day, nil)
		fooHeld := env.reg.add(t, "foo", "1.2.3", 1*day, nil)

		rootPkgJSON := `{"name":"monorepo","private":true,"workspaces":["packages/*"],"dependencies":{"foo":"^1.0.0"}}` + "\n"
		baseLock, _ := marshalJSONNoEscape(map[string]any{
			"name": "monorepo", "version": "1.0.0", "lockfileVersion": 3,
			"packages": map[string]any{
				"":                 map[string]any{"name": "monorepo", "version": "1.0.0", "workspaces": []string{"packages/*"}, "dependencies": map[string]string{"foo": "^1.0.0"}},
				"packages/a":       map[string]any{"name": "a", "version": "1.0.0", "dependencies": map[string]string{"foo": "^1.2.0"}},
				"node_modules/foo": map[string]any{"version": "1.2.2", "resolved": "https://registry.npmjs.org/foo/-/foo-1.2.2.tgz", "integrity": fooBase.integrity},
			},
		})
		headLock, _ := marshalJSONNoEscape(map[string]any{
			"name": "monorepo", "version": "1.0.0", "lockfileVersion": 3,
			"packages": map[string]any{
				"":                 map[string]any{"name": "monorepo", "version": "1.0.0", "workspaces": []string{"packages/*"}, "dependencies": map[string]string{"foo": "^1.0.0"}},
				"packages/a":       map[string]any{"name": "a", "version": "1.0.0", "dependencies": map[string]string{"foo": "^1.2.2"}},
				"node_modules/foo": map[string]any{"version": "1.2.3", "resolved": "https://registry.npmjs.org/foo/-/foo-1.2.3.tgz", "integrity": fooHeld.integrity},
			},
		})

		env.gh.repos = []map[string]any{repo("mvdatacenter/app", false)}
		env.gh.prs["mvdatacenter/app"] = []pullRequest{
			makePR(98, dependabotLogin, "mvdatacenter/app", "mvdatacenter/app", "dependabot/npm_and_yarn/packages/a/foo-1.2.3", "head-98", "base-98"),
		}
		env.gh.prFiles["mvdatacenter/app#98"] = []pullFile{
			{Filename: "packages/a/package.json", Status: "modified"},
			{Filename: "package-lock.json", Status: "modified"},
		}
		env.gh.files["mvdatacenter/app@head-98:package.json"] = rootPkgJSON
		env.gh.files["mvdatacenter/app@head-98:package-lock.json"] = headLock
		env.gh.files["mvdatacenter/app@base-98:package-lock.json"] = baseLock

		if err := env.run.run(context.Background()); err != nil {
			t.Fatal(err)
		}
		if len(env.gh.refUpdates) != 1 || env.gh.refUpdates[0].Force {
			t.Fatalf("refUpdates = %+v, want 1 non-force clamp commit (comments: %+v)", env.gh.refUpdates, env.gh.comments["mvdatacenter/app#98"])
		}
		if c := env.gh.comments["mvdatacenter/app#98"]; len(c) != 0 {
			t.Fatalf("comments = %+v, want none when workspace package.json changed", c)
		}
		var clamped map[string]any
		if err := json.Unmarshal([]byte(env.gh.refUpdates[0].Files["package-lock.json"]), &clamped); err != nil {
			t.Fatal(err)
		}
		fooMeta := clamped["packages"].(map[string]any)["node_modules/foo"].(map[string]any)
		if fooMeta["version"] != "1.2.2" {
			t.Errorf("clamped foo = %+v, want 1.2.2", fooMeta)
		}
	})
}
