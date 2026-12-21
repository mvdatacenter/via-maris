package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path"
	"runtime"
	"strings"
	"testing"
	"time"
)

type fakeNPM struct {
	srv      *httptest.Server
	packages map[string]map[string]time.Duration
	tags     map[string]map[string]string
	base     string
}

func newFakeNPM(t *testing.T) *fakeNPM {
	f := &fakeNPM{packages: map[string]map[string]time.Duration{}, tags: map[string]map[string]string{}}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := strings.TrimPrefix(r.URL.Path, "/")
		if name, file, ok := strings.Cut(p, "/-/"); ok {
			if _, known := f.packages[name]; known {
				w.Write([]byte("tarball " + file))
				return
			}
		}
		if p == "-/npm/v1/security/advisories/bulk" {
			w.Write([]byte(`{}`))
			return
		}
		versions, ok := f.packages[p]
		if !ok {
			http.NotFound(w, r)
			return
		}
		doc := map[string]any{"name": p, "versions": map[string]any{}, "time": map[string]any{}, "dist-tags": f.tags[p]}
		base := f.base
		if base == "" {
			base = f.srv.URL
		}
		for v, age := range versions {
			doc["versions"].(map[string]any)[v] = map[string]any{
				"name": p, "version": v,
				"dist": map[string]any{"tarball": base + "/" + p + "/-/" + path.Base(p) + "-" + v + ".tgz"},
			}
			if age >= 0 {
				doc["time"].(map[string]any)[v] = ago(age)
			}
		}
		json.NewEncoder(w).Encode(doc)
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func npmUpstream(url string) Upstream {
	return Upstream{Name: "npm", Ecosystem: "npm", URL: url, Hold: Duration{7 * day}, Advisories: "malicious"}
}

// The acceptance case: an install of a version listed as malicious fails
// through the gateway, naming the package and the advisory.
func TestNPMTarballOfMaliciousVersionIsRefusedNamingTheAdvisory(t *testing.T) {
	reg := newFakeNPM(t)
	reg.packages["fsevents"] = map[string]time.Duration{"1.2.4": 2000 * day, "1.2.3": 2000 * day}
	env := newTestEnv(t, npmUpstream(reg.srv.URL))
	env.osv.set(t, "npm", osvJSON("MAL-2023-462", "npm", "fsevents", []string{"1.2.4"}))
	env.loadAdvisories()

	status, body := env.get("/npm/fsevents/-/fsevents-1.2.4.tgz")
	if status != http.StatusForbidden {
		t.Fatalf("status %d, want 403", status)
	}
	var msg struct{ Error string }
	json.Unmarshal([]byte(body), &msg)
	if msg.Error != "via-maris refused fsevents@1.2.4: listed as malicious by MAL-2023-462" {
		t.Errorf("refusal %q", msg.Error)
	}
	rec := env.lastRecord()
	if rec.Served || rec.Package != "fsevents" || rec.Version != "1.2.4" || rec.Kind != "artifact" || rec.Reason != "listed as malicious by MAL-2023-462" || rec.Client == "" {
		t.Errorf("record %+v", rec)
	}
	if p, err := time.Parse(time.RFC3339Nano, rec.Published); err != nil || time.Since(p).Round(time.Hour) != 2000*day {
		t.Errorf("published %q, want the upstream's time for 1.2.4, 2000 days ago", rec.Published)
	}

	status, body = env.get("/npm/fsevents/-/fsevents-1.2.3.tgz")
	if status != http.StatusOK || body != "tarball fsevents-1.2.3.tgz" {
		t.Errorf("unlisted version: %d %q", status, body)
	}
}

// A tarball request keeps only the tarball URLs and times of the packument,
// so the memory it holds does not grow with the readmes and manifests a large
// package's document carries.
func TestNPMTarballIndexHoldsOnlyTarballsAndTimes(t *testing.T) {
	raw := bigPackument(t, 2000)
	reg := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write(raw) }))
	t.Cleanup(reg.Close)
	env := newTestEnv(t, npmUpstream(reg.URL))
	up := npmUpstream(reg.URL)

	var doc npmTarballIndex
	before := liveHeap()
	status, err := env.g.decodePackument(context.Background(), &up, "big", &doc)
	held := liveHeap() - before
	if err != nil || status != http.StatusOK {
		t.Fatalf("decodePackument: %d %v", status, err)
	}
	if got := doc.Versions["1.0.7"].Dist.Tarball; got != "https://registry.example/big/-/big-1.0.7.tgz" {
		t.Errorf("tarball %q", got)
	}
	if npmPublished(map[string]any{"time": doc.Time}, "1.0.7").IsZero() {
		t.Errorf("no publication time for 1.0.7")
	}
	if held > int64(len(raw))/4 {
		t.Errorf("holding the index of a %d-byte packument took %d bytes, want under a quarter of the document", len(raw), held)
	}
	runtime.KeepAlive(doc)
}

func TestNPMTarballRefusesAPackumentWithAMalformedVersion(t *testing.T) {
	reg := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"versions": {"1.0.0": {"dist": {"tarball": "https://registry.example/odd/-/odd-1.0.0.tgz"}}, "1.0.1": {"dist": "oops"}}, "time": {"1.0.0": "2020-01-01T00:00:00Z"}}`))
	}))
	t.Cleanup(reg.Close)
	env := newTestEnv(t, npmUpstream(reg.URL))
	env.loadAdvisories()

	status, body := env.get("/npm/odd/-/odd-1.0.0.tgz")
	if status != http.StatusBadGateway {
		t.Fatalf("status %d, want 502: %s", status, body)
	}
	wantContains(t, body, "via-maris: odd: upstream answered with a document the gateway cannot read: json: cannot unmarshal string")
}

// bigPackument is a packument of n versions, each carrying its own 4 KiB
// readme and description, as a long-lived package's document does.
func bigPackument(t *testing.T, n int) []byte {
	versions, times := map[string]any{}, map[string]any{}
	for i := 0; i < n; i++ {
		v := fmt.Sprintf("1.0.%d", i)
		filler := strings.Repeat(v+" ", 4096/(len(v)+1))
		versions[v] = map[string]any{
			"name": "big", "version": v, "readme": filler, "description": filler,
			"dependencies": map[string]any{"a": "^1", "b": "^2", "c": "^3"},
			"dist":         map[string]any{"tarball": "https://registry.example/big/-/big-" + v + ".tgz", "integrity": filler[:88]},
		}
		times[v] = ago(100 * day)
	}
	raw, err := json.Marshal(map[string]any{"name": "big", "versions": versions, "time": times})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// liveHeap is the heap still reachable after a collection. A single collection
// left bigPackument's 20 MB of maps counted, so it runs two.
func liveHeap() int64 {
	runtime.GC()
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return int64(m.HeapAlloc)
}

func TestNPMPackumentMarksRefusedVersionsAndMovesTagsWithinTheirLine(t *testing.T) {
	reg := newFakeNPM(t)
	reg.packages["body-parser"] = map[string]time.Duration{"1.20.8": 100 * day, "1.20.9": day, "2.3.0": 50 * day, "2.4.0": day}
	reg.tags["body-parser"] = map[string]string{"latest": "2.4.0", "latest-1.x": "1.20.9"}
	reg.packages["@scope/held"] = map[string]time.Duration{"1.0.0": day}
	reg.tags["@scope/held"] = map[string]string{"latest": "1.0.0"}
	env := newTestEnv(t, npmUpstream(reg.srv.URL))
	env.loadAdvisories()

	status, body := env.get("/npm/body-parser")
	if status != http.StatusOK {
		t.Fatalf("status %d: %s", status, body)
	}
	var doc struct {
		Tags     map[string]string `json:"dist-tags"`
		Versions map[string]struct {
			Deprecated string
			Dist       struct{ Tarball string }
		}
	}
	if err := json.Unmarshal([]byte(body), &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Tags["latest"] != "2.3.0" || doc.Tags["latest-1.x"] != "1.20.8" {
		t.Errorf("dist-tags %v, want latest 2.3.0 and latest-1.x 1.20.8", doc.Tags)
	}
	wantContains(t, doc.Versions["1.20.9"].Deprecated, "via-maris refused body-parser@1.20.9: published ", "inside the 168h0m0s release-age hold until ")
	if doc.Versions["1.20.8"].Deprecated != "" {
		t.Errorf("1.20.8 deprecated: %q", doc.Versions["1.20.8"].Deprecated)
	}
	if want := env.srv.URL + "/npm/body-parser/-/body-parser-1.20.8.tgz"; doc.Versions["1.20.8"].Dist.Tarball != want {
		t.Errorf("tarball %q, want %q", doc.Versions["1.20.8"].Dist.Tarball, want)
	}

	// A scoped name reaches the upstream escaped; a tag with no allowed
	// version below it is dropped.
	status, body = env.get("/npm/" + url.PathEscape("@scope/held"))
	if status != http.StatusOK {
		t.Fatalf("scoped: %d %s", status, body)
	}
	doc.Tags = nil
	json.Unmarshal([]byte(body), &doc)
	if _, ok := doc.Tags["latest"]; ok {
		t.Errorf("dist-tags %v, want latest dropped", doc.Tags)
	}
}

func TestNPMPackumentLatestFollowsAPackageHold(t *testing.T) {
	reg := newFakeNPM(t)
	reg.packages["@vendor/cli"] = map[string]time.Duration{"1.0.0": 100 * day, "1.1.0": day}
	reg.tags["@vendor/cli"] = map[string]string{"latest": "1.1.0"}
	up := npmUpstream(reg.srv.URL)
	up.PackageHolds = []PackageHold{{Package: "@vendor/cli*", Hold: &Duration{0}, Reason: "current releases", Reviewed: "https://example.com/pr/4"}}
	env := newTestEnv(t, up)
	env.loadAdvisories()

	status, body := env.get("/npm/" + url.PathEscape("@vendor/cli"))
	if status != http.StatusOK {
		t.Fatalf("status %d: %s", status, body)
	}
	var doc struct {
		Tags     map[string]string `json:"dist-tags"`
		Versions map[string]struct{ Deprecated string }
	}
	if err := json.Unmarshal([]byte(body), &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Tags["latest"] != "1.1.0" || doc.Versions["1.1.0"].Deprecated != "" {
		t.Errorf("dist-tags %v, 1.1.0 deprecated %q; want latest 1.1.0 served", doc.Tags, doc.Versions["1.1.0"].Deprecated)
	}
}

func TestNPMRefusesWhatItCannotCheck(t *testing.T) {
	reg := newFakeNPM(t)
	reg.packages["left-pad"] = map[string]time.Duration{"1.3.0": 1000 * day, "0.0.1": -1}
	env := newTestEnv(t, npmUpstream(reg.srv.URL))

	status, body := env.get("/npm/left-pad/-/left-pad-1.3.0.tgz")
	if status != http.StatusForbidden {
		t.Fatalf("before advisories load: %d %s", status, body)
	}
	wantContains(t, body, "advisory data for npm has not loaded")

	env.loadAdvisories()
	status, body = env.get("/npm/left-pad/-/left-pad-0.0.1.tgz")
	if status != http.StatusForbidden {
		t.Fatalf("no publication time: %d", status)
	}
	wantContains(t, body, "the upstream gives no publication time")
	if rec := env.lastRecord(); rec.Published != "" {
		t.Errorf("published %q for a version the upstream gives no time for", rec.Published)
	}

	status, body = env.get("/npm/left-pad/-/other-9.9.9.tgz")
	if status != http.StatusForbidden {
		t.Fatalf("unlisted tarball: %d", status)
	}
	wantContains(t, body, "no version of the package lists this tarball")

	if status, _ = env.get("/npm/missing"); status != http.StatusNotFound {
		t.Errorf("unknown package: %d, want the upstream's 404", status)
	}
}

func TestNPMForwardsOnlyAuditAndPing(t *testing.T) {
	reg := newFakeNPM(t)
	env := newTestEnv(t, npmUpstream(reg.srv.URL))
	resp, err := http.Post(env.srv.URL+"/npm/-/npm/v1/security/advisories/bulk", "application/json", strings.NewReader(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("audit: %d", resp.StatusCode)
	}
	if status, _ := env.get("/npm/-/user/org.couchdb.user:someone"); status != http.StatusNotFound {
		t.Errorf("login endpoint: %d, want 404", status)
	}
	resp, err = http.Post(env.srv.URL+"/npm/left-pad", "application/json", strings.NewReader(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("publish: %d, want 405", resp.StatusCode)
	}
}

func TestHighestSemverBelow(t *testing.T) {
	vs := []string{"1.0.0", "1.2.0", "2.0.0-rc.1", "1.10.0", "bogus"}
	for _, c := range []struct {
		ceiling     string
		releaseOnly bool
		want        string
	}{
		{"2.0.0", true, "1.10.0"},
		{"2.0.0", false, "2.0.0-rc.1"},
		{"1.2.0", true, "1.0.0"},
		{"1.0.0", true, ""},
	} {
		if got := highestSemverBelow(vs, c.ceiling, c.releaseOnly); got != c.want {
			t.Errorf("highestSemverBelow(%s, %v) = %q, want %q", c.ceiling, c.releaseOnly, got, c.want)
		}
	}
}
