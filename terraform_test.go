package main

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const (
	providerAddress = "registry.terraform.io/example/cloud"
	providerModule  = "example.org/terraform-provider-cloud"
	providerPath    = "/go/terraform/" + providerAddress + "/"
)

func providerZip(t *testing.T) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	header := &zip.FileHeader{Name: "terraform-provider-cloud_v1.0.0"}
	header.SetMode(0755)
	f, err := zw.CreateHeader(header)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write([]byte("test provider")); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func terraformEnv(t *testing.T, origin http.Handler, platform string) *testEnv {
	t.Helper()
	srv := httptest.NewServer(origin)
	t.Cleanup(srv.Close)
	f := newFakeGoProxy(t)
	pin := PinnedFile{Name: platform, URL: srv.URL + "/cloud.zip", SHA256: fmt.Sprintf("%x", sha256.Sum256(providerZip(t)))}
	up := Upstream{
		Name: "go", Ecosystem: "Go", URL: f.proxy.URL, Index: f.index.URL, SumDB: f.sumdb.URL,
		IndexPoll: Duration{time.Minute}, IndexMaxAge: Duration{5 * time.Minute},
		Hold: Duration{7 * day}, Advisories: "malicious",
	}
	for i, age := range []time.Duration{10 * day, day, 8 * day} {
		up.Terraform = append(up.Terraform, TerraformRelease{
			Address: providerAddress, Module: providerModule, Version: fmt.Sprintf("1.%d.0", i),
			ModuleVersion: fmt.Sprintf("v1.%d.0", i),
			Published:     time.Now().Add(-age), Archives: []PinnedFile{pin},
		})
	}
	env := newTestEnv(t, up)
	env.osv.set(t, "Go", osvJSON("MAL-cloud", "Go", providerModule, []string{"v1.2.0"}))
	env.loadAdvisories()
	loadIndex(t, env)
	return env
}

func TestTerraformRejectsBeforeFetchingAndRechecksArchives(t *testing.T) {
	var calls atomic.Int32
	body := providerZip(t)
	env := terraformEnv(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.URL.RequestURI() != "/cloud.zip" {
			t.Errorf("origin saw %s", r.URL)
		}
		w.Write(body)
	}), "linux_amd64")

	if status, got := env.get(providerPath + "index.json"); status != 200 || strings.TrimSpace(got) != `{"versions":{"1.0.0":{}}}` {
		t.Fatalf("versions: %d %s", status, got)
	}
	for v, why := range map[string]string{"1.1.0": "release-age hold", "1.2.0": "MAL-cloud"} {
		for _, suffix := range []string{".json", "/linux_amd64.zip"} {
			status, got := env.get(providerPath + v + suffix)
			if status != http.StatusConflict {
				t.Fatalf("%s%s: %d %s", v, suffix, status, got)
			}
			wantContains(t, got, providerAddress+"@"+v, why)
			if rec := env.lastRecord(); rec.Served || rec.Package != providerModule || rec.Version != "v"+v || rec.Published == "" {
				t.Errorf("refusal: %+v", rec)
			}
		}
	}
	for _, path := range []string{
		"/go/terraform/other.example/example/cloud/index.json",
		providerPath + "2.0.0.json", providerPath + "1.0.0/other.zip",
		providerPath + "1.0.0/linux_amd64.zip/extra", providerPath + "v1.0.0.json",
		providerPath + "1.0.0%2flinux_amd64.zip", providerPath + "1.0.0/..%2fcloud.zip",
	} {
		if status, got := env.get(path); status != 404 {
			t.Errorf("%s: %d %q", path, status, got)
		}
	}
	status, got := env.get(providerPath + "1.0.0.json")
	want := fmt.Sprintf(`{"archives":{"linux_amd64":{"url":"1.0.0/linux_amd64.zip","hashes":["zh:%x"]}}}`, sha256.Sum256(body))
	if status != 200 || strings.TrimSpace(got) != want || calls.Load() != 0 {
		t.Fatalf("archives: %d %s, %d downloads", status, got, calls.Load())
	}
	path := providerPath + "1.0.0/linux_amd64.zip"
	if status, got := env.get(path + "?url=ignored"); status != 200 || got != string(body) {
		t.Fatalf("download: %d %q", status, got)
	}
	if rec := env.lastRecord(); !rec.Served || rec.Kind != "artifact" || rec.Ecosystem != "Go" || rec.Package != providerModule || rec.Version != "v1.0.0" {
		t.Errorf("artifact: %+v", rec)
	}
	env.osv.set(t, "Go", osvJSON("MAL-new", "Go", providerModule, []string{"1.0.0"}))
	env.loadAdvisories()
	if status, got := env.get(path); status != http.StatusConflict || !strings.Contains(got, "MAL-new") || calls.Load() != 1 {
		t.Fatalf("replayed URL: %d %q, %d downloads", status, got, calls.Load())
	}
}

func TestTerraformRejectsBadPinsAndMissingArchives(t *testing.T) {
	for _, c := range []struct {
		code, want   int
		body, reason string
	}{
		{200, 403, "replaced", "sha256"},
		{404, 404, "absent", "404"},
		{500, 500, "failed", "500"},
		{206, 502, "partial", "206"},
	} {
		env := terraformEnv(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(c.code)
			fmt.Fprint(w, c.body)
		}), "linux_amd64")
		status, got := env.get(providerPath + "1.0.0/linux_amd64.zip")
		if status != c.want || strings.Contains(got, c.body) {
			t.Errorf("%d: %d %q", c.code, status, got)
		}
		if rec := env.lastRecord(); rec.Served || !strings.Contains(rec.Reason, c.reason) {
			t.Errorf("archive failure: %+v", rec)
		}
	}
}

func TestTerraformOversizedArchive(t *testing.T) {
	env := terraformEnv(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Length", fmt.Sprint(maxPinnedBytes+1))
		fmt.Fprint(w, "oversized")
	}), "linux_amd64")
	status, got := env.get(providerPath + "1.0.0/linux_amd64.zip")
	if status != 403 || strings.Contains(got, "oversized") || !strings.Contains(env.lastRecord().Reason, "larger than") {
		t.Fatalf("declared size: %d %q", status, got)
	}
}

type overlapWriter struct {
	*httptest.ResponseRecorder
	duringWrite func()
}

func (w overlapWriter) Write(p []byte) (int, error) {
	w.duringWrite()
	return w.ResponseRecorder.Write(p)
}

func TestTerraformSharedArchiveLimit(t *testing.T) {
	body := providerZip(t)
	env := terraformEnv(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.(http.Flusher).Flush()
		w.Write(body)
	}), "linux_amd64")
	path := providerPath + "1.0.0/linux_amd64.zip"
	env.g.pinLimit = int64(len(body) - 1)
	if status, got := env.get(path); status != 403 || strings.Contains(got, "test provider") || !strings.Contains(env.lastRecord().Reason, "larger than") {
		t.Fatalf("chunked oversized ZIP: %d %q", status, got)
	}
	env.g.pinLimit++
	out := httptest.NewRecorder()
	overlapped := false
	env.g.handler().ServeHTTP(overlapWriter{out, func() {
		overlapped = true
		status, got := env.get(path)
		if status != 503 || strings.Contains(got, "test provider") || env.lastRecord().Served || !strings.Contains(env.lastRecord().Reason, "other downloads") {
			t.Fatalf("overlapping ZIP: %d %q", status, got)
		}
	}}, httptest.NewRequest(http.MethodGet, path, nil))
	if !overlapped || out.Code != 200 || !bytes.Equal(out.Body.Bytes(), body) || env.g.pinBytes.Load() != 0 {
		t.Fatalf("at the size limit: %d %q, %d bytes retained", out.Code, out.Body, env.g.pinBytes.Load())
	}
	if status, got := env.get(path); status != 200 || got != string(body) {
		t.Fatalf("after release: %d %q", status, got)
	}
}

type indexTransport func(*http.Request) (*http.Response, error)

func (f indexTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func TestTerraformIndexRefreshDeadline(t *testing.T) {
	for _, tail := range []string{"index.json", "1.0.0.json", "1.0.0/linux_amd64.zip"} {
		env := terraformEnv(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
			t.Error("fetched after an incomplete refresh")
		}), "linux_amd64")
		ix := env.g.goIdx["go"]
		var first time.Time
		var calls atomic.Int32
		ix.client = &http.Client{Transport: indexTransport(func(req *http.Request) (*http.Response, error) {
			deadline, ok := req.Context().Deadline()
			if !ok || time.Until(deadline) > ix.maxAge {
				t.Errorf("%s: missing overall index deadline", tail)
			}
			if calls.Add(1) == 1 {
				first = deadline
				line := fmt.Sprintf(`{"Path":"example.org/other","Version":"v1.0.0","Timestamp":%q}`+"\n", ago(day))
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(strings.Repeat(line, indexPage)))}, nil
			}
			if !deadline.Equal(first) {
				t.Errorf("%s: deadline moved between pages", tail)
			}
			return nil, fmt.Errorf("index interrupted")
		})}
		if status, got := env.get(providerPath + tail); status != 503 || calls.Load() != 2 || env.lastRecord().Served {
			t.Fatalf("%s: %d %q, %d pages", tail, status, got, calls.Load())
		}
	}
}

func TestTerraformRecordsInterruptedDownloads(t *testing.T) {
	for _, tc := range []struct {
		name, reason string
		origin       http.HandlerFunc
	}{
		{"disconnect", "could not be fetched", func(http.ResponseWriter, *http.Request) {
			panic(http.ErrAbortHandler)
		}},
		{"short body", "could not be read", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Length", "10")
			fmt.Fprint(w, "short")
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := terraformEnv(t, tc.origin, "linux_amd64")
			status, got := env.get(providerPath + "1.0.0/linux_amd64.zip")
			if status != http.StatusBadGateway || strings.Contains(got, "short") {
				t.Fatalf("interrupted download: %d %q", status, got)
			}
			rec := env.lastRecord()
			if rec.Served || rec.Kind != "artifact" || rec.Package != providerModule || rec.Version != "v1.0.0" || rec.Published == "" || !strings.Contains(rec.Reason, tc.reason) {
				t.Errorf("interrupted download: %+v", rec)
			}
		})
	}
}

func TestTerraformUpdatesTheIndexBeforeAdmission(t *testing.T) {
	row := func(at string) string {
		return fmt.Sprintf(`{"Path":%q,"Version":"v1.0.0","Timestamp":%q}`+"\n", providerModule, at)
	}
	for _, tc := range []struct {
		name, entry, reason string
		status              int
	}{
		{"new index entry", row(ago(0)), "release-age hold", 409},
		{"broken index", "unavailable", "502 Bad Gateway", 503},
		{"bad entry", "{", "invalid Go index page", 503},
		{"incomplete entry", "{}", "invalid Go index page", 503},
		{"partial page", row(ago(0)) + "{", "invalid Go index page", 503},
		{"stalled page", "", "page did not advance", 503},
		{"oversized page", strings.Repeat(row(ago(0)), indexPage+1), "invalid Go index page", 503},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var polls atomic.Int32
			index := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if polls.Add(1) > 1 || tc.entry == "unavailable" {
					w.WriteHeader(http.StatusBadGateway)
					return
				}
				if tc.name == "stalled page" {
					fmt.Fprint(w, strings.Repeat(row(r.URL.Query().Get("since")), indexPage))
					return
				}
				fmt.Fprint(w, tc.entry)
			}))
			t.Cleanup(index.Close)
			for _, tail := range []string{"index.json", "1.0.0.json", "1.0.0/linux_amd64.zip"} {
				env := terraformEnv(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
					t.Error("fetched archive before resolving the index miss")
				}), "linux_amd64")
				env.g.goIdx["go"].base = index.URL
				polls.Store(0)
				status, got := env.get(providerPath + tail)
				if polls.Load() != 1 {
					t.Errorf("%s: %d refreshes", tail, polls.Load())
				}
				if _, ok := env.g.goIdx["go"].firstSeen(providerModule, "v1.0.0"); tc.status == 503 && ok {
					t.Errorf("%s: published a module from an invalid index page", tail)
				}
				if tail == "index.json" && tc.status == 409 {
					if status != 200 || strings.TrimSpace(got) != `{"versions":{}}` {
						t.Errorf("index: %d %q", status, got)
					}
				} else if status != tc.status || env.lastRecord().Served || !strings.Contains(got, tc.reason) {
					t.Errorf("%s: %d %q", tail, status, got)
				}
				if strings.HasSuffix(tail, ".zip") {
					if rec := env.lastRecord(); rec.Kind != "artifact" || rec.Package != providerModule || rec.Version != "v1.0.0" {
						t.Errorf("refused ZIP: %+v", rec)
					}
				}
			}
		})
	}
}

func TestTerraformLegacyModuleAdvisories(t *testing.T) {
	env := terraformEnv(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("fetched a blocked legacy release")
	}), "linux_amd64")
	up := &env.g.cfg.Upstreams[0]
	p := &up.Terraform[0]
	p.Version, p.ModuleVersion = "2.0.0", "v2.0.0+incompatible"
	if err := up.validateTerraform(); err != nil {
		t.Fatal(err)
	}
	for _, listed := range []string{"v2.0.0+incompatible", "2.0.0+incompatible", "v2.0.0", "2.0.0"} {
		env.osv.set(t, "Go", osvJSON("MAL-legacy", "Go", providerModule, []string{listed}))
		env.loadAdvisories()
		for _, tail := range []string{"2.0.0.json", "2.0.0/linux_amd64.zip"} {
			status, got := env.get(providerPath + tail)
			if status != 409 || !strings.Contains(got, "MAL-legacy") || env.lastRecord().Version != p.ModuleVersion {
				t.Errorf("advisory %s on %s: %d %s", listed, tail, status, got)
			}
		}
	}
	env.osv.set(t, "Go")
	env.loadAdvisories()
	f := newFakeGoProxy(t)
	f.versions[providerModule+"@"+p.ModuleVersion] = time.Now()
	env.g.goIdx["go"].base = f.index.URL
	if status, got := env.get(providerPath + "2.0.0.json"); status != 409 || !strings.Contains(got, "release-age hold") || env.lastRecord().Version != p.ModuleVersion {
		t.Fatalf("legacy hold: %d %q", status, got)
	}
}

func TestTerraformSelectsArchiveByReleaseAndPlatform(t *testing.T) {
	env := terraformEnv(t, http.NotFoundHandler(), "linux_amd64")
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, r.URL.Path)
	}))
	t.Cleanup(origin.Close)
	releases := env.g.cfg.Upstreams[0].Terraform[:2]
	for i := range releases {
		p := &releases[i]
		if i == 1 {
			p.Version, p.ModuleVersion = "2.0.0", "v2.0.0+incompatible"
		}
		p.Published = time.Now().Add(-10 * day)
		p.Archives = nil
		for _, platform := range []string{"linux_amd64", "linux_arm64"} {
			path := "/origin/" + p.Version + "/" + platform
			p.Archives = append(p.Archives, PinnedFile{Name: platform, URL: origin.URL + path, SHA256: fmt.Sprintf("%x", sha256.Sum256([]byte(path)))})
		}
	}
	for _, p := range releases {
		status, got := env.get(providerPath + p.Version + ".json")
		var meta struct{ Archives map[string]terraformArchive }
		if status != 200 || json.Unmarshal([]byte(got), &meta) != nil || len(meta.Archives) != len(p.Archives) {
			t.Fatalf("archives for %s: %d %s", p.Version, status, got)
		}
		for _, pin := range p.Archives {
			archive := meta.Archives[pin.Name]
			if archive.URL != p.Version+"/"+pin.Name+".zip" || len(archive.Hashes) != 1 || archive.Hashes[0] != "zh:"+pin.SHA256 {
				t.Fatalf("metadata for %s: %+v", pin.URL, archive)
			}
			if code, data := env.get(providerPath + archive.URL); code != 200 || data != strings.TrimPrefix(pin.URL, origin.URL) || env.lastRecord().Version != p.ModuleVersion {
				t.Fatalf("download for %s: %d %q", pin.URL, code, data)
			}
		}
	}
}

func TestTerraformUsesLatestPublicationAcrossGoVersions(t *testing.T) {
	env := terraformEnv(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("fetched inside the hold")
	}), "linux_amd64")
	p := &env.g.cfg.Upstreams[0].Terraform[0]
	p.Version, p.ModuleVersion = "2.0.0", "v2.0.0+incompatible"
	ix := env.g.goIdx["go"]
	recent := time.Now().UTC().Add(-day)
	older := recent.Add(-9 * day)
	for _, tc := range []struct {
		name                 string
		release, tag, legacy time.Time
	}{
		{"release", recent, older, older},
		{"tag", older, recent, older},
		{"legacy", older, older, recent},
	} {
		p.Published = tc.release
		ix.mu.Lock()
		ix.seen[p.Module+"@v2.0.0"] = tc.tag
		ix.seen[p.Module+"@"+p.ModuleVersion] = tc.legacy
		ix.mu.Unlock()
		for _, tail := range []string{"2.0.0.json", "2.0.0/linux_amd64.zip"} {
			status, got := env.get(providerPath + tail)
			rec := env.lastRecord()
			if status != 409 || !strings.Contains(got, "release-age hold") || rec.Served || rec.Published != recent.Format(time.RFC3339Nano) {
				t.Fatalf("%s on %s: %d %q, %+v", tc.name, tail, status, got, rec)
			}
		}
	}
}

func TestTerraformHoldsFromTheLaterDateAndFailsClosed(t *testing.T) {
	env := terraformEnv(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("fetched a refused artifact")
	}), "linux_amd64")
	ix := env.g.goIdx["go"]
	ix.mu.Lock()
	ix.seen[providerModule+"@v1.0.0"] = time.Now().Add(-day)
	ix.mu.Unlock()
	if status, got := env.get(providerPath + "index.json"); status != 200 || strings.TrimSpace(got) != `{"versions":{}}` {
		t.Fatalf("all versions blocked: %d %s", status, got)
	}
	if status, got := env.get(providerPath + "1.0.0.json"); status != 409 || !strings.Contains(got, "release-age hold") {
		t.Fatalf("later module date: %d %s", status, got)
	}
	check := func(why string) {
		t.Helper()
		for _, tail := range []string{"index.json", "1.0.0.json", "1.0.0/linux_amd64.zip"} {
			if status, got := env.get(providerPath + tail); status != 503 || !strings.Contains(got, why) || env.lastRecord().Served {
				t.Errorf("%s: %d %s, want 503 with %s", tail, status, got, why)
			}
		}
	}
	ix.mu.Lock()
	ix.polled = time.Now().Add(-day)
	ix.mu.Unlock()
	check("Go index")
	loadIndex(t, env)
	env.g.db.mu.Lock()
	env.g.db.eco["Go"].loaded = time.Now().Add(-day)
	env.g.db.mu.Unlock()
	check("advisory data")
	env.loadAdvisories()
	env.g.records.mu.Lock()
	env.g.records.pending[0].at = time.Now().Add(-day)
	env.g.records.mu.Unlock()
	check("decision records")
}

func TestTerraformConfigAndProxy(t *testing.T) {
	setExampleKeys(t)
	reject := func(t *testing.T, edit func(map[string]any)) {
		t.Helper()
		path := writeVariant(t, edit)
		if _, err := loadConfig(path); err == nil {
			t.Fatal("accepted invalid release")
		}
		if _, err := loadRefusedSet(path, "unfronted-registries.example.json"); err == nil {
			t.Fatal("proxy accepted invalid release")
		}
	}
	t.Run("empty list", func(t *testing.T) {
		reject(t, func(c map[string]any) { upstreamAt(c, 2)["terraform"] = []any{} })
	})
	t.Run("non-Go upstream", func(t *testing.T) {
		reject(t, func(c map[string]any) { upstreamAt(c, 0)["terraform"] = upstreamAt(c, 2)["terraform"] })
	})
	t.Run("duplicate release", func(t *testing.T) {
		reject(t, func(c map[string]any) {
			up := upstreamAt(c, 2)
			p := up["terraform"].([]any)[0]
			up["terraform"] = []any{p, p}
		})
	})
	archive := func(p map[string]any) map[string]any { return p["archives"].([]any)[0].(map[string]any) }
	for name, edit := range map[string]func(map[string]any){
		"missing module":            func(p map[string]any) { delete(p, "module") },
		"invalid module":            func(p map[string]any) { p["module"] = "example.org/../bad" },
		"missing module version":    func(p map[string]any) { delete(p, "moduleVersion") },
		"mismatched module version": func(p map[string]any) { p["moduleVersion"] = "v1.1.1" },
		"arbitrary suffix":          func(p map[string]any) { p["moduleVersion"] = "v3.7.2+other" },
		"legacy suffix on v1":       func(p map[string]any) { p["version"], p["moduleVersion"] = "1.0.0", "v1.0.0+incompatible" },
		"bad address":               func(p map[string]any) { p["address"] = "registry.example/../bad" },
		"bad version":               func(p map[string]any) { p["version"] = "1.0.0/other" },
		"module tag":                func(p map[string]any) { p["version"] = "v1.0.0" },
		"build metadata":            func(p map[string]any) { p["version"] = "1.0.0+build" },
		"undated":                   func(p map[string]any) { delete(p, "published") },
		"malformed date":            func(p map[string]any) { p["published"] = "yesterday" },
		"no archives":               func(p map[string]any) { p["archives"] = []any{} },
		"repeated platform":         func(p map[string]any) { p["archives"] = []any{archive(p), archive(p)} },
		"bad platform":              func(p map[string]any) { archive(p)["name"] = "../linux_amd64" },
		"bad url":                   func(p map[string]any) { archive(p)["url"] = "file:///tmp/file" },
		"malformed url":             func(p map[string]any) { archive(p)["url"] = "https://example.org/%zz" },
		"missing host":              func(p map[string]any) { archive(p)["url"] = "https://:443/cloud.zip" },
		"credentials":               func(p map[string]any) { archive(p)["url"] = "https://user:example@example.org/cloud.zip" },
		"query":                     func(p map[string]any) { archive(p)["url"] = "https://example.org/cloud.zip?other" },
		"empty query":               func(p map[string]any) { archive(p)["url"] = "https://example.org/cloud.zip?" },
		"fragment":                  func(p map[string]any) { archive(p)["url"] = "https://example.org/cloud.zip#other" },
		"empty fragment":            func(p map[string]any) { archive(p)["url"] = "https://example.org/cloud.zip#" },
		"missing digest":            func(p map[string]any) { delete(archive(p), "sha256") },
		"bad digest":                func(p map[string]any) { archive(p)["sha256"] = strings.Repeat("A", 64) },
		"direct archive":            func(p map[string]any) { archive(p)["allowWebProxy"] = true },
	} {
		t.Run(name, func(t *testing.T) {
			reject(t, func(c map[string]any) {
				edit(upstreamAt(c, 2)["terraform"].([]any)[0].(map[string]any))
			})
		})
	}
	set, err := loadRefusedSet("config.example.json", writeFile(t, t.TempDir(), "empty.json", `{"registries":[]}`))
	if err != nil || set["registry.terraform.io"] == "" || set["releases.hashicorp.com"] == "" {
		t.Fatalf("missing proxy refusals: %v %v", set, err)
	}
}

func TestTerraformRefreshesMissingGoSpelling(t *testing.T) {
	for _, tc := range []struct{ cached, missing string }{
		{"v2.0.0", "v2.0.0+incompatible"},
		{"v2.0.0+incompatible", "v2.0.0"},
	} {
		for _, tail := range []string{"index.json", "2.0.0.json", "2.0.0/linux_amd64.zip"} {
			env := terraformEnv(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
				t.Error("fetched despite a newly indexed alternate version")
			}), "linux_amd64")
			up := &env.g.cfg.Upstreams[0]
			up.Terraform = up.Terraform[:1]
			p := &up.Terraform[0]
			p.Version, p.ModuleVersion = "2.0.0", tc.cached
			ix := env.g.goIdx["go"]
			ix.mu.Lock()
			ix.seen[providerModule+"@"+tc.cached] = p.Published
			ix.mu.Unlock()
			index := newFakeGoProxy(t)
			recent := time.Now().UTC().Add(-day)
			index.versions[providerModule+"@"+tc.missing] = recent
			ix.base = index.index.URL
			status, got := env.get(providerPath + tail)
			if tail == "index.json" {
				if status != 200 || strings.TrimSpace(got) != `{"versions":{}}` {
					t.Errorf("cached %s: %d %s", tc.cached, status, got)
				}
			} else if rec := env.lastRecord(); status != 409 || rec.Served || rec.Version != tc.cached || rec.Published != recent.Format(time.RFC3339Nano) {
				t.Errorf("cached %s on %s: %d %+v", tc.cached, tail, status, rec)
			}
		}
	}
}

type interruptedWriter struct {
	http.ResponseWriter
	n   int
	err error
}

func (w interruptedWriter) Write([]byte) (int, error) { return w.n, w.err }

func TestTerraformRecordsOnlyCompleteResponses(t *testing.T) {
	body := providerZip(t)
	env := terraformEnv(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Write(body)
	}), "linux_amd64")
	pin := env.g.cfg.Upstreams[0].Terraform[0].Archives[0]
	files := newTestEnv(t, Upstream{Name: "files", Ecosystem: "files", Pinned: []PinnedFile{pin}})
	for _, tc := range []struct {
		e          *testEnv
		path, kind string
	}{
		{env, providerPath + "index.json", "metadata"},
		{env, providerPath + "1.0.0.json", "metadata"},
		{env, providerPath + "1.0.0/linux_amd64.zip", "artifact"},
		{files, "/files/" + pin.Name, "artifact"},
	} {
		h := tc.e.g.handler()
		for _, w := range []interruptedWriter{
			{httptest.NewRecorder(), 0, io.ErrClosedPipe},
			{httptest.NewRecorder(), 1, io.ErrClosedPipe},
			{httptest.NewRecorder(), 1, nil},
		} {
			before := tc.e.g.records.served.Load()
			h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, tc.path, nil))
			rec := tc.e.lastRecord()
			if rec.Served || rec.Kind != tc.kind || !strings.Contains(rec.Reason, "client") || tc.e.g.records.served.Load() != before || tc.e.g.pinBytes.Load() != 0 {
				t.Errorf("interrupted %s after %d bytes: %+v", tc.path, w.n, rec)
			}
		}
		out := httptest.NewRecorder()
		h.ServeHTTP(out, httptest.NewRequest(http.MethodHead, tc.path, nil))
		if rec := tc.e.lastRecord(); rec.Kind != "metadata" || !rec.Served || out.Body.Len() != 0 || out.Header().Get("Content-Length") == "" {
			t.Errorf("HEAD %s: %+v", tc.path, rec)
		}
	}
}

func TestTerraformMetadataEncodingFailure(t *testing.T) {
	env := terraformEnv(t, http.NotFoundHandler(), "linux_amd64")
	data := "{\"versions\":{}}\n"
	res := interruptedWriter{httptest.NewRecorder(), len(data), io.ErrClosedPipe}
	req := httptest.NewRequest(http.MethodGet, providerPath+"index.json", nil)
	env.g.sendTerraform(res, req, &env.g.cfg.Upstreams[0], providerAddress, "", verdict{Served: true}, terraformMetadata{Versions: map[string]struct{}{}})
	if rec := env.lastRecord(); rec.Served || rec.Kind != "metadata" || !strings.Contains(rec.Reason, io.ErrClosedPipe.Error()) {
		t.Errorf("encoder write failure: %+v", rec)
	}
}

func TestTerraformRejectsInvalidRefreshState(t *testing.T) {
	for _, cause := range []string{"before cursor", "future", "advisory data"} {
		for _, tail := range []string{"index.json", "1.0.0.json", "1.0.0/linux_amd64.zip"} {
			env := terraformEnv(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
				t.Error("fetched with an invalid policy source")
			}), "linux_amd64")
			up := &env.g.cfg.Upstreams[0]
			up.Terraform = up.Terraform[:1]
			ix := env.g.goIdx["go"]
			recent := time.Now().UTC().Add(-day)
			ix.mu.Lock()
			ix.last = recent
			ix.seen[providerModule+"@v1.0.0"] = recent
			polled := ix.polled
			ix.mu.Unlock()
			ix.client = &http.Client{Transport: indexTransport(func(req *http.Request) (*http.Response, error) {
				var page bytes.Buffer
				if cause == "advisory data" {
					env.g.db.mu.Lock()
					env.g.db.eco["Go"].loaded = time.Now().Add(-day)
					env.g.db.mu.Unlock()
				} else {
					at := recent.Add(-9 * day)
					if cause == "future" {
						at = time.Now().Add(day)
					}
					fmt.Fprintf(&page, `{"Path":"example.org/other","Version":"v1.0.0","Timestamp":%q}`+"\n", ago(0))
					fmt.Fprintf(&page, `{"Path":%q,"Version":"v1.0.0","Timestamp":%q}`, providerModule, at.Format(time.RFC3339Nano))
				}
				return &http.Response{StatusCode: 200, Body: io.NopCloser(&page)}, nil
			})}
			status, got := env.get(providerPath + tail)
			if status != 503 || env.lastRecord().Served || !strings.Contains(got, cause) {
				t.Errorf("%s on %s: %d %q", cause, tail, status, got)
			}
			ix.mu.RLock()
			if cause != "advisory data" && (!ix.last.Equal(recent) || !ix.polled.Equal(polled) || len(ix.seen) != 1 || !ix.seen[providerModule+"@v1.0.0"].Equal(recent)) {
				t.Errorf("%s on %s changed the cursor, poll time or entries", cause, tail)
			}
			ix.mu.RUnlock()
		}
	}
}

func TestPinnedFileRejectedReservationsLeaveRoom(t *testing.T) {
	g := &gateway{pinLimit: 1024}
	active := pinBuffer{g: g}
	if _, err := active.Write([]byte{1}); err != nil {
		t.Fatal(err)
	}
	start := make(chan struct{})
	var group sync.WaitGroup
	for range 2 {
		group.Go(func() {
			other := pinBuffer{g: g}
			full := make([]byte, g.pinLimit)
			<-start
			for range full {
				if n, err := other.Write(full); err != errPinBusy || n != 0 || g.pinBytes.Load() > g.pinLimit {
					t.Errorf("failed reservation changed capacity: %d %v", n, err)
					return
				}
			}
		})
	}
	close(start)
	for i := int64(1); i < g.pinLimit; i++ {
		if _, err := active.Write([]byte{1}); err != nil {
			t.Errorf("byte %d should fit: %v", i+1, err)
			break
		}
	}
	group.Wait()
	if got := g.pinBytes.Load(); got != g.pinLimit {
		t.Errorf("reserved %d bytes, want %d", got, g.pinLimit)
	}
}
