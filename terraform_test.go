package main

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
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
			Published: time.Now().Add(-age), Archives: []PinnedFile{pin},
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
		"missing module":    func(p map[string]any) { delete(p, "module") },
		"invalid module":    func(p map[string]any) { p["module"] = "example.org/../bad" },
		"bad address":       func(p map[string]any) { p["address"] = "registry.example/../bad" },
		"bad version":       func(p map[string]any) { p["version"] = "1.0.0/other" },
		"module tag":        func(p map[string]any) { p["version"] = "v1.0.0" },
		"build metadata":    func(p map[string]any) { p["version"] = "1.0.0+build" },
		"undated":           func(p map[string]any) { delete(p, "published") },
		"malformed date":    func(p map[string]any) { p["published"] = "yesterday" },
		"no archives":       func(p map[string]any) { p["archives"] = []any{} },
		"repeated platform": func(p map[string]any) { p["archives"] = []any{archive(p), archive(p)} },
		"bad platform":      func(p map[string]any) { archive(p)["name"] = "../linux_amd64" },
		"bad url":           func(p map[string]any) { archive(p)["url"] = "file:///tmp/file" },
		"malformed url":     func(p map[string]any) { archive(p)["url"] = "https://example.org/%zz" },
		"missing host":      func(p map[string]any) { archive(p)["url"] = "https://:443/cloud.zip" },
		"credentials":       func(p map[string]any) { archive(p)["url"] = "https://user:example@example.org/cloud.zip" },
		"query":             func(p map[string]any) { archive(p)["url"] = "https://example.org/cloud.zip?other" },
		"empty query":       func(p map[string]any) { archive(p)["url"] = "https://example.org/cloud.zip?" },
		"fragment":          func(p map[string]any) { archive(p)["url"] = "https://example.org/cloud.zip#other" },
		"empty fragment":    func(p map[string]any) { archive(p)["url"] = "https://example.org/cloud.zip#" },
		"missing digest":    func(p map[string]any) { delete(archive(p), "sha256") },
		"bad digest":        func(p map[string]any) { archive(p)["sha256"] = strings.Repeat("A", 64) },
		"direct archive":    func(p map[string]any) { archive(p)["allowWebProxy"] = true },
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
