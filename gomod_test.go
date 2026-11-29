package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// fakeGoProxy is a module proxy and its index. Each version has the time
// the proxy first served it; a version with a zero time is one the proxy has
// not fetched yet but can.
type fakeGoProxy struct {
	proxy, index, sumdb *httptest.Server
	versions            map[string]time.Time // "module@version", unescaped
}

func newFakeGoProxy(t *testing.T) *fakeGoProxy {
	f := &fakeGoProxy{versions: map[string]time.Time{}}
	f.proxy = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := strings.TrimPrefix(r.URL.Path, "/")
		cachedOnly := false
		if rest, ok := strings.CutPrefix(p, "cached-only/"); ok {
			p, cachedOnly = rest, true
		}
		modEsc, tail, _ := strings.Cut(p, "/@")
		mod, _ := unescapeModule(modEsc)
		switch {
		case tail == "v/list":
			for k, first := range f.versions {
				if m, v, _ := strings.Cut(k, "@"); m == mod && !first.IsZero() {
					fmt.Fprintln(w, v)
				}
			}
		case strings.HasPrefix(tail, "v/"):
			file := strings.TrimPrefix(tail, "v/")
			ver := file[:strings.LastIndex(file, ".")]
			first, ok := f.versions[mod+"@"+ver]
			if !ok || (cachedOnly && first.IsZero()) {
				http.Error(w, "not found", http.StatusNotFound)
				return
			}
			fmt.Fprintf(w, "%s %s", mod, file)
		default:
			http.NotFound(w, r)
		}
	}))
	f.index = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		since, _ := time.Parse(time.RFC3339Nano, r.URL.Query().Get("since"))
		for k, first := range f.versions {
			if first.IsZero() || first.Before(since) {
				continue
			}
			m, v, _ := strings.Cut(k, "@")
			json.NewEncoder(w).Encode(map[string]any{"Path": m, "Version": v, "Timestamp": first})
		}
	}))
	f.sumdb = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "sumdb %s", r.URL.Path)
	}))
	t.Cleanup(f.proxy.Close)
	t.Cleanup(f.index.Close)
	t.Cleanup(f.sumdb.Close)
	return f
}

func goEnv(t *testing.T, f *fakeGoProxy, entries ...string) *testEnv {
	t.Helper()
	env := newTestEnv(t, Upstream{
		Name: "go", Ecosystem: "Go", URL: f.proxy.URL, Index: f.index.URL, SumDB: f.sumdb.URL,
		IndexPoll: Duration{time.Minute}, IndexMaxAge: Duration{5 * time.Minute},
		Hold: Duration{7 * day}, Advisories: "malicious",
	})
	env.osv.set(t, "Go", entries...)
	env.loadAdvisories()
	return env
}

func loadIndex(t *testing.T, env *testEnv) *goIndex {
	t.Helper()
	ix := env.g.goIdx["go"]
	ix.begin(time.Now())
	if err := ix.read(context.Background()); err != nil {
		t.Fatal(err)
	}
	return ix
}

func TestGoRefusesWhileTheIndexWindowIsNotCurrent(t *testing.T) {
	f := newFakeGoProxy(t)
	env := goEnv(t, f)
	status, body := env.get("/go/example.com/mod/@v/list")
	if status != http.StatusServiceUnavailable {
		t.Fatalf("%d %s", status, body)
	}
	wantContains(t, body, "the Go index window has not loaded")
	if got := env.g.notReady(); len(got) != 1 || got[0] != "go index" {
		t.Errorf("notReady %v", got)
	}

	ix := loadIndex(t, env)
	if got := env.g.notReady(); len(got) != 0 {
		t.Errorf("notReady after loading %v", got)
	}
	ix.mu.Lock()
	ix.polled = time.Now().Add(-6 * time.Minute)
	ix.mu.Unlock()
	_, body = env.get("/go/example.com/mod/@v/list")
	wantContains(t, body, "the Go index was last read 6m0s ago, past the 5m0s bound")
}

func TestGoChecksEachVersionByWhenTheProxyFirstServedIt(t *testing.T) {
	f := newFakeGoProxy(t)
	f.versions["example.com/Mod@v1.0.0"] = time.Now().Add(-30 * day)  // before the window
	f.versions["example.com/Mod@v1.1.0"] = time.Now().Add(-time.Hour) // inside the hold
	f.versions["example.com/Mod@v1.2.0"] = time.Time{}                // never fetched yet
	f.versions["github.com/boltdb-go/bolt@v1.3.1"] = time.Now().Add(-30 * day)
	f.versions["github.com/boltdb-go/bolt@v1.3.2"] = time.Now().Add(-time.Hour)
	env := goEnv(t, f, osvJSON("MAL-2025-2545", "Go", "github.com/boltdb-go/bolt", []string{"v1.3.1", "v1.3.2"}))
	loadIndex(t, env)

	status, body := env.get("/go/example.com/!mod/@v/v1.0.0.zip")
	if status != http.StatusOK || body != "example.com/Mod v1.0.0.zip" {
		t.Errorf("old version: %d %q", status, body)
	}
	if p := env.lastRecord().Published; p != "" {
		t.Errorf("old version published %q, want none: the window start only bounds it", p)
	}
	status, body = env.get("/go/example.com/!mod/@v/v1.1.0.info")
	if status != http.StatusForbidden {
		t.Errorf("version inside the hold: %d", status)
	}
	wantContains(t, body, "via-maris refused example.com/Mod@v1.1.0: published ", "release-age hold")
	if p, err := time.Parse(time.RFC3339Nano, env.lastRecord().Published); err != nil || time.Since(p).Round(time.Hour) != time.Hour {
		t.Errorf("version inside the hold published %v, want its index time, an hour ago", p)
	}
	status, body = env.get("/go/example.com/!mod/@v/v1.2.0.mod")
	if status != http.StatusForbidden {
		t.Errorf("version first fetched now: %d", status)
	}
	wantContains(t, body, "release-age hold")
	if p, err := time.Parse(time.RFC3339Nano, env.lastRecord().Published); err != nil || time.Since(p).Round(time.Hour) != 0 {
		t.Errorf("version first fetched now published %v", p)
	}
	status, body = env.get("/go/github.com/boltdb-go/bolt/@v/v1.3.1.info")
	if status != http.StatusForbidden || !strings.Contains(body, "listed as malicious by MAL-2025-2545") {
		t.Errorf("listed version: %d %q", status, body)
	}
	if p := env.lastRecord().Published; p != "" {
		t.Errorf("listed version before the window published %q, want none", p)
	}
	status, body = env.get("/go/github.com/boltdb-go/bolt/@v/v1.3.2.info")
	if status != http.StatusForbidden || !strings.Contains(body, "listed as malicious by MAL-2025-2545") {
		t.Errorf("listed version inside the window: %d %q", status, body)
	}
	if p, err := time.Parse(time.RFC3339Nano, env.lastRecord().Published); err != nil || time.Since(p).Round(time.Hour) != time.Hour {
		t.Errorf("listed version inside the window published %v, want its index time, an hour ago", p)
	}

	// A version the proxy does not have passes its 404 on, so the go
	// command tries the next path.
	status, _ = env.get("/go/example.com/!mod/@v/v9.9.9.info")
	if status != http.StatusNotFound {
		t.Errorf("missing version: %d", status)
	}
	if rec := env.lastRecord(); rec.Kind != "missing" || rec.Served {
		t.Errorf("record %+v", rec)
	}

	status, body = env.get("/go/example.com/!mod/@v/list")
	if status != http.StatusOK || strings.TrimSpace(body) != "v1.0.0" {
		t.Errorf("list: %d %q, want v1.0.0 alone", status, body)
	}
}

func TestGoSumDBPassesThrough(t *testing.T) {
	f := newFakeGoProxy(t)
	env := goEnv(t, f)
	host := strings.TrimPrefix(f.sumdb.URL, "http://")
	if status, _ := env.get("/go/sumdb/" + host + "/supported"); status != http.StatusOK {
		t.Errorf("supported: %d", status)
	}
	status, body := env.get("/go/sumdb/" + host + "/lookup/example.com/mod@v1.0.0")
	if status != http.StatusOK || body != "sumdb /lookup/example.com/mod@v1.0.0" {
		t.Errorf("lookup: %d %q", status, body)
	}
	if status, _ := env.get("/go/sumdb/sum.example.invalid/lookup/x@v1.0.0"); status != http.StatusNotFound {
		t.Errorf("another checksum database: %d", status)
	}
}

func TestModuleEscaping(t *testing.T) {
	if got, ok := unescapeModule("github.com/!azure/go"); !ok || got != "github.com/Azure/go" {
		t.Errorf("unescape: %q %v", got, ok)
	}
	for _, bad := range []string{"github.com/Azure", "trailing!", "!!x"} {
		if _, ok := unescapeModule(bad); ok {
			t.Errorf("unescapeModule(%q) accepted", bad)
		}
	}
	if got := escapeVersion("v1.0.0-RC1"); got != "v1.0.0-!r!c1" {
		t.Errorf("escapeVersion: %q", got)
	}
}

type pagedIndex struct {
	srv      *httptest.Server
	mu       sync.Mutex
	entries  []time.Time
	requests atomic.Int64
	fail     map[int64]bool

	gather      int64
	gathered    chan struct{}
	inFlight    atomic.Int64
	maxInFlight atomic.Int64
	cut         atomic.Int64
}

func newPagedIndex(t *testing.T, window time.Duration, n int, delay time.Duration) *pagedIndex {
	p := &pagedIndex{fail: map[int64]bool{}, gathered: make(chan struct{})}
	now := time.Now()
	for i := range n {
		p.entries = append(p.entries, now.Add(-window+window/time.Duration(n+1)*time.Duration(i+1)))
	}
	p.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := p.requests.Add(1)
		if p.fail[n] {
			http.Error(w, "unavailable", http.StatusInternalServerError)
			return
		}
		live := p.inFlight.Add(1)
		defer p.inFlight.Add(-1)
		for seen := p.maxInFlight.Load(); live > seen && !p.maxInFlight.CompareAndSwap(seen, live); seen = p.maxInFlight.Load() {
		}
		since, _ := time.Parse(time.RFC3339Nano, r.URL.Query().Get("since"))
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		p.mu.Lock()
		i := sort.Search(len(p.entries), func(i int) bool { return !p.entries[i].Before(since) })
		page := p.entries[i:min(len(p.entries), i+limit)]
		p.mu.Unlock()
		if len(page) == limit {
			if n <= p.gather {
				if live == p.gather {
					close(p.gathered)
				}
				select {
				case <-p.gathered:
				case <-time.After(10 * time.Second):
				case <-r.Context().Done():
					p.cut.Add(1)
					return
				}
			}
			select {
			case <-time.After(delay):
			case <-r.Context().Done():
				p.cut.Add(1)
				return
			}
		}
		for j, at := range page {
			json.NewEncoder(w).Encode(map[string]any{"Path": fmt.Sprintf("example.com/m%d", i+j), "Version": "v1.0.0", "Timestamp": at})
		}
	}))
	t.Cleanup(p.srv.Close)
	return p
}

func (p *pagedIndex) add(n int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := time.Now()
	for i := range n {
		p.entries = append(p.entries, now.Add(time.Duration(i+1)*time.Microsecond))
	}
}

func (p *pagedIndex) checkLoaded(t *testing.T, ix *goIndex) {
	t.Helper()
	p.mu.Lock()
	defer p.mu.Unlock()
	ix.mu.RLock()
	defer ix.mu.RUnlock()
	if len(ix.seen) != len(p.entries) {
		t.Errorf("loaded %d versions, want all %d", len(ix.seen), len(p.entries))
	}
	for j, at := range p.entries {
		if got := ix.seen[fmt.Sprintf("example.com/m%d@v1.0.0", j)]; !got.Equal(at) {
			t.Fatalf("version %d first served %s, want %s", j, got, at)
		}
	}
}

func pagedGoIndex(p *pagedIndex, poll time.Duration) *goIndex {
	return newGoIndex(&Upstream{Index: p.srv.URL, Hold: Duration{7 * day}, IndexPoll: Duration{poll}, IndexMaxAge: Duration{time.Hour}}, http.DefaultClient)
}

func startRun(t *testing.T, ix *goIndex) (stop func()) {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { ix.run(ctx, "go"); close(done) }()
	stop = func() { cancel(); <-done }
	t.Cleanup(stop)
	return stop
}

func runUntilLoaded(t *testing.T, ix *goIndex) {
	t.Helper()
	stop := startRun(t, ix)
	waitLoaded(t, ix, 10*time.Second)
	for deadline := time.Now().Add(5 * time.Second); ix.snapshot != ""; time.Sleep(5 * time.Millisecond) {
		if _, err := os.Stat(ix.snapshot); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("no snapshot written after the window loaded")
		}
	}
	stop()
}

func waitLoaded(t *testing.T, ix *goIndex, within time.Duration) time.Duration {
	t.Helper()
	start := time.Now()
	for ix.notReady() != "" {
		if time.Since(start) > within {
			t.Fatalf("the Go index window had not loaded after %s: %s", within, ix.notReady())
		}
		time.Sleep(5 * time.Millisecond)
	}
	return time.Since(start)
}

// A full page here takes longer than the poll, as a page of the real index
// did against a minute's poll on a slow link, so a load cut into poll-length
// attempts has its requests cut off. A poll after the load reads a part page
// at the head, which is answered at once. The first indexReaders requests
// wait for each other, so a serial load never reaches indexReaders in flight.
func TestGoIndexFirstLoadReadsTheWindowInSlicesWithoutWaitingOnThePoll(t *testing.T) {
	p := newPagedIndex(t, 7*day+time.Hour, 32*indexPage, 150*time.Millisecond)
	p.gather = indexReaders
	ix := pagedGoIndex(p, 100*time.Millisecond)
	startRun(t, ix)
	for deadline := time.Now().Add(30 * time.Second); ix.notReady() != "" && p.cut.Load() == 0; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("the Go index window had not loaded after 30s: %s", ix.notReady())
		}
	}
	if n := p.cut.Load(); n > 0 {
		t.Fatalf("%d index requests cut off before their page was answered", n)
	}
	if got := p.maxInFlight.Load(); got != indexReaders {
		t.Errorf("%d index requests in flight at most, want %d", got, indexReaders)
	}
	p.checkLoaded(t, ix)
	ix.mu.RLock()
	defer ix.mu.RUnlock()
	if !ix.last.Equal(p.entries[len(p.entries)-1]) {
		t.Errorf("last %s, want the index head %s", ix.last, p.entries[len(p.entries)-1])
	}
}

func TestGatewayServesOtherEcosystemsWhileTheGoIndexWindowLoads(t *testing.T) {
	reg := newFakeNPM(t)
	reg.packages["left-pad"] = map[string]time.Duration{"1.3.0": 1000 * day}
	f := newFakeGoProxy(t)
	p := newPagedIndex(t, 7*day+time.Hour, 32*indexPage, time.Second)
	env := newTestEnv(t, npmUpstream(reg.srv.URL), Upstream{
		Name: "go", Ecosystem: "Go", URL: f.proxy.URL, Index: p.srv.URL, SumDB: f.sumdb.URL,
		IndexPoll: Duration{100 * time.Millisecond}, IndexMaxAge: Duration{5 * time.Minute},
		Hold: Duration{7 * day}, Advisories: "malicious",
	})
	if status, body := env.get("/healthz"); status != http.StatusServiceUnavailable {
		t.Errorf("healthz before the advisory data loaded: %d %q", status, body)
	}

	env.loadAdvisories()
	ix := env.g.goIdx["go"]
	startRun(t, ix)
	status, body := env.get("/healthz")
	if status != http.StatusOK || body != "ready, refusing for go index (via-maris dev)\n" {
		t.Errorf("healthz while the Go index window loads: %d %q", status, body)
	}
	if status, body := env.get("/npm/left-pad/-/left-pad-1.3.0.tgz"); status != http.StatusOK {
		t.Errorf("npm while the Go index window loads: %d %s", status, body)
	}
	status, body = env.get("/go/example.com/mod/@v/list")
	if status != http.StatusServiceUnavailable {
		t.Errorf("Go while its index window loads: %d %s", status, body)
	}
	wantContains(t, body, "the Go index window has not loaded")
	_, body = env.get("/metrics")
	wantContains(t, body, `via_maris_ready{part="go index"} 0`, `via_maris_ready{part="npm advisories"} 1`, "via_maris_in_service 1")
	if why := ix.notReady(); why == "" {
		t.Fatal("the Go index window loaded before the checks above ran, so they did not test the load")
	}

	waitLoaded(t, ix, 30*time.Second)
	if status, body := env.get("/healthz"); status != http.StatusOK || body != "ready (via-maris dev)\n" {
		t.Errorf("healthz after the Go index window loaded: %d %q", status, body)
	}
	_, body = env.get("/metrics")
	wantContains(t, body, `via_maris_ready{part="go index"} 1`)
}

func TestGatewayIsOutOfServiceWhenNoUpstreamCanServe(t *testing.T) {
	reg := newFakeNPM(t)
	env := newTestEnv(t, npmUpstream(reg.srv.URL))
	env.loadAdvisories()
	env.g.db.mu.Lock()
	env.g.db.eco["npm"].loaded = time.Now().Add(-3 * time.Hour)
	env.g.db.mu.Unlock()
	if status, body := env.get("/healthz"); status != http.StatusServiceUnavailable || body != "not ready: npm advisories (via-maris dev)\n" {
		t.Errorf("healthz: %d %q", status, body)
	}
	_, body := env.get("/metrics")
	wantContains(t, body, `via_maris_ready{part="npm advisories"} 0`, "via_maris_in_service 0")
}

func TestGoIndexFirstLoadReadsAFailedPageAgain(t *testing.T) {
	indexRetry = 10 * time.Millisecond
	t.Cleanup(func() { indexRetry = 5 * time.Second })
	p := newPagedIndex(t, 7*day+time.Hour, 4*indexPage, 0)
	p.fail[3] = true
	p.fail[7] = true
	ix := pagedGoIndex(p, time.Minute)
	startRun(t, ix)
	waitLoaded(t, ix, 5*time.Second)
	ix.mu.RLock()
	n := len(ix.seen)
	ix.mu.RUnlock()
	if n != len(p.entries) {
		t.Errorf("loaded %d versions, want all %d", n, len(p.entries))
	}
	// Each slice reads one page to pass its end, the last one more to reach
	// the head; the two failures cost one request each.
	if got, most := p.requests.Load(), int64(2*indexReaders+2+4); got > most {
		t.Errorf("%d index requests, want at most %d: a failure restarted the load", got, most)
	}
}

func TestGoIndexRestartReadsOnFromTheSnapshot(t *testing.T) {
	p := newPagedIndex(t, 7*day+time.Hour, 6*indexPage, 0)
	snapshot := filepath.Join(t.TempDir(), "go-index.gz")
	first := pagedGoIndex(p, time.Minute)
	first.snapshot = snapshot
	runUntilLoaded(t, first)

	p.add(10)
	p.requests.Store(0)
	again := pagedGoIndex(p, time.Minute)
	again.snapshot = snapshot
	runUntilLoaded(t, again)
	p.checkLoaded(t, again)
	if got := p.requests.Load(); got > 2 {
		t.Errorf("%d index requests after the restart, want the one or two pages since the snapshot", got)
	}
}

func TestGoIndexSnapshotNotCoveringTheWindowIsNotUsed(t *testing.T) {
	for _, tc := range []struct {
		name  string
		spoil func(t *testing.T, path string)
	}{
		{"cut short", func(t *testing.T, path string) {
			b, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			os.WriteFile(path, b[:len(b)/2], 0o644)
		}},
		{"a shorter hold", func(t *testing.T, path string) {}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := newPagedIndex(t, 7*day+time.Hour, 3*indexPage, 0)
			snapshot := filepath.Join(t.TempDir(), "go-index.gz")
			first := pagedGoIndex(p, time.Minute)
			first.snapshot = snapshot
			if tc.name == "a shorter hold" {
				first.hold = 3 * day
			}
			runUntilLoaded(t, first)
			tc.spoil(t, snapshot)

			p.requests.Store(0)
			again := pagedGoIndex(p, time.Minute)
			again.snapshot = snapshot
			runUntilLoaded(t, again)
			p.checkLoaded(t, again)
			if got := p.requests.Load(); got < 3 {
				t.Errorf("%d index requests, want the whole window read again", got)
			}
		})
	}
}
