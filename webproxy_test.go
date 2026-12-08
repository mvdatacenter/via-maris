package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// A gateway configuration that fronts each kind of host the refused set reads:
// an upstream's url, files, index and sumdb, an apt upstream's hosts, pinned
// file urls, and the names the by-name front ends answer.
const webProxyGatewayFixture = `{
  "listen": ":8480",
  "upstreams": [
    {"name": "npm", "ecosystem": "npm", "url": "https://registry.npmjs.org", "hold": "168h", "advisories": "malicious"},
    {"name": "pypi", "ecosystem": "PyPI", "url": "https://pypi.org/simple", "files": "https://files.pythonhosted.org", "hold": "168h", "advisories": "malicious"},
    {"name": "go", "ecosystem": "Go", "url": "https://proxy.golang.org", "index": "https://index.golang.org/index", "sumdb": "https://sum.golang.org", "hold": "168h", "advisories": "malicious", "indexPoll": "1m", "indexMaxAge": "10m"},
    {"name": "maven", "ecosystem": "Maven", "url": "https://repo.maven.apache.org/maven2", "hold": "720h", "advisories": "malicious"},
    {"name": "ubuntu", "ecosystem": "apt", "url": "http://archive.ubuntu.com/ubuntu", "hold": "168h", "hosts": ["archive.ubuntu.com", "security.ubuntu.com"]},
    {"name": "files", "ecosystem": "files", "pinned": [
      {"name": "go.tar.gz", "url": "https://dl.google.com/go/go1.26.0.linux-amd64.tar.gz", "sha256": "0000000000000000000000000000000000000000000000000000000000000000"},
      {"name": "node.tar.xz", "url": "https://NodeJS.org/dist/v24.0.0/node-v24.0.0-linux-x64.tar.xz", "sha256": "1111111111111111111111111111111111111111111111111111111111111111"}
    ]}
  ],
  "byName": {
    "listen": ":8443", "upstream": "pypi", "cert": "/c", "key": "/k", "ca": "/a",
    "npm": {"upstream": "npm", "hosts": ["registry.npmjs.org", "registry.yarnpkg.com"], "cert": "/c", "key": "/k", "ca": "/a"},
    "maven": {"upstreams": ["maven"], "files": "files", "listings": ["https://services.gradle.org/versions"], "cert": "/c", "key": "/k", "ca": "/a"}
  }
}`

const webProxyUnfrontedFixture = `{
  "registries": [
    {"host": "auth.docker.io", "route": "images come through the image mirror"},
    {"host": "quay.io", "route": "images come through the image mirror once it fronts this registry"}
  ]
}`

// The set the two fixtures yield, every host exactly once.
var webProxyFixtureSet = []string{
	"archive.ubuntu.com",
	"auth.docker.io",
	"dl.google.com",
	"files.pythonhosted.org",
	"index.golang.org",
	"nodejs.org",
	"proxy.golang.org",
	"pypi.org",
	"quay.io",
	"registry.npmjs.org",
	"registry.yarnpkg.com",
	"repo.maven.apache.org",
	"security.ubuntu.com",
	"services.gradle.org",
	"sum.golang.org",
}

func writeFile(t *testing.T, dir, name, body string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestWebProxyRefusedSetComesFromBothFiles(t *testing.T) {
	dir := t.TempDir()
	set, err := loadRefusedSet(
		writeFile(t, dir, "via-maris.json", webProxyGatewayFixture),
		writeFile(t, dir, "unfronted-registries.json", webProxyUnfrontedFixture))
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for h := range set {
		got = append(got, h)
	}
	slices.Sort(got)
	if !slices.Equal(got, webProxyFixtureSet) {
		t.Errorf("refused set = %q\nwant %q", got, webProxyFixtureSet)
	}
	wantContains(t, set["quay.io"], "images come through the image mirror once it fronts this registry")
	wantContains(t, set["registry.yarnpkg.com"], "by-name")
	wantContains(t, set["files.pythonhosted.org"], "upstream pypi")
	wantContains(t, set["nodejs.org"], "pinned file")
}

func TestWebProxyExamplesLoad(t *testing.T) {
	cfg, err := loadWebProxyConfig("web-proxy.example.json")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Listen != ":3128" {
		t.Errorf("listen %q, want the Service port :3128", cfg.Listen)
	}
	set, err := loadRefusedSet("config.example.json", "unfronted-registries.example.json")
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range []string{"registry.npmjs.org", "registry.yarnpkg.com", "pypi.org", "files.pythonhosted.org", "proxy.golang.org", "sum.golang.org", "archive.ubuntu.com", "go.dev", "dl.google.com", "services.gradle.org", "registry-1.docker.io", "releases.astral.sh"} {
		if _, ok := set[h]; !ok {
			t.Errorf("the examples do not refuse %s", h)
		}
	}
	if why, ok := set["storage.googleapis.com"]; ok {
		t.Errorf("the examples refuse storage.googleapis.com (%q) despite allowWebProxy", why)
	}
}

func TestWebProxyPinnedAllowWebProxy(t *testing.T) {
	dir := t.TempDir()
	unfronted := writeFile(t, dir, "unfronted-registries.json", webProxyUnfrontedFixture)
	gw := `{
  "upstreams": [
    {"name": "maven", "ecosystem": "Maven", "url": "https://repo.maven.apache.org/maven2", "hold": "720h", "advisories": "malicious"},
    {"name": "files", "ecosystem": "files", "pinned": [
      {"name": "shared/tool.tar.gz", "url": "https://storage.googleapis.com/public-bucket/tool.tar.gz", "sha256": "0000000000000000000000000000000000000000000000000000000000000000", "allowWebProxy": true},
      {"name": "node/a.tar.xz", "url": "https://nodejs.org/dist/a.tar.xz", "sha256": "1111111111111111111111111111111111111111111111111111111111111111", "allowWebProxy": true},
      {"name": "node/b.tar.xz", "url": "https://nodejs.org/dist/b.tar.xz", "sha256": "2222222222222222222222222222222222222222222222222222222222222222"},
      {"name": "maven/jar.zip", "url": "https://repo.maven.apache.org/extra/jar.zip", "sha256": "3333333333333333333333333333333333333333333333333333333333333333", "allowWebProxy": true},
      {"name": "unfronted/blob.tgz", "url": "https://quay.io/blobs/blob.tgz", "sha256": "4444444444444444444444444444444444444444444444444444444444444444", "allowWebProxy": true}
    ]}
  ]
}`
	set, err := loadRefusedSet(writeFile(t, dir, "via-maris.json", gw), unfronted)
	if err != nil {
		t.Fatal(err)
	}
	if why, ok := set["storage.googleapis.com"]; ok {
		t.Errorf("storage.googleapis.com refused (%q), want omitted when only pinned with allowWebProxy", why)
	}
	for _, want := range []string{"nodejs.org", "repo.maven.apache.org", "quay.io"} {
		if _, ok := set[want]; !ok {
			t.Errorf("%s omitted from refused set despite another source naming it", want)
		}
	}

	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "served-doc")
	}))
	defer up.Close()
	sink := newLineSink()
	p := newWebProxy(set, defaultRefusalNote, sink)
	p.lookup = func(ctx context.Context, network, fqdn string) ([]netip.Addr, error) {
		if network == "ip4" && fqdn == "storage.googleapis.com." {
			return []netip.Addr{netip.MustParseAddr("93.184.215.14")}, nil
		}
		return nil, &net.DNSError{Err: "no such host", Name: fqdn, IsNotFound: true}
	}
	p.dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, up.Listener.Addr().String())
	}
	srv := httptest.NewServer(p)
	defer srv.Close()
	env := &webProxyEnv{proxy: p, server: srv, log: sink}

	resp, body, _, _ := env.send(t, "GET http://storage.googleapis.com/doc HTTP/1.1\r\nHost: storage.googleapis.com\r\nConnection: close\r\n\r\n")
	if resp.StatusCode != http.StatusOK || body != "served-doc" {
		t.Fatalf("storage.googleapis.com = %d %q, want 200 served-doc", resp.StatusCode, body)
	}
	if line := sink.next(t); line["verdict"] != "served" || line["host"] != "storage.googleapis.com" {
		t.Errorf("served log line = %v", line)
	}
	resp, body, _, _ = env.send(t, "GET http://nodejs.org/dist/a.tar.xz HTTP/1.1\r\nHost: nodejs.org\r\nConnection: close\r\n\r\n")
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("nodejs.org = %d %q, want 403", resp.StatusCode, body)
	}
	wantContains(t, body, "refused nodejs.org")
	if line := sink.next(t); line["verdict"] != "refused" || line["reason"] != "registry" || line["host"] != "nodejs.org" {
		t.Errorf("refused log line = %v", line)
	}

	bad := `{"upstreams": [{"name": "files", "ecosystem": "files", "pinned": [{"name": "x", "url": "storage.googleapis.com/x", "sha256": "0000000000000000000000000000000000000000000000000000000000000000", "allowWebProxy": true}]}]}`
	if _, err := loadRefusedSet(writeFile(t, dir, "bad.json", bad), unfronted); err == nil {
		t.Error("loadRefusedSet accepted hostless URL on allowWebProxy pinned file")
	}

	mavenConflict := `{
  "upstreams": [
    {"name": "gradle", "ecosystem": "files", "held": "/var/lib/via-maris/held", "pinned": [
      {"name": "gradle.zip", "url": "https://services.gradle.org/distributions/gradle.zip", "sha256": "0000000000000000000000000000000000000000000000000000000000000000", "allowWebProxy": true}
    ]}
  ],
  "byName": {
    "maven": {"files": "gradle"}
  }
}`
	if _, err := loadRefusedSet(writeFile(t, dir, "maven-conflict.json", mavenConflict), unfronted); err == nil {
		t.Error("loadRefusedSet accepted allowWebProxy on a byName.maven.files entry")
	} else {
		wantContains(t, err.Error(), "sets allowWebProxy, which conflicts with serving its host by name")
	}
}

func TestWebProxyRefusesUnusableFiles(t *testing.T) {
	dir := t.TempDir()
	gateway := writeFile(t, dir, "via-maris.json", webProxyGatewayFixture)
	unfronted := writeFile(t, dir, "unfronted-registries.json", webProxyUnfrontedFixture)
	missing := filepath.Join(dir, "missing.json")
	for name, c := range map[string]struct {
		gateway, unfronted, want string
	}{
		"unreadable gateway":       {missing, unfronted, "missing.json"},
		"unreadable unfronted":     {gateway, missing, "missing.json"},
		"unparseable gateway":      {writeFile(t, dir, "bad-gw.json", `{"upstreams": [`), unfronted, "bad-gw.json"},
		"unknown gateway field":    {writeFile(t, dir, "odd-gw.json", `{"upstreamz": []}`), unfronted, "odd-gw.json"},
		"unparseable unfronted":    {gateway, writeFile(t, dir, "bad-un.json", `{"registries": [{"host": 1}]}`), "bad-un.json"},
		"unfronted without route":  {gateway, writeFile(t, dir, "noroute.json", `{"registries": [{"host": "quay.io"}]}`), "route"},
		"unfronted bad host":       {gateway, writeFile(t, dir, "badhost.json", `{"registries": [{"host": "https://quay.io", "route": "r"}]}`), "https://quay.io"},
		"unfronted repeated host":  {gateway, writeFile(t, dir, "dup.json", `{"registries": [{"host": "quay.io", "route": "r"}, {"host": "quay.io", "route": "r"}]}`), "repeated"},
		"empty set":                {writeFile(t, dir, "empty-gw.json", `{"upstreams": []}`), writeFile(t, dir, "empty-un.json", `{"registries": []}`), "empty"},
		"gateway url with no host": {writeFile(t, dir, "nohost-gw.json", `{"upstreams": [{"name": "npm", "ecosystem": "npm", "url": "registry.npmjs.org"}]}`), unfronted, "registry.npmjs.org"},
	} {
		t.Run(name, func(t *testing.T) {
			set, err := loadRefusedSet(c.gateway, c.unfronted)
			if err == nil {
				t.Fatalf("loaded %d hosts, want an error", len(set))
			}
			wantContains(t, err.Error(), c.want)
		})
	}
}

// The subprocess half of TestWebProxyExitsBeforeServing: it runs main.
func TestWebProxyMainHelper(t *testing.T) {
	path := os.Getenv("VIA_MARIS_WEB_PROXY_HELPER")
	if path == "" {
		t.Skip("run by TestWebProxyExitsBeforeServing")
	}
	os.Args = []string{"via-maris", "web-proxy", path}
	main()
	os.Exit(0)
}

func TestWebProxyExitsBeforeServing(t *testing.T) {
	dir := t.TempDir()
	gateway := writeFile(t, dir, "via-maris.json", webProxyGatewayFixture)
	unfronted := writeFile(t, dir, "unfronted-registries.json", webProxyUnfrontedFixture)
	emptyGateway := writeFile(t, dir, "empty-gw.json", `{"upstreams": []}`)
	emptyUnfronted := writeFile(t, dir, "empty-un.json", `{"registries": []}`)
	config := func(name, gw, un string) string {
		b, _ := json.Marshal(map[string]string{
			"listen":              "127.0.0.1:0",
			"metricsListen":       "localhost:0",
			"gatewayConfig":       gw,
			"unfrontedRegistries": un,
		})
		return writeFile(t, dir, name, string(b))
	}
	for name, c := range map[string]struct{ config, want string }{
		"unreadable config":    {filepath.Join(dir, "absent.json"), "absent.json"},
		"unreadable gateway":   {config("c1.json", filepath.Join(dir, "gone.json"), unfronted), "gone.json"},
		"unreadable unfronted": {config("c2.json", gateway, filepath.Join(dir, "gone.json")), "gone.json"},
		"empty set":            {config("c3.json", emptyGateway, emptyUnfronted), "empty"},
	} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			defer cancel()
			cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestWebProxyMainHelper$")
			cmd.Env = append(os.Environ(), "VIA_MARIS_WEB_PROXY_HELPER="+c.config)
			out, err := cmd.CombinedOutput()
			var exit *exec.ExitError
			if !errors.As(err, &exit) || exit.ExitCode() != 1 {
				t.Fatalf("exit = %v, want status 1; output:\n%s", err, out)
			}
			wantContains(t, string(out), "web-proxy: ", c.want)
		})
	}
}

func TestWebProxyAddressPolicy(t *testing.T) {
	for addr, public := range map[string]bool{
		"93.184.215.14":        true,
		"203.0.113.10":         false,
		"198.18.0.1":           false,
		"192.0.0.8":            false,
		"2001:db8::1":          false,
		"2001::1":              false,
		"2002:a00:1::1":        false,
		"64:ff9b:1::1":         false,
		"2606:4700::6810:84e5": true,
		"0.0.0.0":              false,
		"0.1.2.3":              false,
		"10.96.0.84":           false,
		"172.16.0.1":           false,
		"172.31.255.255":       false,
		"192.168.0.85":         false,
		"100.64.0.1":           false,
		"100.127.255.255":      false,
		"169.254.169.254":      false,
		"127.0.0.1":            false,
		"224.0.0.251":          false,
		"240.0.0.1":            false,
		"255.255.255.255":      false,
		"::":                   false,
		"::1":                  false,
		"::ffff:93.184.215.14": false,
		"::ffff:10.0.0.1":      false,
		"64:ff9b::5db8:d70e":   false,
		"fc00::1":              false,
		"fd12:3456::1":         false,
		"fe80::1":              false,
		"ff02::1":              false,
	} {
		if got := publicAddress(netip.MustParseAddr(addr)); got != public {
			t.Errorf("publicAddress(%s) = %v, want %v", addr, got, public)
		}
	}
}

// lineSink collects the proxy's log, one JSON object per line.
type lineSink struct {
	mu    sync.Mutex
	buf   []byte
	lines chan map[string]any
}

func newLineSink() *lineSink { return &lineSink{lines: make(chan map[string]any, 256)} }

func (s *lineSink) Write(b []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.buf = append(s.buf, b...)
	for {
		i := strings.IndexByte(string(s.buf), '\n')
		if i < 0 {
			return len(b), nil
		}
		var m map[string]any
		if err := json.Unmarshal(s.buf[:i], &m); err != nil {
			m = map[string]any{"unparseable": string(s.buf[:i])}
		}
		s.buf = s.buf[i+1:]
		s.lines <- m
	}
}

// next waits for the next log line. A tunnel's line is written when the
// tunnel closes, after the client has its answer, so the test waits for it
// rather than reading what is there.
func (s *lineSink) next(t *testing.T) map[string]any {
	t.Helper()
	select {
	case m := <-s.lines:
		return m
	case <-time.After(30 * time.Second):
		t.Fatal("no log line within 30s")
		return nil
	}
}

type webProxyEnv struct {
	proxy  *webProxy
	server *httptest.Server
	log    *lineSink
	mu     sync.Mutex
	dialed []string
	looked []string
}

// newWebProxyEnv runs the proxy with a resolver that answers from a table and
// a dialer that carries the public address the table gives served.example to
// local test servers, so every served request reaches a server the test runs.
func newWebProxyEnv(t *testing.T, tlsUpstream, httpUpstream *httptest.Server) *webProxyEnv {
	t.Helper()
	dir := t.TempDir()
	set, err := loadRefusedSet(
		writeFile(t, dir, "via-maris.json", webProxyGatewayFixture),
		writeFile(t, dir, "unfronted-registries.json", webProxyUnfrontedFixture))
	if err != nil {
		t.Fatal(err)
	}
	env := &webProxyEnv{log: newLineSink()}
	env.proxy = newWebProxy(set, "packages come through via-maris", env.log)
	answers := map[string][]string{
		"served.example":   {"93.184.215.14"},
		"private.example":  {"10.96.0.84"},
		"loopback.example": {"::1"},
		"mixed.example":    {"93.184.215.15", "127.0.0.1"},
		"cgnat.example":    {"100.64.1.1"},
		"mapped.example":   {"::ffff:10.0.0.1"},
		"nat64.example":    {"64:ff9b::a00:1"},
		"pypi.org":         {"151.101.0.223"},
	}
	env.proxy.lookup = func(ctx context.Context, network, fqdn string) ([]netip.Addr, error) {
		host, qualified := strings.CutSuffix(fqdn, ".")
		if !qualified {
			return nil, fmt.Errorf("lookup of %q without a trailing dot would try the search domains", fqdn)
		}
		env.mu.Lock()
		env.looked = append(env.looked, host)
		env.mu.Unlock()
		var out []netip.Addr
		for _, s := range answers[host] {
			a := netip.MustParseAddr(s)
			if (network == "ip4") == a.Is4() {
				out = append(out, a)
			}
		}
		if len(out) == 0 {
			return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
		}
		return out, nil
	}
	env.proxy.dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
		env.mu.Lock()
		env.dialed = append(env.dialed, addr)
		env.mu.Unlock()
		target := map[string]*httptest.Server{"93.184.215.14:443": tlsUpstream, "93.184.215.14:80": httpUpstream}[addr]
		if target == nil {
			return nil, fmt.Errorf("test dialer: nothing at %s", addr)
		}
		return (&net.Dialer{}).DialContext(ctx, network, target.Listener.Addr().String())
	}
	env.server = httptest.NewServer(env.proxy)
	t.Cleanup(env.server.Close)
	return env
}

func (env *webProxyEnv) lookups() []string {
	env.mu.Lock()
	defer env.mu.Unlock()
	return slices.Clone(env.looked)
}

func (env *webProxyEnv) dials() []string {
	env.mu.Lock()
	defer env.mu.Unlock()
	return slices.Clone(env.dialed)
}

// send writes one raw request to the proxy and reads its answer, keeping the
// connection open for a tunnel.
func (env *webProxyEnv) send(t *testing.T, raw string) (*http.Response, string, net.Conn, *bufio.Reader) {
	t.Helper()
	conn, err := net.Dial("tcp", env.server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	if _, err := io.WriteString(conn, raw); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(conn)
	method := strings.Fields(raw)[0]
	resp, err := http.ReadResponse(br, &http.Request{Method: method})
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK || method != http.MethodConnect {
		body, _ := io.ReadAll(resp.Body)
		return resp, string(body), conn, br
	}
	return resp, "", conn, br
}

func (env *webProxyEnv) scrape(t *testing.T) string {
	t.Helper()
	rec := httptest.NewRecorder()
	env.proxy.metrics(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	return rec.Body.String()
}

func connectReq(hostport string) string {
	return "CONNECT " + hostport + " HTTP/1.1\r\nHost: " + hostport + "\r\n\r\n"
}

func getReq(rawURL string) string {
	u, _ := url.Parse(rawURL)
	return "GET " + rawURL + " HTTP/1.1\r\nHost: " + u.Host + "\r\nConnection: close\r\n\r\n"
}

func TestWebProxyRefusesEachReason(t *testing.T) {
	env := newWebProxyEnv(t, nil, nil)
	cases := []struct {
		raw, host, reason, says string
	}{
		{connectReq("10.0.0.1:443"), "10.0.0.1", "address_literal", "address literal"},
		{connectReq("[::1]:443"), "::1", "address_literal", "address literal"},
		{getReq("http://127.1/"), "127.1", "address_literal", "address literal"},
		{getReq("http://0x7f000001/"), "0x7f000001", "address_literal", "address literal"},
		{getReq("http://2130706433/"), "2130706433", "address_literal", "address literal"},
		{getReq("http://workspace/"), "workspace", "single_label", "single-label name"},
		{connectReq("prometheus.prometheus.svc.cluster.local:443"), "prometheus.prometheus.svc.cluster.local", "private_name", ".cluster.local"},
		{getReq("http://via-maris.via-maris.svc/"), "via-maris.via-maris.svc", "private_name", ".svc"},
		{connectReq("printer.local:443"), "printer.local", "private_name", ".local"},
		{connectReq("router.lan:443"), "router.lan", "private_name", ".lan"},
		{connectReq("metadata.google.internal:443"), "metadata.google.internal", "private_name", ".internal"},
		{connectReq("nothing.invalid:443"), "nothing.invalid", "private_name", ".invalid"},
		{getReq("http://app.localhost/"), "app.localhost", "private_name", ".localhost"},
		{connectReq("nas.home.arpa:443"), "nas.home.arpa", "private_name", ".home.arpa"},
		{connectReq("pypi.org.lan:443"), "pypi.org.lan", "private_name", ".lan"},
		{connectReq("pypi.org:443"), "pypi.org", "registry", "registry"},
		{connectReq("PyPI.org.:443"), "pypi.org", "registry", "registry"},
		{connectReq("quay.io:443"), "quay.io", "registry", "images come through the image mirror once it fronts this registry"},
		{getReq("http://archive.ubuntu.com/ubuntu/"), "archive.ubuntu.com", "registry", "registry"},
		{connectReq("private.example:443"), "private.example", "private_address", "10.96.0.84"},
		{getReq("http://loopback.example/"), "loopback.example", "private_address", "::1"},
		{connectReq("mixed.example:443"), "mixed.example", "private_address", "127.0.0.1"},
		{connectReq("cgnat.example:443"), "cgnat.example", "private_address", "100.64.1.1"},
		{connectReq("mapped.example:443"), "mapped.example", "private_address", "::ffff:10.0.0.1"},
		{connectReq("nat64.example:443"), "nat64.example", "private_address", "64:ff9b::a00:1"},
		{connectReq("served.example:22"), "served.example", "port", "port 22"},
		{connectReq("served.example:80"), "served.example", "port", "port 80"},
		{getReq("http://served.example:8080/"), "served.example", "port", "port 8080"},
		{getReq("http://served.example:443/"), "served.example", "port", "port 443"},
	}
	want := map[string]int{}
	for _, c := range cases {
		t.Run(c.raw[:strings.IndexByte(c.raw, '\r')], func(t *testing.T) {
			resp, body, _, _ := env.send(t, c.raw)
			if resp.StatusCode != http.StatusForbidden {
				t.Fatalf("status %d, want 403; body %q", resp.StatusCode, body)
			}
			if !strings.HasPrefix(body, "via-maris web-proxy: refused "+c.host+": ") || !strings.HasSuffix(strings.TrimSpace(body), "; packages come through via-maris") {
				t.Errorf("body %q does not name the host and end in the configured note", body)
			}
			wantContains(t, body, c.says)
			line := env.log.next(t)
			if line["verdict"] != "refused" || line["reason"] != c.reason || line["host"] != c.host {
				t.Errorf("log line %v, want verdict refused, reason %s, host %s", line, c.reason, c.host)
			}
			for _, field := range []string{"time", "client", "method", "bytes_up", "bytes_down", "ms"} {
				if _, ok := line[field]; !ok {
					t.Errorf("log line %v has no %s", line, field)
				}
			}
		})
		if c.reason == "registry" {
			want[`{verdict="refused",reason="registry",host="`+c.host+`"}`]++
		} else {
			want[`{verdict="refused",reason="`+c.reason+`"}`]++
		}
	}
	metrics := env.scrape(t)
	for series, n := range want {
		wantContains(t, metrics, fmt.Sprintf("via_maris_web_requests_total%s %d\n", series, n))
	}
	// Steps 1 to 4 refuse by the name alone, so pypi.org, which the table
	// resolves to a public address, was never looked up, and nothing was
	// dialed for any refusal.
	if looked := env.lookups(); slices.Contains(looked, "pypi.org") || slices.Contains(looked, "workspace") {
		t.Errorf("looked up %q; a name refused by name is not resolved", looked)
	}
	if d := env.dials(); len(d) > 0 {
		t.Errorf("dialed %q for refused requests", d)
	}
}

func TestWebProxyAnswersAFailedLookupWithBadGateway(t *testing.T) {
	env := newWebProxyEnv(t, nil, nil)
	resp, body, _, _ := env.send(t, connectReq("missing.example:443"))
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("status %d, want 502; body %q", resp.StatusCode, body)
	}
	line := env.log.next(t)
	if line["verdict"] != "failed" || line["reason"] != "upstream_error" {
		t.Errorf("log line %v, want failed upstream_error", line)
	}
	wantContains(t, env.scrape(t), `via_maris_web_requests_total{verdict="failed",reason="upstream_error"} 1`+"\n")
}

type deadHijacker struct{ http.ResponseWriter }

func (deadHijacker) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	near, far := net.Pipe()
	far.Close()
	return near, bufio.NewReadWriter(bufio.NewReader(near), bufio.NewWriter(near)), nil
}

func TestWebProxyReportsAFailedConnectAnswer(t *testing.T) {
	upstream := httptest.NewTLSServer(http.NotFoundHandler())
	defer upstream.Close()
	env := newWebProxyEnv(t, upstream, nil)
	env.proxy.ServeHTTP(deadHijacker{httptest.NewRecorder()}, httptest.NewRequest(http.MethodConnect, "served.example:443", nil))
	line := env.log.next(t)
	if line["verdict"] != "failed" || line["reason"] != "client_error" || !strings.HasPrefix(line["detail"].(string), "answering the CONNECT") {
		t.Errorf("log line %v, want failed client_error answering the CONNECT", line)
	}
}

func TestWebProxyServesConnectToTheCheckedAddress(t *testing.T) {
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "tls read of %s%s", r.Host, r.URL.Path)
	}))
	defer upstream.Close()
	env := newWebProxyEnv(t, upstream, nil)
	resp, _, conn, br := env.send(t, connectReq("served.example:443"))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT status %d, want 200", resp.StatusCode)
	}
	tc := tls.Client(&bufferedConn{Conn: conn, r: br}, &tls.Config{ServerName: "served.example", InsecureSkipVerify: true})
	if _, err := io.WriteString(tc, "GET /page HTTP/1.1\r\nHost: served.example\r\nConnection: close\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	got, err := http.ReadResponse(bufio.NewReader(tc), nil)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(got.Body)
	if string(body) != "tls read of served.example/page" {
		t.Errorf("body %q", body)
	}
	tc.Close()
	line := env.log.next(t)
	if line["verdict"] != "served" || line["reason"] != "connect" || line["host"] != "served.example" || line["method"] != "CONNECT" {
		t.Errorf("log line %v, want served connect for served.example", line)
	}
	if up, down := line["bytes_up"].(float64), line["bytes_down"].(float64); up == 0 || down == 0 {
		t.Errorf("bytes up %v, down %v; a served tunnel carries both ways", up, down)
	}
	if d := env.dials(); !slices.Equal(d, []string{"93.184.215.14:443"}) {
		t.Errorf("dialed %q, want the checked address 93.184.215.14:443", d)
	}
	wantContains(t, env.scrape(t), `via_maris_web_requests_total{verdict="served",reason="connect"} 1`+"\n")
}

// bufferedConn reads through the reader that took the CONNECT answer, so
// bytes it buffered past the answer are not lost.
type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufferedConn) Read(b []byte) (int, error) { return c.r.Read(b) }

func TestWebProxyClosesATunnelWhoseServerNameDiffers(t *testing.T) {
	reached := make(chan struct{}, 4)
	upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached <- struct{}{}
	}))
	upstream.StartTLS()
	defer upstream.Close()
	env := newWebProxyEnv(t, upstream, nil)
	for name, c := range map[string]struct {
		serverName, detail string
	}{
		"another name": {"pypi.org", "pypi.org"},
		"no name":      {"", "no server name"},
	} {
		t.Run(name, func(t *testing.T) {
			resp, _, conn, br := env.send(t, connectReq("served.example:443"))
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("CONNECT status %d, want 200", resp.StatusCode)
			}
			tc := tls.Client(&bufferedConn{Conn: conn, r: br}, &tls.Config{ServerName: c.serverName, InsecureSkipVerify: true})
			if err := tc.Handshake(); err == nil {
				t.Fatal("the handshake completed; the proxy closes a tunnel whose server name differs")
			}
			line := env.log.next(t)
			if line["verdict"] != "refused" || line["reason"] != "sni_mismatch" {
				t.Errorf("log line %v, want refused sni_mismatch", line)
			}
			wantContains(t, fmt.Sprint(line["detail"]), c.detail)
		})
	}
	select {
	case <-reached:
		t.Error("a request reached the upstream through a refused tunnel")
	default:
	}
	wantContains(t, env.scrape(t), `via_maris_web_requests_total{verdict="refused",reason="sni_mismatch"} 2`+"\n")
}

func TestWebProxyClosesATunnelThatDoesNotOpenWithTLS(t *testing.T) {
	upstream := httptest.NewTLSServer(http.NotFoundHandler())
	defer upstream.Close()
	env := newWebProxyEnv(t, upstream, nil)
	resp, _, conn, br := env.send(t, connectReq("served.example:443"))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT status %d, want 200", resp.StatusCode)
	}
	if _, err := io.WriteString(conn, "GET / HTTP/1.1\r\nHost: pypi.org\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	if rest, err := io.ReadAll(br); err != nil || len(rest) > 0 {
		t.Errorf("read %q, %v after a plain-text request; want the connection closed", rest, err)
	}
	line := env.log.next(t)
	if line["verdict"] != "refused" || line["reason"] != "not_tls" {
		t.Errorf("log line %v, want refused not_tls", line)
	}
	wantContains(t, env.scrape(t), `via_maris_web_requests_total{verdict="refused",reason="not_tls"} 1`+"\n")
}

func TestWebProxyCountsASilentClientAsAFailure(t *testing.T) {
	upstream := httptest.NewTLSServer(http.NotFoundHandler())
	defer upstream.Close()
	env := newWebProxyEnv(t, upstream, nil)
	env.proxy.helloTimeout = 100 * time.Millisecond
	resp, _, _, br := env.send(t, connectReq("served.example:443"))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT status %d, want 200", resp.StatusCode)
	}
	io.ReadAll(br)
	line := env.log.next(t)
	if line["verdict"] != "failed" || line["reason"] != "client_error" {
		t.Errorf("log line %v, want failed client_error", line)
	}
	wantContains(t, fmt.Sprint(line["detail"]), "sent nothing")
	scrape := env.scrape(t)
	wantContains(t, scrape, `via_maris_web_requests_total{verdict="refused",reason="not_tls"} 0`+"\n")
	wantContains(t, scrape, `via_maris_web_requests_total{verdict="failed",reason="client_error"} 1`+"\n")
}

func TestWebProxyCountsAStalledClientHelloAsAFailure(t *testing.T) {
	upstream := httptest.NewTLSServer(http.NotFoundHandler())
	defer upstream.Close()
	for name, c := range map[string]struct {
		closeWrite bool
		detail     string
	}{
		"stalls": {false, "the client sent 3 bytes of a ClientHello and then nothing within 100ms"},
		"closes": {true, "the client closed the tunnel after 3 bytes of a ClientHello"},
	} {
		t.Run(name, func(t *testing.T) {
			env := newWebProxyEnv(t, upstream, nil)
			env.proxy.helloTimeout = 100 * time.Millisecond
			resp, _, conn, br := env.send(t, connectReq("served.example:443"))
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("CONNECT status %d, want 200", resp.StatusCode)
			}
			conn.SetDeadline(time.Now().Add(30 * time.Second))
			conn.Write([]byte{0x16, 0x03, 0x01})
			if c.closeWrite {
				conn.(*net.TCPConn).CloseWrite()
			}
			io.ReadAll(br)
			line := env.log.next(t)
			if line["verdict"] != "failed" || line["reason"] != "client_error" {
				t.Errorf("log line %v, want failed client_error", line)
			}
			wantContains(t, fmt.Sprint(line["detail"]), c.detail)
			wantContains(t, env.scrape(t), `via_maris_web_requests_total{verdict="refused",reason="not_tls"} 0`+"\n")
		})
	}
}

func echClientHello(t *testing.T, outerName string) []byte {
	t.Helper()
	near, far := net.Pipe()
	go tls.Client(near, &tls.Config{ServerName: outerName, InsecureSkipVerify: true}).Handshake()
	defer near.Close()
	defer far.Close()
	header := make([]byte, 5)
	if _, err := io.ReadFull(far, header); err != nil {
		t.Fatal(err)
	}
	record := make([]byte, int(header[3])<<8|int(header[4]))
	if _, err := io.ReadFull(far, record); err != nil {
		t.Fatal(err)
	}
	if header[0] != 22 || len(record) < 4 || record[0] != 1 || int(record[1])<<16|int(record[2])<<8|int(record[3]) != len(record)-4 {
		t.Fatalf("crypto/tls did not write one ClientHello in one record: header % x", header)
	}
	ext := []byte{0xfe, 0x0d, 0x00, 0x04, 0x00, 0x00, 0x01, 0x00}
	body := record[4:]
	at := 2 + 32
	field := func(lenBytes int) {
		if at+lenBytes > len(body) {
			t.Fatalf("ClientHello ends at byte %d, inside a length field", len(body))
		}
		n := int(body[at])
		if lenBytes == 2 {
			n = n<<8 | int(body[at+1])
		}
		at += lenBytes + n
	}
	field(1)
	field(2)
	field(1)
	if at+2 > len(body) {
		t.Fatalf("ClientHello has no extensions block")
	}
	for e := at + 2; e < len(body); e += 4 + (int(body[e+2])<<8 | int(body[e+3])) {
		if e+4 > len(body) {
			t.Fatalf("ClientHello extension at byte %d runs past its end", e)
		}
		if body[e] == 0xfe && body[e+1] == 0x0d {
			t.Fatal("crypto/tls already wrote an Encrypted Client Hello extension")
		}
	}
	extLen := int(body[at])<<8 | int(body[at+1]) + len(ext)
	body[at], body[at+1] = byte(extLen>>8), byte(extLen)
	body = append(body, ext...)
	hsLen := len(body)
	out := append([]byte{header[0], header[1], header[2], byte((hsLen + 4) >> 8), byte(hsLen + 4)},
		record[0], byte(hsLen>>16), byte(hsLen>>8), byte(hsLen))
	return append(out, body...)
}

func TestWebProxyServesAnEncryptedClientHelloTunnel(t *testing.T) {
	upstream := httptest.NewTLSServer(http.NotFoundHandler())
	defer upstream.Close()
	env := newWebProxyEnv(t, upstream, nil)
	resp, _, conn, br := env.send(t, connectReq("served.example:443"))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT status %d, want 200", resp.StatusCode)
	}
	if _, err := conn.Write(echClientHello(t, "cloudflare-ech.com")); err != nil {
		t.Fatal(err)
	}
	if answer, _ := io.ReadAll(br); len(answer) == 0 {
		t.Error("the upstream's answer to the hello did not come back through the tunnel")
	}
	line := env.log.next(t)
	if line["verdict"] != "served" || line["reason"] != "connect" {
		t.Errorf("log line %v, want served connect", line)
	}
	wantContains(t, fmt.Sprint(line["detail"]), "encrypted client hello, outer server name cloudflare-ech.com")
}

func TestWebProxyChecksTheOuterNameOfAnEncryptedClientHello(t *testing.T) {
	reached := make(chan struct{}, 8)
	upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached <- struct{}{}
	}))
	upstream.StartTLS()
	defer upstream.Close()
	env := newWebProxyEnv(t, upstream, nil)
	for name, c := range map[string]struct{ outer, detail string }{
		"registry":     {"files.pythonhosted.org", "a registry or tool-download host"},
		"private name": {"router.lan", "a name under .lan"},
		"single label": {"workspace", "a single-label name"},
		"no name":      {"", "with no outer server name"},
	} {
		t.Run(name, func(t *testing.T) {
			resp, _, conn, br := env.send(t, connectReq("served.example:443"))
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("CONNECT status %d, want 200", resp.StatusCode)
			}
			conn.SetDeadline(time.Now().Add(30 * time.Second))
			if _, err := conn.Write(echClientHello(t, c.outer)); err != nil {
				t.Fatal(err)
			}
			if answer, _ := io.ReadAll(br); len(answer) > 0 {
				t.Errorf("read %d bytes through the tunnel; want it closed", len(answer))
			}
			line := env.log.next(t)
			if line["verdict"] != "refused" || line["reason"] != "sni_mismatch" {
				t.Errorf("log line %v, want refused sni_mismatch", line)
			}
			wantContains(t, fmt.Sprint(line["detail"]), "encrypted client hello")
			wantContains(t, fmt.Sprint(line["detail"]), c.detail)
		})
	}
	select {
	case <-reached:
		t.Error("a request reached the upstream through a refused tunnel")
	default:
	}
}

func TestWebProxyServesAMatchingNameWithAnEncryptedClientHelloExtension(t *testing.T) {
	upstream := httptest.NewTLSServer(http.NotFoundHandler())
	defer upstream.Close()
	env := newWebProxyEnv(t, upstream, nil)
	resp, _, conn, br := env.send(t, connectReq("served.example:443"))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT status %d, want 200", resp.StatusCode)
	}
	if _, err := conn.Write(echClientHello(t, "served.example")); err != nil {
		t.Fatal(err)
	}
	io.ReadAll(br)
	line := env.log.next(t)
	if line["verdict"] != "served" || line["reason"] != "connect" {
		t.Errorf("log line %v, want served connect", line)
	}
	wantContains(t, fmt.Sprint(line["detail"]), "server name served.example, with an encrypted client hello extension")
}

func TestWebProxyCountsAClientThatClosesFirstAsAFailure(t *testing.T) {
	upstream := httptest.NewTLSServer(http.NotFoundHandler())
	defer upstream.Close()
	env := newWebProxyEnv(t, upstream, nil)
	resp, _, conn, br := env.send(t, connectReq("served.example:443"))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT status %d, want 200", resp.StatusCode)
	}
	conn.(*net.TCPConn).CloseWrite()
	io.ReadAll(br)
	line := env.log.next(t)
	if line["verdict"] != "failed" || line["reason"] != "client_error" {
		t.Errorf("log line %v, want failed client_error", line)
	}
	wantContains(t, fmt.Sprint(line["detail"]), "the client closed the tunnel before sending anything")
}

func openTunnel(t *testing.T, env *webProxyEnv) *tls.Conn {
	t.Helper()
	resp, _, conn, br := env.send(t, connectReq("served.example:443"))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT status %d, want 200", resp.StatusCode)
	}
	tc := tls.Client(&bufferedConn{Conn: conn, r: br}, &tls.Config{ServerName: "served.example", InsecureSkipVerify: true})
	if _, err := io.WriteString(tc, "GET / HTTP/1.1\r\nHost: served.example\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	got, err := http.ReadResponse(bufio.NewReader(tc), nil)
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, got.Body)
	return tc
}

func TestWebProxyEndsAnIdleTunnel(t *testing.T) {
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer upstream.Close()
	env := newWebProxyEnv(t, upstream, nil)
	env.proxy.idleTimeout = 200 * time.Millisecond
	tc := openTunnel(t, env)
	line := env.log.next(t)
	if line["verdict"] != "served" || line["reason"] != "connect" {
		t.Errorf("log line %v, want served connect once the tunnel went idle", line)
	}
	if _, err := tc.Read(make([]byte, 1)); err == nil {
		t.Error("the idle tunnel is still open")
	}
}

func TestWebProxyLogsOpenTunnelsAtShutdown(t *testing.T) {
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer upstream.Close()
	env := newWebProxyEnv(t, upstream, nil)
	openTunnel(t, env)
	env.proxy.closeTunnels()
	line := env.log.next(t)
	if line["verdict"] != "served" || line["reason"] != "connect" {
		t.Errorf("log line %v, want served connect for the tunnel closed at shutdown", line)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := env.proxy.waitTunnels(ctx); err != nil {
		t.Fatal(err)
	}
	late, err := net.Dial("tcp", env.server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer late.Close()
	io.WriteString(late, connectReq("served.example:443"))
	if resp, err := http.ReadResponse(bufio.NewReader(late), nil); err != nil || resp.StatusCode != http.StatusServiceUnavailable {
		t.Errorf("answer %v, %v during shutdown; want 503", resp, err)
	}
	if line := env.log.next(t); line["verdict"] != "failed" || line["reason"] != "shutdown" || line["host"] != "served.example" {
		t.Errorf("log line %v, want failed shutdown for served.example, asked for during shutdown", line)
	}
	wantContains(t, env.scrape(t), `via_maris_web_requests_total{verdict="failed",reason="shutdown"} 1`+"\n")
}

func TestWebProxyAnswersAnHTTPReadDuringShutdown(t *testing.T) {
	upstream := httptest.NewServer(http.NotFoundHandler())
	defer upstream.Close()
	env := newWebProxyEnv(t, nil, upstream)
	env.proxy.closeTunnels()
	resp, _, _, _ := env.send(t, getReq("http://served.example/"))
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Errorf("status %d during shutdown, want 503", resp.StatusCode)
	}
	if line := env.log.next(t); line["verdict"] != "failed" || line["reason"] != "shutdown" || line["host"] != "served.example" {
		t.Errorf("log line %v, want failed shutdown for served.example", line)
	}
	wantContains(t, env.scrape(t), `via_maris_web_requests_total{verdict="failed",reason="shutdown"} 1`+"\n")
}

func TestWebProxyCountsAnUpgradedHTTPConnection(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Connection", "Upgrade")
		w.Header().Set("Upgrade", "echo")
		w.WriteHeader(http.StatusSwitchingProtocols)
		conn, brw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		buf := make([]byte, 5)
		if _, err := io.ReadFull(brw, buf); err == nil {
			conn.Write(buf)
		}
	}))
	defer upstream.Close()
	env := newWebProxyEnv(t, nil, upstream)
	conn, err := net.Dial("tcp", env.server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	io.WriteString(conn, "GET http://served.example/ws HTTP/1.1\r\nHost: served.example\r\nConnection: Upgrade\r\nUpgrade: echo\r\n\r\n")
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil || resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("answer %v, %v; want 101", resp, err)
	}
	io.WriteString(conn, "hello")
	echo := make([]byte, 5)
	if _, err := io.ReadFull(br, echo); err != nil || string(echo) != "hello" {
		t.Fatalf("echo %q, %v", echo, err)
	}
	line := env.log.next(t)
	if up, down := line["bytes_up"].(float64), line["bytes_down"].(float64); up < 5 || down < 5 {
		t.Errorf("bytes up %v, down %v; the upgraded connection carried 5 each way", up, down)
	}
	wantContains(t, fmt.Sprint(line["detail"]), "101")
}

func holdingUpgrade(release chan struct{}) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Connection", "Upgrade")
		w.Header().Set("Upgrade", "echo")
		w.WriteHeader(http.StatusSwitchingProtocols)
		conn, _, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		closed := make(chan struct{})
		go func() { io.Copy(io.Discard, conn); close(closed) }()
		select {
		case <-closed:
		case <-release:
		}
	}))
}

func openUpgrade(t *testing.T, env *webProxyEnv) *bufio.Reader {
	t.Helper()
	conn, err := net.Dial("tcp", env.server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	io.WriteString(conn, "GET http://served.example/ws HTTP/1.1\r\nHost: served.example\r\nConnection: Upgrade\r\nUpgrade: echo\r\n\r\n")
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil || resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("answer %v, %v; want 101", resp, err)
	}
	return br
}

func TestWebProxyEndsAnIdleUpgradedConnection(t *testing.T) {
	release := make(chan struct{})
	upstream := holdingUpgrade(release)
	defer upstream.Close()
	defer close(release)
	env := newWebProxyEnv(t, nil, upstream)
	env.proxy.idleTimeout = 200 * time.Millisecond
	br := openUpgrade(t, env)
	line := env.log.next(t)
	if line["verdict"] != "served" || line["reason"] != "http" {
		t.Errorf("log line %v, want served http once the upgraded connection went idle", line)
	}
	if _, err := br.ReadByte(); err == nil {
		t.Error("the idle upgraded connection is still open")
	}
}

func TestWebProxyClosesUpgradedConnectionsAtShutdown(t *testing.T) {
	release := make(chan struct{})
	upstream := holdingUpgrade(release)
	defer upstream.Close()
	defer close(release)
	env := newWebProxyEnv(t, nil, upstream)
	br := openUpgrade(t, env)
	env.proxy.closeTunnels()
	line := env.log.next(t)
	if line["verdict"] != "served" || line["reason"] != "http" {
		t.Errorf("log line %v, want served http for the upgraded connection closed at shutdown", line)
	}
	if _, err := br.ReadByte(); err == nil {
		t.Error("the upgraded connection is still open after shutdown")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := env.proxy.waitTunnels(ctx); err != nil {
		t.Fatal(err)
	}
}

func TestWebProxyClosesTunnelsBeforeWaitingOnHTTPReads(t *testing.T) {
	release := make(chan struct{})
	streaming := make(chan struct{})
	httpUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("a"))
		w.(http.Flusher).Flush()
		close(streaming)
		select {
		case <-r.Context().Done():
		case <-release:
		}
	}))
	defer httpUpstream.Close()
	defer close(release)
	tlsUpstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer tlsUpstream.Close()
	env := newWebProxyEnv(t, tlsUpstream, httpUpstream)
	openTunnel(t, env)
	reader, err := net.Dial("tcp", env.server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	io.WriteString(reader, getReq("http://served.example/stream"))
	<-streaming
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- env.proxy.shutdown(ctx, env.server.Config) }()
	if line := env.log.next(t); line["verdict"] != "served" || line["reason"] != "connect" {
		t.Errorf("log line %v, want the tunnel's served connect while the http read is still open", line)
	}
	release <- struct{}{}
	if err := <-done; err != nil {
		t.Errorf("shutdown returned %v once the http read finished", err)
	}
}

func TestWebProxyServesAnHTTPRead(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Proxy-Authorization") != "" {
			t.Error("the proxy passed a hop-by-hop header on")
		}
		fmt.Fprintf(w, "plain read of %s%s?%s", r.Host, r.URL.Path, r.URL.RawQuery)
	}))
	defer upstream.Close()
	env := newWebProxyEnv(t, nil, upstream)
	proxyURL, _ := url.Parse(env.server.URL)
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}
	req, _ := http.NewRequest(http.MethodGet, "http://served.example/page?q=1", nil)
	req.Header.Set("Proxy-Authorization", "Basic eDp5")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "plain read of served.example/page?q=1" {
		t.Errorf("status %d, body %q", resp.StatusCode, body)
	}
	line := env.log.next(t)
	if line["verdict"] != "served" || line["reason"] != "http" || line["host"] != "served.example" || line["method"] != "GET" {
		t.Errorf("log line %v, want served http GET for served.example", line)
	}
	if down := line["bytes_down"].(float64); down != float64(len(body)) {
		t.Errorf("bytes_down %v, want %d", down, len(body))
	}
	if d := env.dials(); !slices.Equal(d, []string{"93.184.215.14:80"}) {
		t.Errorf("dialed %q, want the checked address 93.184.215.14:80", d)
	}
	wantContains(t, env.scrape(t), `via_maris_web_requests_total{verdict="served",reason="http"} 1`+"\n")
}

func TestWebProxyLogsAnHTTPReadCutOffMidBody(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "1000")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(strings.Repeat("x", 100)))
		w.(http.Flusher).Flush()
		conn, _, err := http.NewResponseController(w).Hijack()
		if err == nil {
			conn.Close()
		}
	}))
	defer upstream.Close()
	env := newWebProxyEnv(t, nil, upstream)
	conn, err := net.Dial("tcp", env.server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	io.WriteString(conn, getReq("http://served.example/big"))
	io.ReadAll(conn)
	line := env.log.next(t)
	if line["verdict"] != "failed" || line["reason"] != "upstream_error" || line["host"] != "served.example" {
		t.Errorf("log line %v, want failed upstream_error for served.example", line)
	}
	wantContains(t, env.scrape(t), `via_maris_web_requests_total{verdict="failed",reason="upstream_error"} 1`+"\n")
}

func TestWebProxyRefusesWhatIsNotAProxyRequest(t *testing.T) {
	env := newWebProxyEnv(t, nil, nil)
	for _, raw := range []string{
		"GET /metrics HTTP/1.1\r\nHost: proxy\r\nConnection: close\r\n\r\n",
		"GET ftp://served.example/ HTTP/1.1\r\nHost: served.example\r\nConnection: close\r\n\r\n",
		"GET https://served.example/ HTTP/1.1\r\nHost: served.example\r\nConnection: close\r\n\r\n",
	} {
		resp, body, _, _ := env.send(t, raw)
		if resp.StatusCode != http.StatusForbidden {
			t.Errorf("%q: status %d, want 403", raw[:strings.IndexByte(raw, '\r')], resp.StatusCode)
		}
		wantContains(t, body, "via-maris web-proxy: refused ")
		if line := env.log.next(t); line["reason"] != "port" {
			t.Errorf("log line %v, want reason port", line)
		}
	}
}

func TestWebProxyCreatesEveryRefusedHostSeriesAtZero(t *testing.T) {
	env := newWebProxyEnv(t, nil, nil)
	metrics := env.scrape(t)
	for _, h := range webProxyFixtureSet {
		wantContains(t, metrics, `via_maris_web_requests_total{verdict="refused",reason="registry",host="`+h+`"} 0`+"\n")
	}
	for _, s := range []string{
		`{verdict="served",reason="connect"} 0`,
		`{verdict="served",reason="http"} 0`,
		`{verdict="refused",reason="address_literal"} 0`,
		`{verdict="refused",reason="single_label"} 0`,
		`{verdict="refused",reason="private_name"} 0`,
		`{verdict="refused",reason="private_address"} 0`,
		`{verdict="refused",reason="sni_mismatch"} 0`,
		`{verdict="refused",reason="not_tls"} 0`,
		`{verdict="refused",reason="port"} 0`,
		`{verdict="failed",reason="upstream_error"} 0`,
		`{verdict="failed",reason="client_error"} 0`,
		`{verdict="failed",reason="shutdown"} 0`,
	} {
		wantContains(t, metrics, "via_maris_web_requests_total"+s+"\n")
	}
	if n := strings.Count(metrics, `reason="registry"`); n != len(webProxyFixtureSet) {
		t.Errorf("%d registry series, want one per refused host (%d)", n, len(webProxyFixtureSet))
	}
}
