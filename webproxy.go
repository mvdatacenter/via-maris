package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// What the web proxy refuses, in what order, and what it logs and counts:
// docs/configuration.md, "The web proxy".

type WebProxyConfig struct {
	Listen              string `json:"listen"`
	MetricsListen       string `json:"metricsListen"`
	GatewayConfig       string `json:"gatewayConfig"`
	UnfrontedRegistries string `json:"unfrontedRegistries"`
	RefusalNote         string `json:"refusalNote"`
}

const defaultRefusalNote = "packages come through via-maris"

func loadWebProxyConfig(path string) (*WebProxyConfig, error) {
	var c WebProxyConfig
	if err := decodeStrict(path, &c); err != nil {
		return nil, err
	}
	if c.Listen == "" || c.MetricsListen == "" || c.Listen == c.MetricsListen {
		return nil, fmt.Errorf("%s: listen and metricsListen are required and differ", path)
	}
	if c.GatewayConfig == "" || c.UnfrontedRegistries == "" {
		return nil, fmt.Errorf("%s: gatewayConfig and unfrontedRegistries are required", path)
	}
	if c.RefusalNote == "" {
		c.RefusalNote = defaultRefusalNote
	}
	return &c, nil
}

type UnfrontedRegistry struct {
	Host  string `json:"host"`
	Route string `json:"route"`
}

type unfrontedRegistries struct {
	Registries []UnfrontedRegistry `json:"registries"`
}

func loadRefusedSet(gatewayPath, unfrontedPath string) (map[string]string, error) {
	var gw Config
	if err := decodeStrict(gatewayPath, &gw); err != nil {
		return nil, err
	}
	set := map[string]string{}
	put := func(host, why string) {
		host = strings.TrimSuffix(strings.ToLower(host), ".")
		if _, ok := set[host]; !ok {
			set[host] = why
		}
	}
	urlHost := func(raw, field string) (string, error) {
		if raw == "" {
			return "", nil
		}
		u, err := url.Parse(raw)
		if err != nil || u.Hostname() == "" {
			return "", fmt.Errorf("%s: %s %q names no host", gatewayPath, field, raw)
		}
		return u.Hostname(), nil
	}
	putURL := func(raw, field, why string) error {
		host, err := urlHost(raw, field)
		if err != nil || host == "" {
			return err
		}
		put(host, why)
		return nil
	}
	for _, up := range gw.Upstreams {
		why := "via-maris upstream " + up.Name
		if err := up.validateTerraform(); err != nil {
			return nil, fmt.Errorf("%s: upstream %s: %w", gatewayPath, up.Name, err)
		}
		for _, release := range up.Terraform {
			host, _, _ := strings.Cut(release.Address, "/")
			put(host, why)
			for _, archive := range release.Archives {
				if err := putURL(archive.URL, release.Address, why); err != nil {
					return nil, err
				}
			}
		}
		for field, raw := range map[string]string{"url": up.URL, "files": up.Files, "index": up.Index, "sumdb": up.SumDB} {
			if err := putURL(raw, "upstream "+up.Name+" "+field, why); err != nil {
				return nil, err
			}
		}
		for _, h := range up.Hosts {
			put(h, why)
		}
		for _, f := range up.Pinned {
			field := "upstream " + up.Name + " file " + f.Name + " url"
			if f.AllowWebProxy {
				if _, err := urlHost(f.URL, field); err != nil {
					return nil, err
				}
				continue
			}
			if err := putURL(f.URL, field, "via-maris pinned file in upstream "+up.Name); err != nil {
				return nil, err
			}
		}
	}
	if b := gw.ByName; b != nil {
		if b.NPM != nil {
			for _, h := range b.NPM.Hosts {
				put(h, "via-maris by-name npm front end")
			}
		}
		if b.Maven != nil {
			for _, l := range b.Maven.Listings {
				if err := putURL(l, "byName.maven listing", "via-maris by-name Maven front end"); err != nil {
					return nil, err
				}
			}
			if b.Maven.Files != "" {
				if files := upstreamIn(&gw, b.Maven.Files); files != nil {
					for _, f := range files.Pinned {
						if f.AllowWebProxy {
							return nil, fmt.Errorf("%s: byName.maven: file %s sets allowWebProxy, which conflicts with serving its host by name", gatewayPath, f.Name)
						}
					}
				}
			}
		}
	}

	var un unfrontedRegistries
	if err := decodeStrict(unfrontedPath, &un); err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	for _, r := range un.Registries {
		switch {
		case !hostName.MatchString(r.Host):
			return nil, fmt.Errorf("%s: host %q is not a lower-case DNS name", unfrontedPath, r.Host)
		case seen[r.Host]:
			return nil, fmt.Errorf("%s: host %s is repeated", unfrontedPath, r.Host)
		case r.Route == "":
			return nil, fmt.Errorf("%s: host %s names no route", unfrontedPath, r.Host)
		}
		seen[r.Host] = true
		put(r.Host, "unfronted registry: "+r.Route)
	}
	if len(set) == 0 {
		return nil, fmt.Errorf("%s and %s yield an empty refused set; a proxy refusing nothing would carry every registry", gatewayPath, unfrontedPath)
	}
	return set, nil
}

var reservedSuffixes = []string{".cluster.local", ".svc", ".local", ".lan", ".internal", ".invalid", ".localhost", ".home.arpa"}

var nonPublicRanges = func() []netip.Prefix {
	var out []netip.Prefix
	for _, s := range []string{
		"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
		"192.0.0.0/24", "192.0.2.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24",
		"203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
		"::/128", "::1/128", "::ffff:0:0/96", "64:ff9b::/96", "64:ff9b:1::/48", "2001::/32",
		"2001:db8::/32", "2002::/16", "fc00::/7", "fe80::/10", "ff00::/8",
	} {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}()

func publicAddress(a netip.Addr) bool {
	a = a.WithZone("")
	if !a.IsValid() || !a.IsGlobalUnicast() {
		return false
	}
	for _, p := range nonPublicRanges {
		if p.Contains(a) {
			return false
		}
	}
	return true
}

// numericLabel reports a final label that only an address parser reads, as
// inet_aton reads 127.1, 2130706433 and 0x7f000001. No top-level domain is
// numeric.
func numericLabel(label string) bool {
	digits := strings.TrimPrefix(label, "0x")
	if label == "" || digits == "" {
		return false
	}
	hex := digits != label
	for _, c := range digits {
		if !('0' <= c && c <= '9' || hex && 'a' <= c && c <= 'f') {
			return false
		}
	}
	return true
}

type webSeries struct{ verdict, reason, host string }

var webSeriesKinds = []webSeries{
	{"served", "connect", ""},
	{"served", "http", ""},
	{"refused", "address_literal", ""},
	{"refused", "single_label", ""},
	{"refused", "private_name", ""},
	{"refused", "private_address", ""},
	{"refused", "sni_mismatch", ""},
	{"refused", "not_tls", ""},
	{"refused", "port", ""},
	{"failed", "upstream_error", ""},
	{"failed", "client_error", ""},
	{"failed", "shutdown", ""},
}

type webProxy struct {
	refused      map[string]string
	note         string
	lookup       func(ctx context.Context, network, host string) ([]netip.Addr, error)
	dial         func(ctx context.Context, network, addr string) (net.Conn, error)
	helloTimeout time.Duration
	idleTimeout  time.Duration
	transport    *http.Transport

	tunnelMu sync.Mutex
	closing  bool
	tunnels  map[net.Conn]struct{}
	open     sync.WaitGroup

	logMu sync.Mutex
	log   *json.Encoder

	countMu sync.Mutex
	counts  map[webSeries]uint64
}

func newWebProxy(refused map[string]string, note string, logw io.Writer) *webProxy {
	p := &webProxy{
		refused:      refused,
		note:         note,
		lookup:       net.DefaultResolver.LookupNetIP,
		dial:         (&net.Dialer{Timeout: 10 * time.Second}).DialContext,
		helloTimeout: 10 * time.Second,
		idleTimeout:  10 * time.Minute,
		tunnels:      map[net.Conn]struct{}{},
		log:          json.NewEncoder(logw),
		counts:       map[webSeries]uint64{},
	}
	for _, s := range webSeriesKinds {
		p.counts[s] = 0
	}
	for h := range refused {
		p.counts[webSeries{"refused", "registry", h}] = 0
	}
	p.transport = &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			addrs, _ := ctx.Value(checkedAddrs{}).([]netip.Addr)
			_, port, _ := net.SplitHostPort(addr)
			return p.dialChecked(ctx, addrs, port)
		},
		// A connection is dialed for one request's checked address alone.
		DisableKeepAlives:     true,
		ResponseHeaderTimeout: 60 * time.Second,
	}
	return p
}

type checkedAddrs struct{}

func (p *webProxy) dialChecked(ctx context.Context, addrs []netip.Addr, port string) (net.Conn, error) {
	if len(addrs) == 0 {
		return nil, errors.New("no checked address to dial")
	}
	var errs []error
	for _, a := range addrs {
		c, err := p.dial(ctx, "tcp", net.JoinHostPort(a.String(), port))
		if err == nil {
			return c, nil
		}
		errs = append(errs, err)
	}
	return nil, errors.Join(errs...)
}

type webEntry struct {
	start   time.Time
	client  string
	method  string
	host    string
	up      int64
	down    int64
	verdict string
	reason  string
	detail  string
}

type webRefusal struct{ reason, says string }

func (p *webProxy) finish(e *webEntry, verdict, reason, detail string) {
	e.verdict, e.reason, e.detail = verdict, reason, detail
	s := webSeries{verdict, reason, ""}
	if reason == "registry" {
		s.host = e.host
	}
	p.countMu.Lock()
	p.counts[s]++
	p.countMu.Unlock()
	p.logMu.Lock()
	defer p.logMu.Unlock()
	if err := p.log.Encode(map[string]any{
		"time":       e.start.UTC().Format(time.RFC3339Nano),
		"client":     e.client,
		"method":     e.method,
		"host":       e.host,
		"verdict":    e.verdict,
		"reason":     e.reason,
		"detail":     e.detail,
		"bytes_up":   e.up,
		"bytes_down": e.down,
		"ms":         time.Since(e.start).Milliseconds(),
	}); err != nil {
		log.Printf("web-proxy: request log: %v", err)
	}
}

func (p *webProxy) refuse(w http.ResponseWriter, e *webEntry, r webRefusal) {
	p.finish(e, "refused", r.reason, r.says)
	msg := "via-maris web-proxy: refused " + e.host + ": " + r.says
	if p.note != "" {
		msg += "; " + p.note
	}
	http.Error(w, msg, http.StatusForbidden)
}

func (p *webProxy) fail(w http.ResponseWriter, e *webEntry, err error) {
	p.finish(e, "failed", "upstream_error", err.Error())
	http.Error(w, "via-maris web-proxy: could not reach "+e.host+": "+err.Error(), http.StatusBadGateway)
}

func normalizeHost(h string) string {
	return strings.TrimSuffix(strings.ToLower(h), ".")
}

const portRule = "the proxy carries CONNECT to port 443 and http:// to port 80 alone"

func (p *webProxy) nameRefusal(host string) *webRefusal {
	labels := strings.Split(host, ".")
	if _, err := netip.ParseAddr(host); err == nil || numericLabel(labels[len(labels)-1]) {
		return &webRefusal{"address_literal", "an address literal; the proxy carries names alone"}
	}
	if len(labels) < 2 {
		return &webRefusal{"single_label", "a single-label name, which only a search domain resolves"}
	}
	for _, s := range reservedSuffixes {
		if strings.HasSuffix(host, s) || host == s[1:] {
			return &webRefusal{"private_name", "a name under " + s + ", which only a cluster or a local network resolves"}
		}
	}
	if why, ok := p.refused[host]; ok {
		return &webRefusal{"registry", "a registry or tool-download host (" + why + ")"}
	}
	return nil
}

func (p *webProxy) check(ctx context.Context, host, port, wantPort string) ([]netip.Addr, *webRefusal, error) {
	if port != wantPort {
		says := "port " + port
		if port == "" {
			says = "no port"
		}
		return nil, &webRefusal{"port", says + "; " + portRule}, nil
	}
	if r := p.nameRefusal(host); r != nil {
		return nil, r, nil
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	var addrs []netip.Addr
	var errs []error
	for _, network := range []string{"ip4", "ip6"} {
		got, err := p.lookup(ctx, network, host+".")
		if err != nil {
			errs = append(errs, err)
			continue
		}
		for _, a := range got {
			// An A record can come back in its IPv4-mapped form; an AAAA
			// record that is IPv4-mapped is kept so it is refused.
			if network == "ip4" {
				a = a.Unmap()
			}
			addrs = append(addrs, a)
		}
	}
	if len(addrs) == 0 {
		if len(errs) == 0 {
			errs = append(errs, fmt.Errorf("%s has no address", host))
		}
		return nil, nil, errors.Join(errs...)
	}
	for _, a := range addrs {
		if !publicAddress(a) {
			return nil, &webRefusal{"private_address", "resolves to the non-public address " + a.String()}, nil
		}
	}
	return addrs, nil, nil
}

func (p *webProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	e := &webEntry{start: time.Now(), method: r.Method, client: r.RemoteAddr}
	if h, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		e.client = h
	}
	if p.shuttingDown() {
		e.host = normalizeHost(r.URL.Hostname())
		p.finish(e, "failed", "shutdown", "the proxy is shutting down")
		http.Error(w, "via-maris web-proxy: shutting down", http.StatusServiceUnavailable)
		return
	}
	if r.Method == http.MethodConnect {
		p.connect(w, r, e)
		return
	}
	p.plain(w, r, e)
}

func (p *webProxy) connect(w http.ResponseWriter, r *http.Request, e *webEntry) {
	host, port, err := net.SplitHostPort(r.Host)
	if err != nil {
		host, port = r.Host, ""
	}
	e.host = normalizeHost(host)
	addrs, refusal, err := p.check(r.Context(), e.host, port, "443")
	switch {
	case refusal != nil:
		p.refuse(w, e, *refusal)
		return
	case err != nil:
		p.fail(w, e, err)
		return
	}
	upstream, err := p.dialChecked(r.Context(), addrs, port)
	if err != nil {
		p.fail(w, e, err)
		return
	}
	defer upstream.Close()
	hj, ok := w.(http.Hijacker)
	if !ok {
		p.fail(w, e, errors.New("the connection cannot carry a tunnel"))
		return
	}
	client, brw, err := hj.Hijack()
	if err != nil {
		p.fail(w, e, err)
		return
	}
	defer client.Close()
	if !p.track(client, upstream) {
		p.finish(e, "failed", "shutdown", "the proxy is shutting down")
		client.SetWriteDeadline(time.Now().Add(time.Second))
		brw.WriteString("HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
		brw.Flush()
		return
	}
	defer p.untrack(client, upstream)
	if _, err = brw.WriteString("HTTP/1.1 200 Connection established\r\n\r\n"); err == nil {
		err = brw.Flush()
	}
	if err != nil {
		p.finish(e, "failed", "client_error", "answering the CONNECT: "+err.Error())
		return
	}

	var hello bytes.Buffer
	client.SetReadDeadline(time.Now().Add(p.helloTimeout))
	read := &lastErrReader{r: brw.Reader}
	name, ech, isTLS := readServerName(io.TeeReader(read, &hello))
	client.SetReadDeadline(time.Time{})
	e.up = int64(hello.Len())
	shown := name
	if shown == "" {
		shown = "no server name"
	}
	var timeout net.Error
	switch {
	case hello.Len() == 0 && p.shuttingDown():
		p.finish(e, "failed", "shutdown", "the proxy shut down before the client sent its ClientHello")
		return
	case hello.Len() == 0 && errors.As(read.err, &timeout) && timeout.Timeout():
		p.finish(e, "failed", "client_error", fmt.Sprintf("the client sent nothing within %s", p.helloTimeout))
		return
	case hello.Len() == 0:
		p.finish(e, "failed", "client_error", "the client closed the tunnel before sending anything")
		return
	case read.err != nil && p.shuttingDown():
		p.finish(e, "failed", "shutdown", "the proxy shut down while the client was sending its ClientHello")
		return
	case errors.As(read.err, &timeout) && timeout.Timeout():
		p.finish(e, "failed", "client_error", fmt.Sprintf("the client sent %d bytes of a ClientHello and then nothing within %s", hello.Len(), p.helloTimeout))
		return
	case read.err != nil:
		p.finish(e, "failed", "client_error", fmt.Sprintf("the client closed the tunnel after %d bytes of a ClientHello", hello.Len()))
		return
	case !isTLS:
		p.finish(e, "refused", "not_tls", "the tunnel did not open with a TLS ClientHello")
		return
	case normalizeHost(name) == e.host && ech:
		name = "server name " + name + ", with an encrypted client hello extension"
	case normalizeHost(name) == e.host:
		name = "server name " + name
	case ech && name == "":
		p.finish(e, "refused", "sni_mismatch", "encrypted client hello with no outer server name")
		return
	case ech:
		if r := p.nameRefusal(normalizeHost(name)); r != nil {
			p.finish(e, "refused", "sni_mismatch", "encrypted client hello, outer server name "+shown+": "+r.says)
			return
		}
		name = "encrypted client hello, outer server name " + name
	default:
		p.finish(e, "refused", "sni_mismatch", "server name "+shown)
		return
	}
	if _, err := upstream.Write(hello.Bytes()); err != nil {
		p.finish(e, "failed", "upstream_error", err.Error())
		return
	}
	activity := &tunnelActivity{idle: p.idleTimeout}
	activity.touch()
	fromClient := io.MultiReader(io.LimitReader(brw.Reader, int64(brw.Reader.Buffered())), &idleConn{client, activity})
	down := make(chan int64, 1)
	go func() {
		n, _ := io.Copy(&idleConn{client, activity}, &idleConn{upstream, activity})
		// The server has finished sending, so the session is over; closing
		// the client ends the copy below if the client is still open.
		client.Close()
		down <- n
	}()
	n, _ := io.Copy(&idleConn{upstream, activity}, fromClient)
	if cw, ok := upstream.(interface{ CloseWrite() error }); ok {
		cw.CloseWrite()
	}
	e.up += n
	e.down = <-down
	p.finish(e, "served", "connect", name)
}

func (p *webProxy) track(conns ...net.Conn) bool {
	p.tunnelMu.Lock()
	defer p.tunnelMu.Unlock()
	if p.closing {
		return false
	}
	for _, c := range conns {
		p.tunnels[c] = struct{}{}
	}
	p.open.Add(1)
	return true
}

func (p *webProxy) untrack(conns ...net.Conn) {
	p.tunnelMu.Lock()
	for _, c := range conns {
		delete(p.tunnels, c)
	}
	p.tunnelMu.Unlock()
	p.open.Done()
}

func (p *webProxy) shuttingDown() bool {
	p.tunnelMu.Lock()
	defer p.tunnelMu.Unlock()
	return p.closing
}

type lastErrReader struct {
	r   io.Reader
	err error
}

func (r *lastErrReader) Read(b []byte) (int, error) {
	n, err := r.r.Read(b)
	if err != nil {
		r.err = err
	}
	return n, err
}

func (p *webProxy) closeTunnels() {
	p.tunnelMu.Lock()
	defer p.tunnelMu.Unlock()
	p.closing = true
	for c := range p.tunnels {
		c.Close()
	}
}

func (p *webProxy) waitTunnels(ctx context.Context) error {
	done := make(chan struct{})
	go func() {
		p.open.Wait()
		close(done)
	}()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return fmt.Errorf("tunnels still open at shutdown: %w", ctx.Err())
	}
}

type tunnelActivity struct {
	idle time.Duration
	last atomic.Int64
}

func (a *tunnelActivity) touch() { a.last.Store(time.Now().UnixNano()) }

func (a *tunnelActivity) quietFor() time.Duration {
	return time.Since(time.Unix(0, a.last.Load()))
}

// A read that times out while the other direction still carries bytes waits on.
type idleConn struct {
	net.Conn
	a *tunnelActivity
}

func (c *idleConn) Read(b []byte) (int, error) {
	for {
		c.Conn.SetReadDeadline(time.Now().Add(c.a.idle))
		n, err := c.Conn.Read(b)
		if n > 0 {
			c.a.touch()
		}
		var ne net.Error
		if n == 0 && errors.As(err, &ne) && ne.Timeout() && c.a.quietFor() < c.a.idle {
			continue
		}
		return n, err
	}
}

func (c *idleConn) Write(b []byte) (int, error) {
	c.Conn.SetWriteDeadline(time.Now().Add(c.a.idle))
	n, err := c.Conn.Write(b)
	if n > 0 {
		c.a.touch()
	}
	return n, err
}

func readServerName(r io.Reader) (name string, ech, isTLS bool) {
	var hello *tls.ClientHelloInfo
	errRead := errors.New("hello read")
	_ = tls.Server(readOnlyConn{r}, &tls.Config{
		GetEncryptedClientHelloKeys: func(h *tls.ClientHelloInfo) ([]tls.EncryptedClientHelloKey, error) {
			hello, ech = h, true
			return nil, errRead
		},
		GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
			hello = h
			return nil, errRead
		},
	}).Handshake()
	if hello == nil {
		return "", false, false
	}
	return hello.ServerName, ech, true
}

type readOnlyConn struct{ r io.Reader }

func (c readOnlyConn) Read(b []byte) (int, error)       { return c.r.Read(b) }
func (readOnlyConn) Write(b []byte) (int, error)        { return 0, io.ErrClosedPipe }
func (readOnlyConn) Close() error                       { return nil }
func (readOnlyConn) LocalAddr() net.Addr                { return &net.TCPAddr{} }
func (readOnlyConn) RemoteAddr() net.Addr               { return &net.TCPAddr{} }
func (readOnlyConn) SetDeadline(t time.Time) error      { return nil }
func (readOnlyConn) SetReadDeadline(t time.Time) error  { return nil }
func (readOnlyConn) SetWriteDeadline(t time.Time) error { return nil }

func (p *webProxy) plain(w http.ResponseWriter, r *http.Request, e *webEntry) {
	if !r.URL.IsAbs() || r.URL.Scheme != "http" {
		e.host = normalizeHost(r.URL.Hostname())
		if e.host == "" {
			e.host = normalizeHost(r.Host)
		}
		p.refuse(w, e, webRefusal{"port", "not an absolute-form http:// request; " + portRule})
		return
	}
	e.host = normalizeHost(r.URL.Hostname())
	port := r.URL.Port()
	if port == "" {
		port = "80"
	}
	addrs, refusal, err := p.check(r.Context(), e.host, port, "80")
	switch {
	case refusal != nil:
		p.refuse(w, e, *refusal)
		return
	case err != nil:
		p.fail(w, e, err)
		return
	}
	body := &countingReader{r: r.Body}
	if r.Body != nil && r.Body != http.NoBody {
		r.Body = body
	}
	cw := &countingWriter{ResponseWriter: w, p: p}
	defer func() {
		if cw.upgraded != nil {
			p.untrack(cw.upgraded)
		}
	}()
	var failure error
	rp := &httputil.ReverseProxy{
		// Hop-by-hop headers, Proxy-Authorization among them, are dropped
		// before Rewrite runs, and Rewrite adds no X-Forwarded headers.
		Rewrite:   func(pr *httputil.ProxyRequest) {},
		Transport: p.transport,
		ErrorLog:  log.New(io.Discard, "", 0),
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			failure = err
			if cw.refusedAtShutdown {
				return
			}
			http.Error(w, "via-maris web-proxy: could not reach "+e.host+": "+err.Error(), http.StatusBadGateway)
		},
	}
	defer func() {
		if v := recover(); v != nil {
			e.up, e.down = body.n+atomic.LoadInt64(&cw.upgradedUp), atomic.LoadInt64(&cw.n)
			p.finish(e, "failed", "upstream_error", "the response was cut off after its headers")
			panic(v)
		}
	}()
	rp.ServeHTTP(cw, r.WithContext(context.WithValue(r.Context(), checkedAddrs{}, addrs)))
	e.up, e.down = body.n+atomic.LoadInt64(&cw.upgradedUp), atomic.LoadInt64(&cw.n)
	switch {
	case cw.refusedAtShutdown:
		p.finish(e, "failed", "shutdown", "the proxy is shutting down")
		return
	case failure != nil:
		p.finish(e, "failed", "upstream_error", failure.Error())
		return
	}
	p.finish(e, "served", "http", fmt.Sprintf("%d %s", cw.status, http.StatusText(cw.status)))
}

type countingReader struct {
	r io.ReadCloser
	n int64
}

func (c *countingReader) Read(b []byte) (int, error) {
	n, err := c.r.Read(b)
	c.n += int64(n)
	return n, err
}

func (c *countingReader) Close() error { return c.r.Close() }

type countingWriter struct {
	http.ResponseWriter
	p                 *webProxy
	n                 int64
	upgradedUp        int64
	status            int
	upgraded          net.Conn
	refusedAtShutdown bool
}

func (c *countingWriter) WriteHeader(code int) {
	if c.status == 0 {
		c.status = code
	}
	c.ResponseWriter.WriteHeader(code)
}

func (c *countingWriter) Write(b []byte) (int, error) {
	if c.status == 0 {
		c.status = http.StatusOK
	}
	n, err := c.ResponseWriter.Write(b)
	atomic.AddInt64(&c.n, int64(n))
	return n, err
}

// Unwrap lets the reverse proxy flush a streamed answer through the writer
// underneath.
func (c *countingWriter) Unwrap() http.ResponseWriter { return c.ResponseWriter }

func (c *countingWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	conn, brw, err := http.NewResponseController(c.ResponseWriter).Hijack()
	if err != nil {
		return nil, nil, err
	}
	if !c.p.track(conn) {
		conn.Close()
		c.refusedAtShutdown = true
		return nil, nil, errors.New("the proxy is shutting down")
	}
	c.upgraded = conn
	c.status = http.StatusSwitchingProtocols
	activity := &tunnelActivity{idle: c.p.idleTimeout}
	activity.touch()
	counted := &countingConn{Conn: &idleConn{conn, activity}, w: c}
	buffered := io.LimitReader(brw.Reader, int64(brw.Reader.Buffered()))
	return counted, bufio.NewReadWriter(bufio.NewReader(io.MultiReader(buffered, counted)), bufio.NewWriter(counted)), nil
}

type countingConn struct {
	net.Conn
	w *countingWriter
}

func (c *countingConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	atomic.AddInt64(&c.w.upgradedUp, int64(n))
	return n, err
}

func (c *countingConn) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	atomic.AddInt64(&c.w.n, int64(n))
	return n, err
}

func (p *webProxy) metrics(w http.ResponseWriter, r *http.Request) {
	p.countMu.Lock()
	series := make([]webSeries, 0, len(p.counts))
	for s := range p.counts {
		series = append(series, s)
	}
	counts := make(map[webSeries]uint64, len(p.counts))
	for s, n := range p.counts {
		counts[s] = n
	}
	p.countMu.Unlock()
	sort.Slice(series, func(i, j int) bool {
		a, b := series[i], series[j]
		if a.verdict != b.verdict {
			return a.verdict < b.verdict
		}
		if a.reason != b.reason {
			return a.reason < b.reason
		}
		return a.host < b.host
	})
	w.Header().Set("Content-Type", "text/plain; version=0.0.4")
	fmt.Fprintf(w, "via_maris_build_info{version=%q} 1\n", version)
	fmt.Fprintln(w, "# TYPE via_maris_web_requests_total counter")
	for _, s := range series {
		if s.host != "" {
			fmt.Fprintf(w, "via_maris_web_requests_total{verdict=%q,reason=%q,host=%q} %d\n", s.verdict, s.reason, s.host, counts[s])
		} else {
			fmt.Fprintf(w, "via_maris_web_requests_total{verdict=%q,reason=%q} %d\n", s.verdict, s.reason, counts[s])
		}
	}
}

func webProxyMain(path string) error {
	cfg, err := loadWebProxyConfig(path)
	if err != nil {
		return err
	}
	set, err := loadRefusedSet(cfg.GatewayConfig, cfg.UnfrontedRegistries)
	if err != nil {
		return err
	}
	p := newWebProxy(set, cfg.RefusalNote, os.Stdout)
	mux := http.NewServeMux()
	mux.HandleFunc("/metrics", p.metrics)
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "ready, refusing %d registry hosts (via-maris %s)\n", len(set), version)
	})
	proxyLn, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		return err
	}
	metricsLn, err := net.Listen("tcp", cfg.MetricsListen)
	if err != nil {
		proxyLn.Close()
		return err
	}
	srv := &http.Server{Handler: p, ReadHeaderTimeout: 30 * time.Second}
	metricsSrv := &http.Server{Handler: mux, ReadHeaderTimeout: 30 * time.Second}
	served := make(chan error, 2)
	go func() { served <- srv.Serve(proxyLn) }()
	go func() { served <- metricsSrv.Serve(metricsLn) }()
	log.Printf("via-maris %s web-proxy refusing %d registry hosts, listening on %s, metrics on %s", version, len(set), cfg.Listen, cfg.MetricsListen)
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	select {
	case err := <-served:
		return err
	case <-ctx.Done():
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := p.shutdown(shutdown, srv); err != nil {
		log.Printf("web-proxy: shutdown cut short: %v", err)
	}
	metricsSrv.Shutdown(shutdown)
	return nil
}

func (p *webProxy) shutdown(ctx context.Context, srv *http.Server) error {
	p.closeTunnels()
	tunnelErr := p.waitTunnels(ctx)
	return errors.Join(tunnelErr, srv.Shutdown(ctx))
}
