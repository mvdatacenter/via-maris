package main

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestDNSMatcherFollowsCiliumPatterns(t *testing.T) {
	listed, err := dnsMatcher([]dnsRule{
		{MatchPattern: "**.cluster.local"},
		{MatchPattern: "**.lan"},
		{MatchName: "GitHub.com"},
		{MatchPattern: "*.actions.githubusercontent.com"},
	})
	if err != nil {
		t.Fatal(err)
	}
	for q, want := range map[string]bool{
		"github.com":                             true,
		"github.com.":                            true,
		"GITHUB.COM":                             true,
		"api.github.com.":                        false,
		"via-maris.via-maris.svc.cluster.local.": true,
		"cluster.local.":                         false,
		"pypi.org.lan.":                          true,
		"pypi.org.":                              false,
		"pipelines.actions.githubusercontent.com.":   true,
		"a.pipelines.actions.githubusercontent.com.": false,
		"actions.githubusercontent.com.":             false,
		"registry.npmjs.org.cluster.local.evil.com.": false,
	} {
		if got := listed(q); got != want {
			t.Errorf("listed(%q) = %v, want %v", q, got, want)
		}
	}
	all, err := dnsMatcher([]dnsRule{{MatchPattern: "*"}})
	if err != nil {
		t.Fatal(err)
	}
	if !all("pypi.org.") || !all("a.b.c.") {
		t.Error(`a lone "*" matches every name`)
	}
	none, _ := dnsMatcher(nil)
	if none("github.com") {
		t.Error("no rule lists no name")
	}
}

const testPolicy = `{
  "metadata": {"name": "workspace-egress", "namespace": "workspace", "resourceVersion": "%s"},
  "spec": {
    "endpointSelector": {"matchLabels": {"app": "workspace"}},
    "egress": [
      {"toPorts": [{"ports": [{"port": "53", "protocol": "ANY"}],
                    "rules": {"dns": [{"matchPattern": "**.cluster.local"}, {"matchName": "github.com"}%s]}}]},
      {"toEntities": ["cluster"]}
    ]
  }
}`

func policyJSON(rv string, extra ...string) string {
	var more string
	for _, n := range extra {
		more += fmt.Sprintf(`, {"matchName": %q}`, n)
	}
	return fmt.Sprintf(testPolicy, rv, more)
}

func compiled(t *testing.T, js string) *egressPolicy {
	t.Helper()
	var p cnp
	if err := json.Unmarshal([]byte(js), &p); err != nil {
		t.Fatal(err)
	}
	c, err := compilePolicy(p)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestCompilePolicyReadsSelectorAndDNSRules(t *testing.T) {
	p := compiled(t, policyJSON("1"))
	if !p.listed("github.com.") || !p.listed("kube-dns.kube-system.svc.cluster.local.") || p.listed("pypi.org.") {
		t.Error("DNS rules not read from egress[].toPorts[].rules.dns")
	}
	if !p.selects([]string{"k8s:app=workspace", "k8s:io.kubernetes.pod.namespace=workspace"}) {
		t.Error("the workspace pod is selected")
	}
	if p.selects([]string{"k8s:app=reclaim"}) || p.selects(nil) {
		t.Error("a pod without app=workspace is not selected")
	}

	for name, js := range map[string]string{
		"specs":            `{"specs": [{}]}`,
		"no spec":          `{}`,
		"matchExpressions": `{"spec": {"endpointSelector": {"matchExpressions": [{"key": "app", "operator": "Exists"}]}}}`,
	} {
		var p cnp
		json.Unmarshal([]byte(js), &p)
		if _, err := compilePolicy(p); err == nil {
			t.Errorf("%s: compiled a policy the observer cannot read faithfully", name)
		}
	}
}

func TestSelectorKeysCompareWithoutTheirSource(t *testing.T) {
	p := compiled(t, strings.Replace(policyJSON("1"), `"app": "workspace"`, `"k8s:actions.github.com/scale-set-name": "runner-set"`, 1))
	if !p.selects([]string{"k8s:actions.github.com/scale-set-name=runner-set"}) {
		t.Error("k8s:-prefixed selector key matches the pod's k8s: label")
	}
	if p.selects([]string{"k8s:actions.github.com/scale-set-name=other"}) {
		t.Error("a different value is not selected")
	}
}

func metricsText(c *unlistedCounter) string {
	rec := httptest.NewRecorder()
	c.metrics(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	return rec.Body.String()
}

func TestCounterShowsEachNamespaceBeforeItsFirstEvent(t *testing.T) {
	out := metricsText(newUnlistedCounter([]string{"arc-runners", "workspace"}))
	for _, want := range []string{
		`via_maris_egress_unlisted_total{policy_namespace="arc-runners",kind="connection",destination="other"} 0`,
		`via_maris_egress_unlisted_total{policy_namespace="arc-runners",kind="dns",destination="other"} 0`,
		`via_maris_egress_unlisted_total{policy_namespace="workspace",kind="connection",destination="other"} 0`,
		`via_maris_egress_unlisted_total{policy_namespace="workspace",kind="dns",destination="other"} 0`,
		`via_maris_egress_listed_unmatched_total{policy_namespace="arc-runners",destination="other"} 0`,
		`via_maris_egress_listed_unmatched_total{policy_namespace="workspace",destination="other"} 0`,
		`via_maris_egress_lost_events_total{source="HUBBLE_RING_BUFFER"} 0`,
		`via_maris_egress_lost_events_total{source="PERF_EVENT_RING_BUFFER"} 0`,
		`via_maris_egress_lost_events_total{source="other"} 0`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("metrics lack %s:\n%s", want, out)
		}
	}
}

func TestCounterFoldsNamesPastTheCapUnderOther(t *testing.T) {
	c := newUnlistedCounter([]string{"workspace"})
	for i := 0; i < egressMaxNames; i++ {
		c.add("workspace", "dns", fmt.Sprintf("n%d.example.", i))
	}
	c.add("workspace", "dns", "n0.example.")
	c.add("workspace", "dns", "past.example.")
	c.add("workspace", "dns", "past.example.")
	c.add("workspace", "connection", "pypi.org")
	c.addLost(3, 3)
	c.addLost(9, 1)
	c.addLost(1<<40, 2)
	out := metricsText(c)
	for _, want := range []string{
		`{policy_namespace="workspace",kind="dns",destination="n0.example."} 2`,
		`{policy_namespace="workspace",kind="dns",destination="other"} 2`,
		`{policy_namespace="workspace",kind="connection",destination="pypi.org"} 1`,
		`{policy_namespace="workspace",kind="connection",destination="other"} 0`,
		`via_maris_egress_lost_events_total{source="HUBBLE_RING_BUFFER"} 3`,
		`via_maris_egress_lost_events_total{source="other"} 3`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("metrics lack %s", want)
		}
	}
	if strings.Contains(out, "past.example.") {
		t.Error("a name past the cap has a series of its own")
	}
	if n := strings.Count(out, `namespace="workspace",kind="dns"`); n != egressMaxNames+1 {
		t.Errorf("%d dns series, want %d names and other", n, egressMaxNames+1)
	}
}

func pbString(b []byte, num int, s string) []byte { return pbBytes(b, num, []byte(s)) }

type testFlow struct {
	ns        string
	labels    []string
	eventType uint64
	direction uint64
	dnsQuery  string
	dnsType   uint64
	destName  string
	moreNames []string
	proto     int
	port      uint64
	destIP    string
	destLabel string
	verdict   uint64
	reason    uint64
	allowedBy [][]string
}

func (tf testFlow) response() []byte {
	src := pbString(nil, endpointNS, tf.ns)
	for _, l := range tf.labels {
		src = pbString(src, endpointLabels, l)
	}
	f := pbBytes(nil, flowSource, src)
	if tf.destLabel != "" {
		f = pbBytes(f, 9, pbString(nil, 4, tf.destLabel))
	}
	if tf.verdict != 0 {
		f = pbVarint(f, 2, tf.verdict)
		f = pbVarint(f, 25, tf.reason)
	}
	f = pbBytes(f, flowEventType, pbVarint(nil, eventTypeType, tf.eventType))
	if tf.direction != 0 {
		f = pbVarint(f, flowDirection, tf.direction)
	}
	if tf.destIP != "" {
		f = pbBytes(f, flowIP, pbString(nil, ipDestination, tf.destIP))
	}
	if tf.destName != "" {
		f = pbString(f, flowDestNames, tf.destName)
	}
	for _, n := range tf.moreNames {
		f = pbString(f, 14, n)
	}
	if tf.proto != 0 {
		f = pbBytes(f, 6, pbBytes(nil, tf.proto, pbVarint(nil, 2, tf.port)))
	}
	if tf.dnsQuery != "" {
		l7 := pbVarint(nil, l7Type, tf.dnsType)
		l7 = pbBytes(l7, l7DNS, pbString(nil, dnsQuery, tf.dnsQuery))
		f = pbBytes(f, flowL7, l7)
	}
	for _, labels := range tf.allowedBy {
		var pol []byte
		for _, l := range labels {
			pol = pbString(pol, policyLabels, l)
		}
		f = pbBytes(f, flowEgressBy, pol)
	}
	return pbBytes(nil, respFlow, f)
}

func lostEvents(source, n uint64) []byte {
	return pbBytes(nil, respLostEvents, pbVarint(pbVarint(nil, lostSource, source), lostNumEvents, n))
}

var workspacePod = []string{"k8s:app=workspace", "k8s:io.kubernetes.pod.namespace=workspace"}

func dnsRequest(q string) testFlow {
	return testFlow{ns: "workspace", labels: workspacePod, eventType: 129, dnsType: 1, dnsQuery: q}
}

func policyVerdict(dst, ip string, allowedBy ...[]string) testFlow {
	return testFlow{ns: "workspace", labels: workspacePod, eventType: 5, direction: 2, destName: dst, destIP: ip, allowedBy: allowedBy}
}

func policyDrop(dst, ip string) testFlow {
	tf := policyVerdict(dst, ip)
	tf.verdict, tf.reason = 2, 133 // DROPPED, POLICY_DENIED in Cilium v1.19.0 flow.proto
	tf.destLabel = "reserved:world"
	return tf
}

func TestObserveFlowCountsExternalPolicyDrops(t *testing.T) {
	set := &policySet{
		by:       map[string]*egressPolicy{"workspace": compiled(t, policyJSON("1"))},
		services: []netip.Prefix{netip.MustParsePrefix("10.96.0.0/12")},
	}
	for _, tc := range []struct {
		name string
		edit func(*testFlow)
		want string
	}{
		{"default deny", func(f *testFlow) {}, "example.org"},
		{"explicit deny", func(f *testFlow) { f.reason = 181 }, "example.org"},
		{"IPv4", func(f *testFlow) { f.destLabel = "reserved:world-ipv4" }, "example.org"},
		{"IPv6 without DNS", func(f *testFlow) {
			f.destLabel, f.destIP, f.destName = "reserved:world-ipv6", "2001:db8::1", ""
		}, "2001:db8::1"},
		{"another pod", func(f *testFlow) { f.labels = nil }, ""},
		{"ingress", func(f *testFlow) { f.direction = 1 }, ""},
		{"drop notification", func(f *testFlow) { f.eventType = 1 }, ""},
		{"audit", func(f *testFlow) { f.verdict = 4 }, ""},
		{"invalid packet", func(f *testFlow) { f.reason = 134 }, ""},
		{"cluster", func(f *testFlow) { f.destLabel = "reserved:host" }, ""},
		{"no identity", func(f *testFlow) { f.destLabel = "" }, ""},
		{"no destination", func(f *testFlow) { f.destName, f.destIP = "", "" }, ""},
		{"service", func(f *testFlow) { f.destIP = "10.96.0.1" }, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tf := policyDrop("example.org", "192.0.2.1")
			tc.edit(&tf)
			c := newUnlistedCounter([]string{"workspace"})
			if err := observeFlow(tf.response(), set, c); err != nil {
				t.Fatal(err)
			}
			want := newUnlistedCounter([]string{"workspace"})
			if tc.want != "" {
				want.add("workspace", "connection", tc.want)
			}
			if metricsText(c) != metricsText(want) {
				t.Errorf("got %s, want %s", metricsText(c), metricsText(want))
			}
		})
	}
}

const listedPolicy = `{
  "metadata": {"name": "arc-runners-egress", "namespace": "workspace", "resourceVersion": "1"},
  "spec": {
    "endpointSelector": {"matchLabels": {"app": "workspace"}},
    "egress": [
      {"toPorts": [{"ports": [{"port": "53", "protocol": "ANY"}],
                    "rules": {"dns": [{"matchPattern": "*"}]}}]},
      {"toFQDNs": [{"matchName": "github.com"}, {"matchPattern": "*.blob.core.windows.net"}],
       "toPorts": [{"ports": [{"port": "443", "protocol": "TCP"}]}]},
      {"toFQDNs": [{"matchName": "github.com"}], "toPorts": [{"ports": [{"port": "22", "protocol": "TCP"}]}]},
      {"toFQDNs": [{"matchName": "range.example.org"}], "toPorts": [{"ports": [{"port": "8000", "endPort": 8010}]}]},
      {"toFQDNs": [{"matchName": "named.example.org"}], "toPorts": [{"ports": [{"port": "https", "protocol": "TCP"}]}]},
      {"toFQDNs": [{"matchName": "any.example.org"}]}
    ]
  }
}`

func TestObserveFlowKeepsListedHostsOutOfTheUnlistedCount(t *testing.T) {
	set := &policySet{by: map[string]*egressPolicy{"workspace": compiled(t, listedPolicy)}}
	const blob = "productionresultssa0.blob.core.windows.net"
	for _, tc := range []struct {
		name   string
		dst    string
		more   []string
		proto  int
		port   uint64
		listed string // the listed name counted apart, or "" when the connection is unlisted
	}{
		{"pattern on its port", blob, nil, 1, 443, blob},
		{"name on its port", "github.com", nil, 1, 443, "github.com"},
		{"name on its second rule's port", "github.com", nil, 1, 22, "github.com"},
		{"listed name after an unlisted one", "alias.example.net", []string{"github.com"}, 1, 443, "github.com"},
		{"last port of a range with no protocol", "range.example.org", nil, 2, 8010, "range.example.org"},
		{"rule with no ports", "any.example.org", nil, 5, 9, "any.example.org"},
		{"another port", blob, nil, 1, 80, ""},
		{"another rule's port", blob, nil, 1, 22, ""},
		{"another protocol", "github.com", nil, 2, 443, ""},
		{"past the range", "range.example.org", nil, 1, 8011, ""},
		{"named port", "named.example.org", nil, 1, 443, ""},
		{"no port in the flow", "github.com", nil, 0, 0, ""},
		{"name only DNS rules list", "pypi.org", nil, 1, 443, ""},
		{"address with no name", "", nil, 1, 443, ""},
	} {
		for _, dropped := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s dropped %t", tc.name, dropped), func(t *testing.T) {
				tf := policyVerdict(tc.dst, "192.0.2.1", []string{allowAnyEgress})
				if dropped {
					tf = policyDrop(tc.dst, "192.0.2.1")
				}
				tf.moreNames, tf.proto, tf.port = tc.more, tc.proto, tc.port
				c := newUnlistedCounter([]string{"workspace"})
				if err := observeFlow(tf.response(), set, c); err != nil {
					t.Fatal(err)
				}
				out := metricsText(c)
				want := fmt.Sprintf(`via_maris_egress_listed_unmatched_total{policy_namespace="workspace",destination=%q} 1`, tc.listed)
				if tc.listed == "" {
					dst := tc.dst
					if dst == "" {
						dst = "192.0.2.1"
					}
					want = fmt.Sprintf(`via_maris_egress_unlisted_total{policy_namespace="workspace",kind="connection",destination=%q} 1`, dst)
				}
				if !strings.Contains(out, want+"\n") || strings.Count(out, "destination=") != 4 {
					t.Errorf("want only %s counted:\n%s", want, out)
				}
			})
		}
	}

	t.Run("explicit deny", func(t *testing.T) {
		tf := policyDrop("github.com", "192.0.2.1")
		tf.reason, tf.proto, tf.port = 181, 1, 443
		c := newUnlistedCounter([]string{"workspace"})
		if err := observeFlow(tf.response(), set, c); err != nil {
			t.Fatal(err)
		}
		if out := metricsText(c); !strings.Contains(out, `kind="connection",destination="github.com"} 1`) {
			t.Errorf("a deny rule refuses a listed host, so it is counted:\n%s", out)
		}
	})
}

func TestObserveFlowRejectsMalformedNestedMessages(t *testing.T) {
	set := &policySet{by: map[string]*egressPolicy{"workspace": compiled(t, policyJSON("1"))}}
	bad := []byte{0xff}
	flow := func(tf testFlow, field int, data []byte) []byte {
		top, err := pbParse(tf.response())
		if err != nil {
			t.Fatal(err)
		}
		return pbBytes(nil, respFlow, pbBytes(top[respFlow][0], field, data))
	}
	drop := policyDrop("example.org", "")
	drop.destLabel = ""
	verdict := policyVerdict("example.org", "")
	allowed := policyVerdict("example.org", "", []string{allowAnyEgress})
	dns := dnsRequest("")
	src := pbString(pbString(nil, endpointNS, "workspace"), endpointLabels, workspacePod[0])
	for name, buf := range map[string][]byte{
		"lost events":                pbBytes(nil, respLostEvents, bad),
		"source":                     pbBytes(nil, respFlow, pbBytes(nil, flowSource, bad)),
		"event type":                 pbBytes(nil, respFlow, pbBytes(pbBytes(nil, flowSource, src), flowEventType, bad)),
		"destination":                flow(drop, flowDest, bad),
		"destination after identity": flow(policyDrop("example.org", ""), flowDest, bad),
		"policy after allow":         flow(allowed, flowEgressBy, bad),
		"policy":                     flow(verdict, flowEgressBy, bad),
		"IP":                         flow(policyDrop("example.org", ""), flowIP, bad),
		"L4":                         flow(policyDrop("example.org", ""), 6, bad),
		"port":                       flow(policyDrop("example.org", ""), 6, pbBytes(nil, 1, bad)),
		"L7":                         flow(dns, flowL7, bad),
		"DNS":                        flow(dns, flowL7, pbBytes(pbVarint(nil, l7Type, 1), l7DNS, bad)),
	} {
		t.Run(name, func(t *testing.T) {
			c := newUnlistedCounter([]string{"workspace"})
			field, _, _ := strings.Cut(name, " after ")
			if err := observeFlow(buf, set, c); err == nil || !strings.Contains(err.Error(), field) {
				t.Errorf("got %v, want a relay error naming %s", err, name)
			}
		})
	}
}

func TestObserveFlowMergesDestinationFields(t *testing.T) {
	set := &policySet{by: map[string]*egressPolicy{"workspace": compiled(t, policyJSON("1"))}}
	for _, first := range []bool{true, false} {
		tf := policyDrop("example.org", "")
		tf.destLabel = ""
		top, err := pbParse(tf.response())
		if err != nil {
			t.Fatal(err)
		}
		identity, metadata := pbString(nil, 4, "reserved:world"), pbVarint(nil, 1, 2)
		if !first {
			identity, metadata = metadata, identity
		}
		f := pbBytes(pbBytes(top[respFlow][0], 9, identity), 9, metadata)
		c := newUnlistedCounter([]string{"workspace"})
		if err := observeFlow(pbBytes(nil, respFlow, f), set, c); err != nil {
			t.Fatal(err)
		}
		want := newUnlistedCounter([]string{"workspace"})
		want.add("workspace", "connection", "example.org")
		if metricsText(c) != metricsText(want) {
			t.Errorf("identity first %t: got %s, want %s", first, metricsText(c), metricsText(want))
		}
	}
}

func TestRelayMessageMergesScalarAndRepeatedFields(t *testing.T) {
	first := pbString(pbVarint(nil, 1, 1), endpointNS, "first")
	last := pbString(pbVarint(nil, 1, 2), endpointNS, "last")
	m := pbMsg{flowSource: {pbString(first, endpointLabels, "a"), pbString(last, endpointLabels, "b")}}
	src, err := m.sub(flowSource, "source")
	if err != nil {
		t.Fatal(err)
	}
	if src.uint(1) != 2 || src.str(endpointNS) != "last" || strings.Join(src.strs(endpointLabels), ",") != "a,b" {
		t.Errorf("wrong merged endpoint %v", src)
	}
}

func TestObserveFlowCountsWhatEnforcementWouldRefuse(t *testing.T) {
	set := &policySet{by: map[string]*egressPolicy{"workspace": compiled(t, policyJSON("1"))}}
	c := newUnlistedCounter([]string{"workspace"})
	anyEgress := []string{allowAnyEgress}
	byPolicy := []string{"k8s:io.cilium.k8s.policy.name=workspace-egress"}

	for _, tf := range []testFlow{
		// Counted: what enforcement would refuse.
		dnsRequest("pypi.org."),
		dnsRequest("pypi.org."),
		dnsRequest("PyPI.org"),
		dnsRequest("pypi.org.lan."),
		policyVerdict("pypi.org", "151.101.0.223", anyEgress),
		policyVerdict("", "151.101.0.223", anyEgress),
		// Listed, or not what enforcement refuses.
		dnsRequest("github.com."),
		dnsRequest("via-maris.via-maris.svc.cluster.local."),
		{ns: "workspace", labels: workspacePod, eventType: 129, dnsType: 2, dnsQuery: "pypi.org."},
		policyVerdict("github.com", "140.82.121.4", byPolicy),
		{ns: "workspace", labels: workspacePod, eventType: 5, direction: 1, destName: "pypi.org", allowedBy: [][]string{anyEgress}},
		// Not a pod the policy selects, or not a namespace observed.
		{ns: "workspace", labels: []string{"k8s:app=reclaim"}, eventType: 129, dnsType: 1, dnsQuery: "pypi.org."},
		{ns: "kube-system", labels: workspacePod, eventType: 129, dnsType: 1, dnsQuery: "pypi.org."},
	} {
		if err := observeFlow(tf.response(), set, c); err != nil {
			t.Fatal(err)
		}
	}
	if err := observeFlow(lostEvents(1, 7), set, c); err != nil {
		t.Fatal(err)
	}
	if err := observeFlow(pbBytes(nil, respLostEvents, pbVarint(nil, lostNumEvents, 4)), set, c); err != nil {
		t.Fatal(err)
	}
	if err := observeFlow([]byte{0xff}, set, c); err == nil {
		t.Error("a relay message that does not parse was skipped")
	}
	if err := observeFlow(pbBytes(nil, respFlow, []byte{0x0a, 0x05}), set, c); err == nil {
		t.Error("a flow that does not parse was skipped")
	}

	out := metricsText(c)
	for _, want := range []string{
		`{policy_namespace="workspace",kind="dns",destination="pypi.org."} 3`,
		`{policy_namespace="workspace",kind="dns",destination="pypi.org.lan."} 1`,
		`{policy_namespace="workspace",kind="connection",destination="pypi.org"} 1`,
		`{policy_namespace="workspace",kind="connection",destination="151.101.0.223"} 1`,
		`via_maris_egress_lost_events_total{source="PERF_EVENT_RING_BUFFER"} 7`,
		`via_maris_egress_lost_events_total{source="UNKNOWN_LOST_EVENT_SOURCE"} 4`,
	} {
		if !strings.Contains(out, want+"\n") {
			t.Errorf("metrics lack %s:\n%s", want, out)
		}
	}
	if n := strings.Count(out, "via_maris_egress_unlisted_total{"); n != 6 {
		t.Errorf("%d unlisted series, want 4 and the two under other:\n%s", n, out)
	}
}

func TestFlowsRequestFiltersEachNamespace(t *testing.T) {
	namespaces := []string{"arc-runners", "workspace"}
	checkFlowsRequest(t, flowsRequest(namespaces), namespaces)
}

func checkFlowsRequest(t *testing.T, body []byte, namespaces []string) {
	t.Helper()
	req, err := pbParse(body)
	if err != nil {
		t.Fatal(err)
	}
	if len(req) != 2 || len(req[3]) != 1 || req.uint(3) != 1 {
		t.Errorf("want only follow and whitelist in request, got %v", req)
	}
	if len(req[6]) != len(namespaces) {
		t.Fatalf("%d whitelist filters, want one per namespace", len(req[6]))
	}
	for i, ns := range namespaces {
		ff, err := pbParse(req[6][i])
		if err != nil || len(ff) != 2 || len(ff[2]) != 1 {
			t.Fatalf("filter %d must select only source pod and event types, got %v (%v)", i, ff, err)
		}
		if got := ff.str(2); got != ns+"/" {
			t.Errorf("filter %d source_pod %q", i, got)
		}
		var types []uint64
		for _, et := range ff[6] {
			m, err := pbParse(et)
			if err != nil || len(m) != 1 || len(m[1]) != 1 {
				t.Fatalf("filter %d event type %v (%v)", i, m, err)
			}
			types = append(types, m.uint(1))
		}
		if fmt.Sprint(types) != "[5 129]" {
			t.Errorf("filter %d event types %v", i, types)
		}
	}
}

func TestLoadEgressConfig(t *testing.T) {
	dir := t.TempDir()
	write := func(s string) string {
		p := filepath.Join(dir, "c.json")
		os.WriteFile(p, []byte(s), 0o644)
		return p
	}
	good := `{"listen": ":8481", "relay": "hubble-relay.kube-system.svc.cluster.local:80",
	          "policies": [{"namespace": "arc-runners", "name": "arc-runners-egress"}, {"namespace": "workspace", "name": "workspace-egress"}]}`
	if _, err := loadEgressConfig(write(good)); err != nil {
		t.Fatal(err)
	}
	if ex, err := loadEgressConfig("egress-observe.example.json"); err != nil || len(ex.ServiceCIDRs) == 0 {
		t.Fatalf("the example does not carry every field: %v, %v", ex, err)
	}
	c, err := loadEgressConfig(write(strings.Replace(good, `"listen"`, `"serviceCIDRs": ["10.96.0.0/12", "fd00:10:96::/112"], "listen"`, 1)))
	if err != nil || fmt.Sprint(c.ServiceCIDRs) != "[10.96.0.0/12 fd00:10:96::/112]" {
		t.Fatalf("serviceCIDRs read as %v, %v", c, err)
	}
	for name, s := range map[string]string{
		"unknown field":  `{"listen": ":1", "relay": "r:80", "policies": [{"namespace": "a", "name": "b"}], "cap": 1}`,
		"no relay":       `{"listen": ":1", "policies": [{"namespace": "a", "name": "b"}]}`,
		"no policies":    `{"listen": ":1", "relay": "r:80"}`,
		"no name":        `{"listen": ":1", "relay": "r:80", "policies": [{"namespace": "a"}]}`,
		"bad CIDR":       `{"listen": ":1", "relay": "r:80", "policies": [{"namespace": "a", "name": "b"}], "serviceCIDRs": ["10.96.0.0"]}`,
		"same namespace": `{"listen": ":1", "relay": "r:80", "policies": [{"namespace": "a", "name": "b"}, {"namespace": "a", "name": "c"}]}`,
	} {
		if _, err := loadEgressConfig(write(s)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// fakeKube serves one CiliumNetworkPolicy the way the API server does under a
// Role naming it by resourceNames: only with fieldSelector=metadata.name=<it>.
type fakeKube struct {
	t       *testing.T
	mu      sync.Mutex
	lists   []string
	watches [][]string
	hold    bool
	seenRV  []string
}

func (k *fakeKube) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/apis/cilium.io/v2/namespaces/workspace/ciliumnetworkpolicies" ||
		r.URL.Query().Get("fieldSelector") != "metadata.name=workspace-egress" {
		http.Error(w, `ciliumnetworkpolicies.cilium.io is forbidden`, http.StatusForbidden)
		return
	}
	k.mu.Lock()
	if r.URL.Query().Get("watch") == "1" {
		k.seenRV = append(k.seenRV, r.URL.Query().Get("resourceVersion"))
		if len(k.watches) == 0 {
			k.mu.Unlock()
			http.Error(w, "no watch scripted", http.StatusInternalServerError)
			return
		}
		events := k.watches[0]
		k.watches = k.watches[1:]
		last := len(k.watches) == 0
		k.mu.Unlock()
		for _, ev := range events {
			io.WriteString(w, ev+"\n")
		}
		w.(http.Flusher).Flush()
		if last && k.hold {
			<-r.Context().Done()
		}
		return
	}
	if len(k.lists) == 0 {
		k.mu.Unlock()
		http.Error(w, "no list scripted", http.StatusInternalServerError)
		return
	}
	item := k.lists[0]
	k.lists = k.lists[1:]
	k.mu.Unlock()
	var p cnp
	json.Unmarshal([]byte(item), &p)
	fmt.Fprintf(w, `{"metadata": {"resourceVersion": %q}, "items": [%s]}`, p.Metadata.ResourceVersion, item)
}

func newFakeKube(t *testing.T, k *fakeKube) *kubeClient {
	k.t = t
	srv := httptest.NewTLSServer(k)
	t.Cleanup(srv.Close)
	return &kubeClient{base: srv.URL, client: srv.Client()}
}

func watchEvent(typ, obj string) string {
	return fmt.Sprintf(`{"type": %q, "object": %s}`, typ, obj)
}

func TestWatchPolicyAppliesChangesAndEndsWhenThePolicyGoes(t *testing.T) {
	k := &fakeKube{
		lists: []string{policyJSON("12", "pypi.org")},
		watches: [][]string{
			{watchEvent("MODIFIED", policyJSON("11", "registry.npmjs.org"))},
			{watchEvent("DELETED", policyJSON("13"))},
		},
	}
	kube := newFakeKube(t, k)
	set := &policySet{by: map[string]*egressPolicy{}}
	err := kube.watchPolicy(context.Background(), set, "workspace", "workspace-egress", "10")
	if err == nil || !strings.Contains(err.Error(), "deleted") {
		t.Fatalf("watch ended with %v, want the policy deleted", err)
	}
	if fmt.Sprint(k.seenRV) != "[10 12]" {
		t.Errorf("watches from resourceVersions %v, want the first given and then the relist's", k.seenRV)
	}
	if p := set.get("workspace"); p == nil || !p.listed("pypi.org") || p.listed("registry.npmjs.org") {
		t.Error("the relist after a watch ended did not replace the policy")
	}
}

func TestWatchPolicyRelistsOnGone(t *testing.T) {
	k := &fakeKube{
		lists:   []string{policyJSON("20", "pypi.org")},
		watches: [][]string{{watchEvent("ERROR", `{"kind": "Status", "code": 410}`)}, {}},
		hold:    true,
	}
	kube := newFakeKube(t, k)
	set := &policySet{by: map[string]*egressPolicy{}}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- kube.watchPolicy(ctx, set, "workspace", "workspace-egress", "10") }()
	deadline := time.Now().Add(5 * time.Second)
	for set.get("workspace") == nil && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	<-done
	if p := set.get("workspace"); p == nil || !p.listed("pypi.org") {
		t.Error("an expired resourceVersion did not relist")
	}
}

func TestWatchPolicyEndsOnAPolicyItCannotRead(t *testing.T) {
	k := &fakeKube{watches: [][]string{{watchEvent("MODIFIED", `{"metadata": {"name": "workspace-egress"}, "specs": [{}]}`)}}}
	set := &policySet{by: map[string]*egressPolicy{}}
	if err := newFakeKube(t, k).watchPolicy(context.Background(), set, "workspace", "workspace-egress", "1"); err == nil {
		t.Error("a policy changed to one the observer cannot read did not end the watch")
	}
}

func fakeRelay(t *testing.T, got chan<- []byte, responses [][]byte) string {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/observer.Observer/GetFlows" || r.Header.Get("Content-Type") != "application/grpc" || r.ProtoMajor != 2 {
			http.Error(w, "not a gRPC call", http.StatusBadRequest)
			return
		}
		body, _ := io.ReadAll(r.Body)
		got <- body
		w.Header().Set("Content-Type", "application/grpc")
		w.Header().Set("Trailer", "Grpc-Status, Grpc-Message")
		for _, m := range responses {
			w.Write(binary.BigEndian.AppendUint32([]byte{0}, uint32(len(m))))
			w.Write(m)
		}
		w.Header().Set("Grpc-Status", "14")
		w.Header().Set("Grpc-Message", "relay going away")
	}))
	srv.Config.Protocols = new(http.Protocols)
	srv.Config.Protocols.SetUnencryptedHTTP2(true)
	srv.Start()
	t.Cleanup(srv.Close)
	return strings.TrimPrefix(srv.URL, "http://")
}

func h2cClient() *http.Client {
	var p http.Protocols
	p.SetUnencryptedHTTP2(true)
	return &http.Client{Transport: &http.Transport{Protocols: &p}}
}

func TestEgressObserveCountsUntilTheRelayStreamEnds(t *testing.T) {
	k := &fakeKube{lists: []string{policyJSON("5")}, watches: [][]string{{}}, hold: true}
	kube := newFakeKube(t, k)
	got := make(chan []byte, 1)
	relay := fakeRelay(t, got, [][]byte{
		dnsRequest("pypi.org.").response(),
		dnsRequest("github.com.").response(),
		policyVerdict("pypi.org", "151.101.0.223", []string{allowAnyEgress}).response(),
		policyVerdict("prometheus.prometheus.svc.cluster.local", "10.105.51.215", []string{allowAnyEgress}).response(),
		policyDrop("", "192.0.2.1").response(),
		lostEvents(3, 2),
	})
	cfg := &EgressConfig{Listen: ":0", Relay: relay, ServiceCIDRs: []netip.Prefix{netip.MustParsePrefix("10.96.0.0/12")}}
	cfg.Policies = append(cfg.Policies, PolicyRef{"workspace", "workspace-egress"})
	c := newUnlistedCounter([]string{"workspace"})

	err := egressObserve(context.Background(), cfg, kube, h2cClient(), c)
	if err == nil || !strings.Contains(err.Error(), `grpc-status "14" relay going away`) {
		t.Fatalf("observer ended with %v, want the relay's status", err)
	}
	frame := <-got
	if len(frame) < 5 || frame[0] != 0 || int(binary.BigEndian.Uint32(frame[1:])) != len(frame)-5 {
		t.Fatalf("bad GetFlows frame %x", frame)
	}
	checkFlowsRequest(t, frame[5:], []string{"workspace"})
	out := metricsText(c)
	for _, want := range []string{
		`via_maris_egress_unlisted_total{policy_namespace="workspace",kind="dns",destination="pypi.org."} 1`,
		`via_maris_egress_unlisted_total{policy_namespace="workspace",kind="connection",destination="pypi.org"} 1`,
		`via_maris_egress_unlisted_total{policy_namespace="workspace",kind="connection",destination="192.0.2.1"} 1`,
		`via_maris_egress_lost_events_total{source="HUBBLE_RING_BUFFER"} 2`,
	} {
		if !strings.Contains(out, "\n"+want+"\n") {
			t.Errorf("metrics lack %s:\n%s", want, out)
		}
	}
	if strings.Contains(out, "github.com") || strings.Contains(out, "prometheus") {
		t.Error("a listed name, or a connection to a ClusterIP, was counted")
	}
}

func TestEgressObserveEndsOnARelayMessageItCannotRead(t *testing.T) {
	k := &fakeKube{lists: []string{policyJSON("5")}, watches: [][]string{{}}, hold: true}
	got := make(chan []byte, 1)
	relay := fakeRelay(t, got, [][]byte{dnsRequest("pypi.org.").response(), {0xff}})
	cfg := &EgressConfig{Listen: ":0", Relay: relay, Policies: []PolicyRef{{"workspace", "workspace-egress"}}}
	err := egressObserve(context.Background(), cfg, newFakeKube(t, k), h2cClient(), newUnlistedCounter([]string{"workspace"}))
	if err == nil || !strings.Contains(err.Error(), "relay message") || !strings.Contains(err.Error(), "Check the Hubble Relay logs for "+relay) {
		t.Fatalf("observer ended with %v, want the unreadable message", err)
	}
}

func TestEgressObserveEndsWhenAPolicyCannotBeRead(t *testing.T) {
	kube := newFakeKube(t, &fakeKube{})
	cfg := &EgressConfig{Listen: ":0", Relay: "127.0.0.1:1"}
	cfg.Policies = append(cfg.Policies, PolicyRef{"arc-runners", "arc-runners-egress"})
	err := egressObserve(context.Background(), cfg, kube, h2cClient(), newUnlistedCounter([]string{"arc-runners"}))
	if err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("observer ended with %v, want the API server's refusal", err)
	}
}

func TestObserveFlowSkipsWhatFailsWithoutThePolicy(t *testing.T) {
	set := &policySet{
		by:       map[string]*egressPolicy{"workspace": compiled(t, strings.Replace(policyJSON("1"), `{"matchName": "github.com"}`, `{"matchName": "github.com"}, {"matchPattern": "**.lan"}`, 1))},
		services: []netip.Prefix{netip.MustParsePrefix("10.96.0.0/12")},
	}
	c := newUnlistedCounter([]string{"workspace"})
	anyEgress := []string{allowAnyEgress}
	for _, tf := range []testFlow{
		policyVerdict("nas.lan", "192.168.1.5", anyEgress),
		dnsRequest("pypi.org."),
		policyVerdict("prometheus.prometheus.svc.cluster.local", "10.105.51.215", anyEgress),
		dnsRequest("workspace."),
		dnsRequest("redis."),
		dnsRequest("macbook-pro-6"),
		dnsRequest("."),
	} {
		if err := observeFlow(tf.response(), set, c); err != nil {
			t.Fatal(err)
		}
	}
	out := metricsText(c)
	for _, want := range []string{
		`{policy_namespace="workspace",kind="connection",destination="nas.lan"} 1`,
		`{policy_namespace="workspace",kind="dns",destination="pypi.org."} 1`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("metrics lack %s:\n%s", want, out)
		}
	}
	if n := strings.Count(out, "via_maris_egress_unlisted_total{"); n != 4 {
		t.Errorf("%d unlisted series, want 2 and the two under other:\n%s", n, out)
	}
}

func TestCounterGivesANameIdleThroughTheWindowItsSlot(t *testing.T) {
	now := time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC)
	c := newUnlistedCounter([]string{"arc-runners"})
	c.now = func() time.Time { return now }
	for i := 0; i < egressMaxNames; i++ {
		c.add("arc-runners", "dns", fmt.Sprintf("n%d.example.", i))
		now = now.Add(time.Second)
	}
	now = now.Add(egressIdle - time.Duration(egressMaxNames)*time.Second)
	c.add("arc-runners", "dns", "n1.example.")
	c.add("arc-runners", "dns", "early.example.")
	if !strings.Contains(metricsText(c), `destination="n0.example."} 1`) || strings.Contains(metricsText(c), "early.example.") {
		t.Fatal("a name was dropped before it sat idle through the window")
	}
	now = now.Add(time.Second)
	c.add("arc-runners", "dns", "late.example.")
	out := metricsText(c)
	for _, want := range []string{
		`{policy_namespace="arc-runners",kind="dns",destination="late.example."} 1`,
		`{policy_namespace="arc-runners",kind="dns",destination="n1.example."} 2`,
		`{policy_namespace="arc-runners",kind="dns",destination="other"} 1`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("metrics lack %s", want)
		}
	}
	if strings.Contains(out, `"n0.example."`) {
		t.Error("the name idle longest kept its slot")
	}
	if n := strings.Count(out, `namespace="arc-runners",kind="dns"`); n != egressMaxNames+1 {
		t.Errorf("%d dns series, want %d names and other", n, egressMaxNames+1)
	}
}
