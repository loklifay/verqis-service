package xray

import (
	"errors"
	"strings"
	"testing"

	outbounds "github.com/xtls/xray-core/app/outbound"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/infra/conf/serial"

	"verqis-service/internal/route"
)

const swapDocument = `{
  "routing": {"rules": [{"type": "field", "ip": ["10.0.0.0/8"], "outboundTag": "direct"}]},
  "outbounds": [
    {"tag": "proxy", "protocol": "freedom", "settings": {"domainStrategy": "AsIs"}},
    {"tag": "direct", "protocol": "freedom"},
    {"tag": "spare", "protocol": "freedom", "settings": {"domainStrategy": "AsIs"}}
  ]
}`

// runningSession is a session with no adapter or stack around a core started on [document].
func runningSession(t *testing.T, document string) (*Session, outbounds.Manager) {
	t.Helper()
	decoded, err := serial.DecodeJSONConfig(strings.NewReader(document))
	if err != nil {
		t.Fatal(err)
	}
	built, err := decoded.Build()
	if err != nil {
		t.Fatal(err)
	}
	instance, err := core.New(built)
	if err != nil {
		t.Fatal(err)
	}
	if err := instance.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = instance.Close() })
	session := &Session{instance: instance, config: &Config{Document: []byte(document)}, remote: []string{"proxy"}}
	return session, instance.Outbound
}

func handlersOf(manager outbounds.Manager) map[string]outbounds.Handler {
	return map[string]outbounds.Handler{
		"proxy":   manager.GetHandler("proxy"),
		"direct":  manager.GetHandler("direct"),
		"spare":   manager.GetHandler("spare"),
		"default": manager.GetDefaultHandler(),
	}
}

func assertUnchanged(t *testing.T, manager outbounds.Manager, before map[string]outbounds.Handler) {
	t.Helper()
	for name, handler := range handlersOf(manager) {
		if handler != before[name] {
			t.Errorf("the %s handler was replaced", name)
		}
	}
}

func withStrategy(document, tag, strategy string) string {
	return strings.Replace(document, `"tag": "`+tag+`", "protocol": "freedom", "settings": {"domainStrategy": "AsIs"}`,
		`"tag": "`+tag+`", "protocol": "freedom", "settings": {"domainStrategy": "`+strategy+`"}`, 1)
}

func TestASwapReplacesOnlyTheChangedOutbounds(t *testing.T) {
	session, manager := runningSession(t, swapDocument)
	before := handlersOf(manager)
	next := withStrategy(withStrategy(swapDocument, "proxy", "UseIPv4"), "spare", "UseIPv6")

	dropped, err := session.Swap(&Config{Document: []byte(next), RemoteTags: []string{"proxy"}})
	if err != nil || dropped {
		t.Fatalf("swap = dropped %v, %v", dropped, err)
	}

	after := handlersOf(manager)
	if after["proxy"] == nil || after["proxy"] == before["proxy"] {
		t.Fatal("the proxy handler was not replaced")
	}
	if after["spare"] == nil || after["spare"] == before["spare"] {
		t.Fatal("the spare handler was not replaced")
	}
	if after["direct"] != before["direct"] {
		t.Fatal("the unchanged handler was replaced")
	}
	if after["default"] != after["proxy"] {
		t.Fatalf("the default handler is %v, not the first outbound", after["default"])
	}
	if string(session.config.Document) != next {
		t.Error("the session does not run the swapped document")
	}
}

func TestASwapRefusesADocumentChangedBeyondItsOutbounds(t *testing.T) {
	session, manager := runningSession(t, swapDocument)
	session.config.MTU = 1280
	before := handlersOf(manager)
	changes := map[string]*Config{
		"routing": {Document: []byte(strings.Replace(swapDocument, "10.0.0.0/8", "172.16.0.0/12", 1)), MTU: 1280},
		"tag":     {Document: []byte(strings.Replace(swapDocument, `"tag": "spare"`, `"tag": "other"`, 1)), MTU: 1280},
		"count":   {Document: []byte(strings.Replace(swapDocument, `{"tag": "direct", "protocol": "freedom"},`, "", 1)), MTU: 1280},
		"adapter": {Document: []byte(withStrategy(swapDocument, "proxy", "UseIPv4")), MTU: 1420},
		"first hop": {
			Document: []byte(withStrategy(swapDocument, "proxy", "UseIPv4")), MTU: 1280, HopIdentity: []byte("a"),
		},
	}
	for name, next := range changes {
		if _, err := session.Swap(next); !errors.Is(err, ErrBeyondOutbounds) {
			t.Errorf("a change of %s answered %v", name, err)
		}
	}
	assertUnchanged(t, manager, before)
	if string(session.config.Document) != swapDocument {
		t.Error("a refused swap moved the session's document")
	}
}

func TestASwapThatDoesNotBuildChangesNothing(t *testing.T) {
	session, manager := runningSession(t, swapDocument)
	before := handlersOf(manager)
	next := withStrategy(withStrategy(swapDocument, "proxy", "UseIPv4"), "spare", "Bogus")

	_, err := session.Swap(&Config{Document: []byte(next)})

	if err == nil || errors.Is(err, ErrBeyondOutbounds) {
		t.Fatalf("a document that does not build answered %v", err)
	}
	assertUnchanged(t, manager, before)
}

// What each tag counted, as the core reads it: "selector" goes to this machine's
// network and back to a server between readings.
func TestAnOutboundThatStopsReachingAServerKeepsTheTotalsGrowing(t *testing.T) {
	values := map[string]route.Counters{"proxy": {SentBytes: 100, ReceivedBytes: 1000}, "selector": {SentBytes: 10, ReceivedBytes: 50}}
	read := func(tag string) route.Counters { return values[tag] }
	var counts remoteCounts
	both, proxyAlone := []string{"proxy", "selector"}, []string{"proxy"}
	totals := []route.Counters{counts.total(both, read)}

	counts.swap(both, proxyAlone, read)
	totals = append(totals, counts.total(proxyAlone, read))
	values["selector"] = route.Counters{SentBytes: 500, ReceivedBytes: 9000}
	totals = append(totals, counts.total(proxyAlone, read))
	counts.swap(proxyAlone, both, read)
	totals = append(totals, counts.total(both, read))
	values["selector"] = route.Counters{SentBytes: 510, ReceivedBytes: 9100}
	totals = append(totals, counts.total(both, read))
	counts.restart(both, read)
	values = map[string]route.Counters{}
	totals = append(totals, counts.total(both, read))

	want := []route.Counters{
		{SentBytes: 110, ReceivedBytes: 1050},
		{SentBytes: 110, ReceivedBytes: 1050},
		{SentBytes: 110, ReceivedBytes: 1050},
		{SentBytes: 110, ReceivedBytes: 1050},
		{SentBytes: 120, ReceivedBytes: 1150},
		{SentBytes: 120, ReceivedBytes: 1150},
	}
	for at := range want {
		if totals[at] != want[at] {
			t.Errorf("reading %d = %+v, want %+v", at, totals[at], want[at])
		}
	}
}
