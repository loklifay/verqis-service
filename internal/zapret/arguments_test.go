package zapret

import (
	"bytes"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

var onEthernet = Environment{
	Interfaces: []uint32{7, 7},
	Exclude:    []netip.Addr{netip.MustParseAddr("203.0.113.5")},
}

func planOf(t *testing.T, document string) Plan {
	t.Helper()
	plan, present, err := PlanFrom([]byte(document))
	if err != nil {
		t.Fatalf("the plan was refused: %v", err)
	}
	if !present {
		t.Fatal("the plan was not found")
	}
	return plan
}

func build(t *testing.T, plan Plan) Invocation {
	t.Helper()
	invocation, err := Build(plan, onEthernet, bytes.NewReader(make([]byte, 4096)), Winws2)
	if err != nil {
		t.Fatalf("the plan did not build: %v", err)
	}
	return invocation
}

// testdata/plan.json is what the client writes, so a key renamed there fails here.
func TestThePlanTheClientWritesBuilds(t *testing.T) {
	document, err := os.ReadFile(filepath.Join("testdata", "plan.json"))
	if err != nil {
		t.Fatal(err)
	}
	plan := planOf(t, string(document))

	if len(plan.Flows) != 2 || len(plan.Profiles) != 4 || len(plan.Content) != 2 {
		t.Fatalf("%d flows, %d profiles and %d contents", len(plan.Flows), len(plan.Profiles), len(plan.Content))
	}
	if last := plan.Profiles[3]; !last.All || !slices.Equal(last.Excluded, []string{"bank.example"}) {
		t.Errorf("the last profile is %+v", last)
	}
	invocation := build(t, plan)
	for _, want := range []string{
		"--hostlist=../run/hosts-1.txt",
		"--lua-desync=fake:blob=fake_default_tls:tls_mod=sni=www.google.com:ip_autottl=-1,3-20:ip6_autottl=-1,3-20:ip_ttl=8:ip6_ttl=8",
		"--lua-desync=fake:blob=quic_google:repeats=2:ip_autottl=-1,3-20:ip6_autottl=-1,3-20:ip_ttl=8:ip6_ttl=8",
		"--hostlist-exclude=../run/excluded-6.txt",
		"--filter-l7=discord",
		"--filter-tcp=80,443,8443",
		"--wf-tcp-out=80,443,8443",
		"--wf-udp-out=443,8443",
	} {
		if !slices.Contains(invocation.Options, want) {
			t.Errorf("%s is missing from\n%s", want, strings.Join(invocation.Options, "\n"))
		}
	}
	if _, err := invocation.OptionFile(); err != nil {
		t.Errorf("the option file was not written: %v", err)
	}
}

func TestAConfigWithoutTheBlockAsksForNothing(t *testing.T) {
	for _, document := range []string{
		`{"protocol":"awg"}`,
		`{"dpiEngine":null}`,
		`{"dpiEngine":{"profiles":[{"names":[]}]}}`,
		`not json`,
	} {
		if _, present, err := PlanFrom([]byte(document)); present || err != nil {
			t.Errorf("%s: present %v, error %v", document, present, err)
		}
	}
}

func TestAPlanNamingSomethingOtherThanAHostIsRefused(t *testing.T) {
	for _, document := range []string{
		`{"dpiEngine":{"profiles":[{"names":["example.com\n--lua-init=@x"]}]}}`,
		`{"dpiEngine":{"profiles":[{"names":["exa mple.com"]}]}}`,
		`{"dpiEngine":{"profiles":[{"names":["a.com"],"strategy":{"tls":{"split":["middle"]}}}]}}`,
		`{"dpiEngine":{"profiles":[{"names":["a.com"],"strategy":{"tls":{"fake":true,"fakeName":"a:b"}}}]}}`,
		`{"dpiEngine":{"content":[{"match":"bittorrent"}]}}`,
		`{"dpiEngine":{"profiles":[{"names":["a.com"],"arguments":["--lua-init=@C:/x.lua"]}]}}`,
	} {
		if _, _, err := PlanFrom([]byte(document)); !errors.Is(err, ErrInvalidPlan) {
			t.Errorf("%s was taken: %v", document, err)
		}
	}
}

func TestNamesAreTakenInLowerCase(t *testing.T) {
	plan := planOf(t, `{"dpiEngine":{"profiles":[{"names":["YouTube.com","^WWW.Example.com"]}]}}`)
	if got := plan.Profiles[0].Names; !slices.Equal(got, []string{"youtube.com", "^www.example.com"}) {
		t.Errorf("the names are %v", got)
	}
}

func TestEveryPositionTheClientWritesIsAMarker(t *testing.T) {
	for _, position := range []string{"1", "-1", "midsld", "method+2", "endhost-1", "sld+10", "host"} {
		if !validPosition(position) {
			t.Errorf("%q was refused", position)
		}
	}
	for _, position := range []string{"", "sniext", "midsld+", "+", "host+x"} {
		if validPosition(position) {
			t.Errorf("%q was taken", position)
		}
	}
}

func TestAProfileIsItsNamesAndTheWayTheyAreWritten(t *testing.T) {
	invocation := build(t, planOf(t, `{"dpiEngine":{"profiles":[{
		"names":["youtube.com","^www.example.com"],
		"strategy":{
			"tls":{"split":["-1"],"fake":true,"fakeName":"www.google.com","fakeHops":6},
			"http":{"split":["method+2"],"disorder":true},
			"datagram":{"fake":{"payload":"quic","repeats":2}}
		}}]}}`))

	if got := string(invocation.Files["hosts-1.txt"]); got != "youtube.com\n^www.example.com\n" {
		t.Errorf("the hostlist is %q", got)
	}
	want := []string{
		"--filter-tcp=80,443",
		"--filter-udp=443",
		"--hostlist=../run/hosts-1.txt",
		"--payload=tls_client_hello",
		"--lua-desync=fake:blob=fake_default_tls:tls_mod=sni=www.google.com:ip_ttl=6:ip6_ttl=6",
		"--lua-desync=multisplit:pos=-1",
		"--payload=http_req",
		"--lua-desync=multidisorder:pos=method+2",
		"--payload=quic_initial",
		"--lua-desync=fake:blob=quic_google:repeats=2:ip_autottl=-1,3-20:ip6_autottl=-1,3-20:ip_ttl=8:ip6_ttl=8",
	}
	if !containsInOrder(invocation.Options, want) {
		t.Errorf("the options are\n%s", strings.Join(invocation.Options, "\n"))
	}
}

func TestAProfileTakesItsOwnPortsBesideTheStandardOnes(t *testing.T) {
	invocation := build(t, planOf(t, `{"dpiEngine":{"profiles":[
		{"names":["own.example"],"tcpPorts":["8443","9000-9010"],"udpPorts":["8443"],
		 "strategy":{"tls":{"split":["midsld"]}}},
		{"names":["youtube.com"],"strategy":{"tls":{"split":["-1"]}}}]}}`))

	for _, want := range [][]string{
		{"--wf-tcp-out=80,443,8443,9000-9010", "--wf-udp-out=443,8443"},
		{"--filter-tcp=80,443,8443,9000-9010", "--filter-udp=443,8443", "--hostlist=../run/hosts-1.txt"},
		{"--new", "--filter-tcp=80,443", "--filter-udp=443", "--hostlist=../run/hosts-2.txt"},
	} {
		if !containsInOrder(invocation.Options, want) {
			t.Errorf("no %v in\n%s", want, strings.Join(invocation.Options, "\n"))
		}
	}
}

func TestAProfileHeldToSomeFlowsTakesNoOthers(t *testing.T) {
	invocation := build(t, planOf(t, `{"dpiEngine":{
		"flows":[
			{"names":["quic.example"],"udpPorts":["443"],"strategy":{"blockQuic":true}},
			{"names":["web.example"],"tcpPorts":["8443"],"strategy":{"tls":{"split":["1"]}}},
			{"names":["plain.example"],"excluded":["^www.plain.example"],"udpPorts":["443"]}],
		"profiles":[{"all":true,"strategy":{"tls":{"split":["midsld"]}}}]}}`))

	profiles := strings.Join(invocation.Options, "\n")
	want := strings.Join([]string{
		"--filter-udp=443",
		"--hostlist=../run/hosts-1.txt",
		"--payload=quic_initial",
		"--lua-desync=drop",
		"--new",
		"--filter-tcp=8443",
		"--hostlist=../run/hosts-2.txt",
		"--payload=tls_client_hello",
		"--lua-desync=multisplit:pos=1",
		"--new",
		"--filter-udp=443",
		"--hostlist=../run/hosts-3.txt",
		"--hostlist-exclude=../run/excluded-3.txt",
		"--new",
		"--filter-tcp=80,443",
		"--filter-udp=443",
		"--payload=tls_client_hello",
		"--lua-desync=multisplit:pos=midsld",
	}, "\n")
	if !strings.HasSuffix(profiles, want) {
		t.Errorf("the options are\n%s", profiles)
	}
	if !slices.Contains(invocation.Options, "--wf-tcp-out=80,443,8443") {
		t.Errorf("the port of a held profile is not captured in\n%s", profiles)
	}
}

func TestAProfileHeldToNoPortsIsRefused(t *testing.T) {
	for _, flow := range []string{
		`{"names":["a.com"]}`, `{"all":true,"udpPorts":["443"]}`, `{"udpPorts":["443"]}`,
		`{"names":["a.com"],"udpPorts":["1-65535"]}`,
	} {
		if _, _, err := PlanFrom([]byte(`{"dpiEngine":{"flows":[` + flow + `]}}`)); !errors.Is(err, ErrInvalidPlan) {
			t.Errorf("%s was taken: %v", flow, err)
		}
	}
}

func TestAPortOutsideTheRangeOrAWideRangeIsRefused(t *testing.T) {
	for _, ports := range []string{
		`["0"]`, `["65536"]`, `["443-80"]`, `["1-65535"]`, `["1000-1256"]`, `["http"]`, `["-1"]`,
		`["1","2","3","4","5","6","7","8","9","10","11","12","13","14","15","16","17"]`,
	} {
		document := `{"dpiEngine":{"profiles":[{"names":["a.com"],"tcpPorts":` + ports + `}]}}`
		if _, _, err := PlanFrom([]byte(document)); !errors.Is(err, ErrInvalidPlan) {
			t.Errorf("%s was taken: %v", ports, err)
		}
	}
	if _, _, err := PlanFrom([]byte(`{"dpiEngine":{"profiles":[{"names":["a.com"],"udpPorts":["1000-1255"]}]}}`)); err != nil {
		t.Errorf("a range of 256 ports was refused: %v", err)
	}
}

func TestEverythingPastTheTunnelIsAProfileWithoutAHostlist(t *testing.T) {
	invocation := build(t, planOf(t, `{"dpiEngine":{"profiles":[{
		"all":true,"excluded":["Bank.example"],
		"strategy":{"tls":{"split":["midsld"]}}}]}}`))

	for _, option := range invocation.Options {
		if strings.HasPrefix(option, "--hostlist=") {
			t.Errorf("a profile for every name carries %s", option)
		}
	}
	if !containsInOrder(invocation.Options, []string{
		"--filter-udp=443",
		"--hostlist-exclude=../run/excluded-1.txt",
		"--lua-desync=multisplit:pos=midsld",
	}) {
		t.Errorf("the options are\n%s", strings.Join(invocation.Options, "\n"))
	}
	if got := string(invocation.Files["excluded-1.txt"]); got != "bank.example\n" {
		t.Errorf("the exclusions are %q", got)
	}
}

func TestAScrambledDecoyNameIsZapretsRandomName(t *testing.T) {
	invocation := build(t, planOf(t, `{"dpiEngine":{"profiles":[{
		"names":["a.com"],
		"strategy":{"tls":{"fake":true,"fakeRandomize":true}}}]}}`))

	if !slices.Contains(invocation.Options,
		"--lua-desync=fake:blob=fake_default_tls:tls_mod=rnd,dupsid,rndsni:ip_autottl=-1,3-20:ip6_autottl=-1,3-20:ip_ttl=8:ip6_ttl=8") {
		t.Errorf("the options are\n%s", strings.Join(invocation.Options, "\n"))
	}
}

func TestQuicAskedToFallBackIsDropped(t *testing.T) {
	invocation := build(t, planOf(t, `{"dpiEngine":{"profiles":[{
		"names":["a.com"],
		"strategy":{"blockQuic":true,"datagram":{"fake":{"payload":"quic"}}}}]}}`))

	if !containsInOrder(invocation.Options, []string{"--payload=quic_initial", "--lua-desync=drop"}) {
		t.Errorf("the options are\n%s", strings.Join(invocation.Options, "\n"))
	}
	for _, option := range invocation.Options {
		if strings.HasPrefix(option, "--lua-desync=fake") {
			t.Errorf("a decoy is sent before a datagram that is dropped: %s", option)
		}
	}
}

func TestADecoyOfBytesTravelsAsAFileOfTheRun(t *testing.T) {
	invocation := build(t, planOf(t, `{"dpiEngine":{"profiles":[
		{"names":["a.com"],"strategy":{"datagram":{"fake":{"payload":"zero","length":64}}}},
		{"names":["b.com"],"strategy":{"datagram":{"fake":{"payload":"0a0b0c"}}}}]}}`))

	if got := invocation.Files["decoy_1.bin"]; len(got) != 64 || !bytes.Equal(got, make([]byte, 64)) {
		t.Errorf("the zero decoy is %x", got)
	}
	if got := invocation.Files["decoy_2.bin"]; !bytes.Equal(got, []byte{0x0a, 0x0b, 0x0c}) {
		t.Errorf("the written decoy is %x", got)
	}
	for _, blob := range []string{"--blob=decoy_1:@../run/decoy_1.bin", "--blob=decoy_2:@../run/decoy_2.bin"} {
		if !slices.Contains(invocation.Options, blob) {
			t.Errorf("%s is missing", blob)
		}
	}
	if !slices.Contains(invocation.Options, "--hostlist=../run/hosts-2.txt") {
		t.Error("the second profile has no hostlist of its own")
	}
}

func TestACopyOfTheRealDatagramIsNotSent(t *testing.T) {
	invocation := build(t, planOf(t, `{"dpiEngine":{"profiles":[{
		"names":["a.com"],"strategy":{"datagram":{"fake":{"payload":"copy"}}}}]}}`))

	if slices.Contains(invocation.Options, "--payload=quic_initial") {
		t.Errorf("the options are\n%s", strings.Join(invocation.Options, "\n"))
	}
}

func TestAVoiceCallIsRecognisedByItsFirstDatagram(t *testing.T) {
	invocation := build(t, planOf(t, `{"dpiEngine":{"content":[
		{"match":"stun","strategy":{"datagram":{"fake":{"payload":"zero","repeats":2}}}},
		{"match":"discord","strategy":{"datagram":{"fake":{"payload":"zero","repeats":2}}}}]}}`))

	for _, want := range [][]string{
		{"--filter-udp=*", "--filter-l7=stun", "--payload=stun"},
		{"--new", "--filter-udp=*", "--filter-l7=discord", "--payload=discord_ip_discovery"},
	} {
		if !containsInOrder(invocation.Options, want) {
			t.Errorf("%v is missing from\n%s", want, strings.Join(invocation.Options, "\n"))
		}
	}
	for _, capture := range []string{stunCapture, discordCapture} {
		if !slices.Contains(invocation.Options, "--wf-raw-part="+capture) {
			t.Error("a datagram that no port names is not captured")
		}
	}
}

func TestOnlyTheInterfacesUnderTheTunnelAreWatchedAndNeverTheServer(t *testing.T) {
	invocation, err := Build(planOf(t, `{"dpiEngine":{"profiles":[{"names":["a.com"]}]}}`),
		Environment{
			Interfaces: []uint32{7, 9},
			Exclude: []netip.Addr{
				netip.MustParseAddr("::ffff:203.0.113.5"),
				netip.MustParseAddr("2001:db8::1"),
			},
		}, bytes.NewReader(nil), Winws2)
	if err != nil {
		t.Fatal(err)
	}
	want := "--wf-raw-filter=(ifIdx == 7 or ifIdx == 9) and not (" +
		"ip.DstAddr == 203.0.113.5 or ip.SrcAddr == 203.0.113.5 or " +
		"ipv6.DstAddr == 2001:db8::1 or ipv6.SrcAddr == 2001:db8::1)"
	if !slices.Contains(invocation.Options, want) {
		t.Errorf("the options are\n%s", strings.Join(invocation.Options, "\n"))
	}

	_, err = Build(Plan{}, Environment{Exclude: onEthernet.Exclude}, bytes.NewReader(nil), Winws2)
	if !errors.Is(err, ErrNoInterface) {
		t.Errorf("a run with no interface to keep to was built: %v", err)
	}
}

// The constructor takes the inbound SYN-ACK of the --wf-tcp-out ports by
// itself, and the hop estimate reads its TTL.
func TestWinws2SeesTheAnswerOpeningAConnectionAndNoMoreOfIt(t *testing.T) {
	invocation := build(t, planOf(t, `{"dpiEngine":{"profiles":[{"names":["a.com"],"strategy":{"tls":{"fake":true}}}]}}`))

	if !slices.Contains(invocation.Options, "--wf-tcp-out=80,443") {
		t.Errorf("the options are\n%s", strings.Join(invocation.Options, "\n"))
	}
	for _, option := range invocation.Options {
		if strings.HasPrefix(option, "--wf-tcp-in=") || strings.HasPrefix(option, "--wf-udp-in=") {
			t.Errorf("whole inbound streams go through winws2: %s", option)
		}
		if strings.HasPrefix(option, "--wf-raw-filter=") && strings.Contains(option, "bound") {
			t.Errorf("the filter keeps to one direction, and the SYN-ACK may never arrive: %s", option)
		}
	}
}

func TestOwnArgumentsReplaceTheTranslation(t *testing.T) {
	invocation := build(t, planOf(t, `{"dpiEngine":{"profiles":[{
		"names":["a.com"],
		"strategy":{"tls":{"split":["1"]}},
		"arguments":["--payload=tls_client_hello","--lua-desync=fakedsplit:pos=midsld:ip_ttl=5"]}]}}`))

	if !containsInOrder(invocation.Options, []string{
		"--hostlist=../run/hosts-1.txt",
		"--payload=tls_client_hello",
		"--lua-desync=fakedsplit:pos=midsld:ip_ttl=5",
	}) {
		t.Errorf("the options are\n%s", strings.Join(invocation.Options, "\n"))
	}
	if slices.Contains(invocation.Options, "--lua-desync=multisplit:pos=1") {
		t.Error("the translation was kept beside the arguments")
	}
}

func TestOwnArgumentsCannotReachBeyondWritingPackets(t *testing.T) {
	for _, arguments := range [][]string{
		{"--lua-init=@C:/Users/someone/secret.lua"},
		{"--blob=x:@C:/Windows/System32/config/SAM"},
		{"--debug=@C:/Windows/evil.txt"},
		{"--lua-desync=luaexec:code=os.remove('x')"},
		{"--lua-desync=fake:fool=dofile"},
		{"--lua-desync=circular:iff=cond_lua"},
		{"--lua-desync=fake:blob=a b"},
		{"--wf-raw=true"},
		{"--new"},
		{"--payload"},
	} {
		if err := ValidateArguments(arguments); !errors.Is(err, ErrInvalidPlan) {
			t.Errorf("%v was taken: %v", arguments, err)
		}
	}
	if err := ValidateArguments([]string{
		"--filter-l7=tls",
		"--out-range=-s34228",
		"--lua-desync=circular:fails=3",
		"--lua-desync=hostfakesplit:host=google.com:ip_ttl=4:strategy=1",
	}); err != nil {
		t.Errorf("options a profile carries were refused: %v", err)
	}
}

func TestTheOptionFileIsReadWithoutExpansion(t *testing.T) {
	invocation := Invocation{Options: []string{"--filter-udp=*", "--x=it's"}}
	text, err := invocation.OptionFile()
	if err != nil {
		t.Fatal(err)
	}
	if got := string(text); got != `'--filter-udp=*' '--x=it'\''s'` {
		t.Errorf("the option file is %s", got)
	}

	long := Invocation{Options: []string{strings.Repeat("a", optionFileLimit)}}
	if _, err := long.OptionFile(); !errors.Is(err, ErrOptionsTooLong) {
		t.Errorf("an option file past winws2's buffer was written: %v", err)
	}
}

// nfqws2 reads the same profiles from its run directory, takes its queue and
// sandbox in its own options, and leaves the capture to the table.
func TestARunOfNfqws2NamesItsFilesFromTheRunAndCapturesNothingItself(t *testing.T) {
	document, err := os.ReadFile(filepath.Join("testdata", "plan.json"))
	if err != nil {
		t.Fatal(err)
	}
	invocation, err := Build(planOf(t, string(document)), onEthernet, bytes.NewReader(make([]byte, 4096)), Nfqws2)
	if err != nil {
		t.Fatalf("the plan did not build: %v", err)
	}

	if !containsInOrder(invocation.Options, []string{
		"--qnum=22102",
		"--uid=2147483647:2147483647",
		"--fwmark=0x40000000",
		"--bind-fix4",
		"--bind-fix6",
		"--lua-init=@lua/zapret-lib.lua",
		"--hostlist=hosts-1.txt",
		"--hostlist-exclude=excluded-6.txt",
	}) {
		t.Errorf("the options are\n%s", strings.Join(invocation.Options, "\n"))
	}
	for _, option := range invocation.Options {
		if strings.HasPrefix(option, "--wf-") || strings.Contains(option, runPrefix) {
			t.Errorf("%s is winws2's", option)
		}
	}
	capture := invocation.Capture
	if !slices.Equal(capture.TCPPorts, []string{"80", "443", "8443"}) ||
		!slices.Equal(capture.UDPPorts, []string{"443", "8443"}) ||
		!slices.Equal(capture.Content, []string{"stun", "discord"}) ||
		!slices.Equal(capture.Interfaces, []uint32{7}) ||
		!slices.Equal(capture.Exclude, onEthernet.Exclude) {
		t.Errorf("the capture is %+v", capture)
	}
}

func containsInOrder(options, want []string) bool {
	next := 0
	for _, option := range options {
		if next < len(want) && option == want[next] {
			next++
		}
	}
	return next == len(want)
}
