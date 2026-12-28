package rpc

import (
	"encoding/json"
	"testing"

	"verqis-service/internal/netid"
)

func TestStatisticsParamsLeavesOutAHandshakeThatNeverHappened(t *testing.T) {
	encoded, err := json.Marshal(StatisticsParams{ReceivedBytes: 1})
	if err != nil {
		t.Fatalf("marshalling the counters failed: %v", err)
	}

	var decoded map[string]any
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatalf("the counters did not come back: %v", err)
	}
	if _, present := decoded["lastHandshakeSeconds"]; present {
		t.Errorf("a handshake that never happened travelled anyway: %s", encoded)
	}
}

func TestStatisticsParamsTellNoDeclinedNameFromAnUncountedOne(t *testing.T) {
	encoded, err := json.Marshal(StatisticsParams{ResolverRefusals: new(int64)})
	if err != nil {
		t.Fatalf("marshalling the counters failed: %v", err)
	}

	var decoded map[string]any
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatalf("the counters did not come back: %v", err)
	}
	if count, present := decoded["resolverRefusals"]; !present || count != 0.0 {
		t.Errorf("a count of zero did not travel: %s", encoded)
	}
	if _, present := decoded["resolverServerFailures"]; present {
		t.Errorf("a count nobody kept travelled: %s", encoded)
	}
}

func TestStatusResultLeavesOutANetworkItCannotAnswerFor(t *testing.T) {
	encoded, err := json.Marshal(StatusResult{State: "disconnected"})
	if err != nil {
		t.Fatalf("marshalling the status failed: %v", err)
	}

	var decoded map[string]any
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatalf("the status did not come back: %v", err)
	}
	if _, present := decoded["network"]; present {
		t.Errorf("an unanswered network travelled anyway: %s", encoded)
	}

	encoded, err = json.Marshal(StatusResult{
		State:   "disconnected",
		Network: "unvalidated",
	})
	if err != nil {
		t.Fatalf("marshalling the status failed: %v", err)
	}
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatalf("the status did not come back: %v", err)
	}
	if decoded["network"] != "unvalidated" {
		t.Errorf("network = %v, want unvalidated", decoded["network"])
	}
}

// An empty object would read as a network with no transport, which the screen would
// offer to trust.
func TestStatusResultLeavesOutANetworkNothingAnsweredFor(t *testing.T) {
	encoded, err := json.Marshal(StatusResult{State: "disconnected"})
	if err != nil {
		t.Fatalf("marshalling the status failed: %v", err)
	}

	var decoded map[string]any
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatalf("the status did not come back: %v", err)
	}
	for _, name := range []string{"currentNetwork", "downByRule"} {
		if _, present := decoded[name]; present {
			t.Errorf("%s travelled over nothing: %s", name, encoded)
		}
	}
}

func TestNetworkRulesParamsIsReadInTheClientsSpelling(t *testing.T) {
	const request = `{"trusted":[{"transport":"ethernet","subnet":"10.0.0.0/24"}],"connect":true}`

	var params NetworkRulesParams
	if err := json.Unmarshal([]byte(request), &params); err != nil {
		t.Fatalf("the rules did not come back: %v", err)
	}
	if len(params.Trusted) != 1 {
		t.Fatalf("trusted = %v, want one network", params.Trusted)
	}
	want := netid.Fingerprint{Transport: netid.TransportEthernet, Subnet: "10.0.0.0/24"}
	if params.Trusted[0].Fingerprint != want {
		t.Errorf("trusted = %v, want %v", params.Trusted[0], want)
	}
	if !params.Connect {
		t.Error("automatic connection did not arrive")
	}
}

func TestAProbeResultIsInTheClientsSpelling(t *testing.T) {
	passed, refused := true, false
	for _, test := range []struct {
		name   string
		result any
		want   string
	}{
		{"nothing measured", DpiProbeResult{Results: []DpiProbeOutcome{}, Over: true}, `{"results":[],"over":true}`},
		{"a candidate that failed", DpiProbeResult{Results: []DpiProbeOutcome{
			{Problem: "IPv4: timeout"},
		}}, `{"results":[{"index":0,"ok":false,"error":"IPv4: timeout","h3":false}]}`},
		{"an outcome in full", DpiProbeResult{Results: []DpiProbeOutcome{
			{
				Index: 1, Answered: true, Millis: 40, Problem: "none", HTTP3: true, Answer: "retry",
				V2: &passed, Prelude: &refused, Unreachable: true, Spoofed: true,
			},
		}}, `{"results":[{"index":1,"ok":true,"millis":40,"error":"none","h3":true,"answer":"retry",` +
			`"v2":true,"prelude":false,"unreachable":true,"spoofed":true}]}`},
		{"a QUIC probe", DpiProbeQUICResult{DpiProbeOutcome: DpiProbeOutcome{V2: &refused}},
			`{"index":0,"ok":false,"h3":false,"v2":false}`},
		{"a QUIC probe cut short", DpiProbeQUICResult{Over: true}, `{"index":0,"ok":false,"h3":false,"over":true}`},
	} {
		t.Run(test.name, func(t *testing.T) {
			encoded, err := json.Marshal(test.result)
			if err != nil || string(encoded) != test.want {
				t.Errorf("sent %s (%v), want %s", encoded, err, test.want)
			}
		})
	}
}
