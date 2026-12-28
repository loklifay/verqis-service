package netrules

import (
	"testing"

	"verqis-service/internal/clienttest"
	"verqis-service/internal/netid"
)

// The cases the Android client is held to as well, skipped without the client
// checkout.
const serverCasesPath = "../../../verqis-client/android/utils/src/test/resources/network_server_cases.json"

type serverCases struct {
	Networks map[string]netid.Fingerprint `json:"networks"`
	Cases    []struct {
		Name    string `json:"name"`
		Choices []struct {
			Transport netid.Transport `json:"transport"`
			Network   string          `json:"network"`
			Server    string          `json:"server"`
		} `json:"choices"`
		At     string  `json:"at"`
		Chosen *string `json:"chosen"`
	} `json:"cases"`
	Moves []struct {
		Name    string `json:"name"`
		Choices []struct {
			Transport netid.Transport `json:"transport"`
			Network   string          `json:"network"`
			Server    string          `json:"server"`
			Container string          `json:"container"`
			Named     bool            `json:"named"`
		} `json:"choices"`
		Base struct {
			Server    string `json:"server"`
			Container string `json:"container"`
		} `json:"base"`
		Standing struct {
			Server    string   `json:"server"`
			Container string   `json:"container"`
			Moved     bool     `json:"moved"`
			Passed    []string `json:"passed"`
		} `json:"standing"`
		At     string  `json:"at"`
		Raised *string `json:"raised"`
	} `json:"moves"`
}

func TestServerForAgreesWithTheAndroidClient(t *testing.T) {
	var parsed serverCases
	clienttest.Cases(t, serverCasesPath, &parsed)
	if len(parsed.Cases) == 0 {
		t.Fatal("no cases in the file")
	}

	for _, testCase := range parsed.Cases {
		t.Run(testCase.Name, func(t *testing.T) {
			choices := make([]ServerChoice, 0, len(testCase.Choices))
			for _, entry := range testCase.Choices {
				choice := ServerChoice{Transport: entry.Transport, Way: Way{ServerID: entry.Server}}
				if entry.Network != "" {
					network, known := parsed.Networks[entry.Network]
					if !known {
						t.Fatalf("no network %q", entry.Network)
					}
					choice.Network = &network
				}
				choices = append(choices, choice)
			}
			at, known := parsed.Networks[testCase.At]
			if !known {
				t.Fatalf("no network %q", testCase.At)
			}

			choice, chosen := ServerFor(choices, at)

			switch {
			case testCase.Chosen == nil && chosen:
				t.Fatalf("chose %q where nothing names the network", choice.ServerID)
			case testCase.Chosen != nil && (!chosen || choice.ServerID != *testCase.Chosen):
				t.Fatalf("chose %q (%v), want %q", choice.ServerID, chosen, *testCase.Chosen)
			}
		})
	}
}

func TestTargetForAgreesWithTheAndroidClient(t *testing.T) {
	var parsed serverCases
	clienttest.Cases(t, serverCasesPath, &parsed)
	if len(parsed.Moves) == 0 {
		t.Fatal("no moves in the file")
	}

	for _, testCase := range parsed.Moves {
		t.Run(testCase.Name, func(t *testing.T) {
			choices := make([]ServerChoice, 0, len(testCase.Choices))
			for _, entry := range testCase.Choices {
				choice := ServerChoice{
					Transport: entry.Transport,
					Way:       Way{ServerID: entry.Server, Container: entry.Container},
					Named:     entry.Named,
				}
				if entry.Network != "" {
					network := parsed.Networks[entry.Network]
					choice.Network = &network
				}
				choices = append(choices, choice)
			}
			base := ServerChoice{Way: Way{ServerID: testCase.Base.Server, Container: testCase.Base.Container}}
			standing := Standing{
				Way:    Way{ServerID: testCase.Standing.Server, Container: testCase.Standing.Container},
				Moved:  testCase.Standing.Moved,
				Passed: testCase.Standing.Passed,
			}

			target, moves := TargetFor(choices, base, parsed.Networks[testCase.At], standing)

			raised := target.ServerID + "/" + target.Container
			switch {
			case testCase.Raised == nil && moves:
				t.Fatalf("moved to %q where the session stays", raised)
			case testCase.Raised != nil && (!moves || raised != *testCase.Raised):
				t.Fatalf("raised %q (%v), want %q", raised, moves, *testCase.Raised)
			}
		})
	}
}
