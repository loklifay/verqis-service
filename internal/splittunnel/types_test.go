package splittunnel

import "testing"

func TestAPlanIsWantedOnlyWithAModeAndSomethingToSplit(t *testing.T) {
	for name, test := range map[string]struct {
		plan Plan
		want bool
	}{
		"an exclusion":                {Plan{Mode: ModeExclude, Paths: []string{"a"}}, true},
		"an inclusion":                {Plan{Mode: ModeInclude, Paths: []string{"a"}}, true},
		"the mode off with a list":    {Plan{Mode: ModeOff, Paths: []string{"a"}}, false},
		"a mode with no list":         {Plan{Mode: ModeExclude}, false},
		"a mode with an empty list":   {Plan{Mode: ModeInclude, Paths: []string{}}, false},
		"the mode off with no list":   {Plan{Mode: ModeOff}, false},
		"nothing but the tunnel LUID": {Plan{TunnelLUID: 7}, false},
	} {
		if got := test.plan.wanted(); got != test.want {
			t.Errorf("%s: wanted = %t, want %t", name, got, test.want)
		}
	}
}
