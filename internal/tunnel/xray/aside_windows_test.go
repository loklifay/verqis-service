package xray

import "testing"

func TestAQuestionWithNoTunnelUpGoesWhereTheSystemSendsIt(t *testing.T) {
	standingOn(t, 7)
	done, err := aside(0)
	if err != nil {
		t.Fatal(err)
	}
	defer done()

	if current.Load() != nil {
		t.Error("the question was pinned with no tunnel to go past")
	}
}
