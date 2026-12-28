package xray

import (
	"testing"

	"verqis-service/internal/route"
)

func TestAQuestionTakesTheUplinkUntilItIsOver(t *testing.T) {
	if physical, err := route.PhysicalInterface(0); err != nil || physical.V4.Index == 0 {
		t.Skip("no uplink on this machine")
	}
	first, err := aside(0)
	if err != nil {
		t.Fatal(err)
	}
	second, err := aside(0)
	if err != nil {
		t.Fatal(err)
	}

	first()
	if way := current.Load().pointed(); way == nil || way.indexFor("203.0.113.20:443") == 0 {
		t.Error("the first question over took the way from the second")
	}
	second()
	if current.Load() != nil {
		t.Error("the questions over left their way behind")
	}
}

func TestAQuestionLeavesTheWayOfASessionAlone(t *testing.T) {
	session, err := bindOutgoingTo(&dialWay{index: 7})
	if err != nil {
		t.Fatal(err)
	}
	defer release(session)

	done, err := aside(0)
	if err != nil {
		t.Fatal(err)
	}
	defer done()

	if current.Load() != session {
		t.Error("the question took the dials from the session")
	}
}
