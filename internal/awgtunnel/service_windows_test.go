package awgtunnel

import (
	"errors"
	"net"
	"testing"
)

type scriptedListener struct {
	errs     []error
	accepted int
	blocked  chan struct{}
}

func (l *scriptedListener) Accept() (net.Conn, error) {
	l.accepted++
	if len(l.errs) == 0 {
		<-l.blocked
		return nil, net.ErrClosed
	}
	err := l.errs[0]
	l.errs = l.errs[1:]
	return nil, err
}

func (l *scriptedListener) Close() error   { return nil }
func (l *scriptedListener) Addr() net.Addr { return nil }

func TestAFailedAcceptEndsTheLoopWithItsCause(t *testing.T) {
	failure := errors.New("the pipe instance could not be created")
	listener := &scriptedListener{errs: []error{failure}, blocked: make(chan struct{})}
	defer close(listener.blocked)

	err := acceptUAPI(listener, func(net.Conn) { t.Error("served a connection that never came") })

	if !errors.Is(err, failure) {
		t.Errorf("ended with %v, want %v", err, failure)
	}
	if listener.accepted != 1 {
		t.Errorf("accepted %d times after the failure", listener.accepted-1)
	}
}

func TestAClosedListenerEndsTheLoopWithoutAFailure(t *testing.T) {
	listener := &scriptedListener{errs: []error{net.ErrClosed}}

	if err := acceptUAPI(listener, func(net.Conn) {}); err != nil {
		t.Errorf("a close ended the loop with %v", err)
	}
}
