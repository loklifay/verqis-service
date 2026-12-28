package pipe

import (
	"bufio"
	"io"
	"net"
	"testing"
	"time"
)

// carriesALine sends a line from the side [listener] accepts to the one [dial]
// opens. [accepted] sees the connection before the line goes.
func carriesALine(t *testing.T, listener net.Listener, dial func() (net.Conn, error), accepted func(net.Conn)) {
	t.Helper()
	served := make(chan error, 1)
	go func() {
		connection, err := listener.Accept()
		if err != nil {
			served <- err
			return
		}
		defer connection.Close()
		accepted(connection)
		_, err = io.WriteString(connection, "hello\n")
		served <- err
	}()

	client, err := dial()
	if err != nil {
		t.Fatalf("the client could not reach it: %v", err)
	}
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(5 * time.Second))

	line, err := bufio.NewReader(client).ReadString('\n')
	if err != nil {
		t.Fatalf("nothing came through: %v", err)
	}
	if line != "hello\n" {
		t.Errorf("read %q", line)
	}
	if err = <-served; err != nil {
		t.Errorf("the server side failed: %v", err)
	}
}
