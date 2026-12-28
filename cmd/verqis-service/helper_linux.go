package main

import (
	"fmt"
	"io"

	"verqis-service/internal/pipe"
)

// dialService opens the socket, which answers only as root.
func dialService() (io.ReadWriteCloser, error) {
	connection, err := pipe.Dial()
	if err != nil {
		return nil, fmt.Errorf("the service did not answer: %w", err)
	}
	return connection, nil
}
