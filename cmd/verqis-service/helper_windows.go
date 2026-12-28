package main

import (
	"fmt"
	"io"
	"time"

	"verqis-service/internal/pipe"
)

const helperTimeout = 10 * time.Second

// dialService opens the pipe and refuses one a squatter holds.
func dialService() (io.ReadWriteCloser, error) {
	connection, err := pipe.Dial(helperTimeout)
	if err != nil {
		return nil, fmt.Errorf("the service did not answer: %w", err)
	}
	if err := pipe.CheckOwner(connection); err != nil {
		connection.Close()
		return nil, err
	}
	return connection, nil
}
