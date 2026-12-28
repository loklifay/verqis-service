package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"

	"verqis-service/internal/rpc"
)

// Removing the driver waits on the SCM for the stop and the deletion, twenty
// seconds and ten.
const helperAnswerTimeout = 40 * time.Second

// takeoverTimeout covers another product's service, its process and its driver
// ending one after another.
const takeoverTimeout = 90 * time.Second

// dpiHelperTimeout covers downloading the component over a slow link.
const dpiHelperTimeout = 11 * time.Minute

// dpiEngine asks the running service to install or remove the DPI bypass
// component. This process only supplies the elevation, behind UAC or pkexec.
func dpiEngine(action string) error {
	switch action {
	case "install":
		return askElevated(rpc.MethodDpiInstall, dpiHelperTimeout, "the component was not installed")
	case "remove":
		return askElevated(rpc.MethodDpiRemove, helperAnswerTimeout, "the component was not removed")
	default:
		return fmt.Errorf("dpi-engine takes install or remove, not %q", action)
	}
}

// askElevated makes one call on the service's pipe and waits [timeout] for it.
func askElevated(method string, timeout time.Duration, failed string) error {
	return askElevatedWith(method, nil, timeout, failed)
}

func askElevatedWith(method string, params json.RawMessage, timeout time.Duration, failed string) error {
	connection, err := dialService()
	if err != nil {
		return err
	}
	defer connection.Close()

	line, err := json.Marshal(rpc.Request{
		Version: "2.0",
		ID:      json.RawMessage("1"),
		Method:  method,
		Params:  params,
	})
	if err != nil {
		return err
	}
	if _, err = connection.Write(append(line, '\n')); err != nil {
		return err
	}

	answer, err := readLine(connection, timeout)
	if err != nil {
		return fmt.Errorf("the service did not answer: %w", err)
	}

	var response rpc.Response
	if err = json.Unmarshal(answer, &response); err != nil {
		return errors.New("the service answered with something unreadable")
	}
	if response.Error != nil {
		return fmt.Errorf("%s: %s", failed, response.Error.Message)
	}
	return nil
}

// readLine bounds a read on a synchronous handle, which has no deadline.
// On a timeout the reading goroutine is abandoned.
func readLine(source io.Reader, timeout time.Duration) ([]byte, error) {
	type outcome struct {
		line []byte
		err  error
	}
	answers := make(chan outcome, 1)
	go func() {
		line, err := bufio.NewReader(source).ReadBytes('\n')
		answers <- outcome{line, err}
	}()

	select {
	case answer := <-answers:
		return answer.line, answer.err
	case <-time.After(timeout):
		return nil, errors.New("no answer in time")
	}
}
