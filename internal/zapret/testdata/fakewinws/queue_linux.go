package main

import (
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"syscall"
)

// queue stands for the NFQUEUE binding: one holder per number, gone only with
// the process.
var queue net.Listener

func takeQueue(options string) {
	if number, given := option(options, "--qnum="); given {
		listener, err := net.Listen("unix", "@verqis-fake-nfqueue-"+number)
		if err != nil {
			fmt.Fprintln(os.Stderr, "nfq_create_queue(): Device or resource busy")
			os.Exit(1)
		}
		queue = listener
	}
	if ids, given := option(options, "--uid="); given {
		user, group, _ := strings.Cut(ids, ":")
		if err := drop(user, group); err != nil {
			fmt.Fprintf(os.Stderr, "could not drop privileges: %v\n", err)
			os.Exit(1)
		}
	}
}

// drop changes credentials as nfqws2 does, which clears the parent-death signal.
func drop(user, group string) error {
	uid, err := strconv.Atoi(user)
	if err != nil {
		return err
	}
	gid, err := strconv.Atoi(group)
	if err != nil {
		return err
	}
	if err := syscall.Setgroups(nil); err != nil {
		return err
	}
	if err := syscall.Setgid(gid); err != nil {
		return err
	}
	return syscall.Setuid(uid)
}

func option(options, name string) (string, bool) {
	_, rest, found := strings.Cut(options, "'"+name)
	if !found {
		return "", false
	}
	value, _, _ := strings.Cut(rest, "'")
	return value, true
}
