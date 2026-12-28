// Command fakewinws stands in for winws2 and nfqws2 in the runner's tests: it
// reads the option file it is given and either captures until killed, fails,
// or exits after capturing. On Linux it holds its queue and drops root as
// nfqws2 does.
package main

import (
	"fmt"
	"os"
	"strings"
	"time"
)

func main() {
	options, err := os.ReadFile(strings.TrimPrefix(os.Args[1], "@"))
	if err != nil {
		fmt.Fprintln(os.Stderr, "could not load config file")
		os.Exit(1)
	}
	if strings.Contains(string(options), "'--fail'") {
		fmt.Fprintln(os.Stderr, "windivert: error opening filter: 87")
		os.Exit(1)
	}
	takeQueue(string(options))
	fmt.Println("we have 1 user defined desync profile(s)")
	// A driver that takes its time loading: nothing past this line comes.
	if !strings.Contains(string(options), "'--silent'") {
		fmt.Println("windivert initialized. capture is started.")
		fmt.Println("setting copy_packet mode")
	}
	// Up, then gone by itself, as a winws2 that crashed after capturing.
	if strings.Contains(string(options), "'--exit'") {
		time.Sleep(100 * time.Millisecond)
		os.Exit(2)
	}
	for {
		time.Sleep(time.Hour)
	}
}
