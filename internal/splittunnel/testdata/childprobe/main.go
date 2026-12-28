//go:build windows

// Command childprobe reports once a second whether the network let a program
// out and from which local address, for the manual split tunnel
// runs: a chosen program's descendant with another path (KS-02),
// an excluded program on a dual-stack UDP socket (#3279), and an excluded
// program asking each resolver of the adapters (#3306).
//
//	childprobe launch -out C:\probe.log    run this as the chosen program
//	childprobe probe  -out C:\probe.log    probe as this program itself
//
// The launcher copies itself to %TEMP%\verqis-childprobe\helper.exe, so the
// helper's path is on no list, and waits on it: the driver sees a descendant.
// With -detach it leaves the helper running alone, as a launcher that exits.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

type options struct {
	out       string
	tcp       []string
	udp       []string
	dualStack bool
	duration  time.Duration
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: childprobe launch|probe -out <log> [-tcp host:port,…] [-udp host:port,…] [-dualstack] [-for 30s] [-detach]")
		os.Exit(2)
	}
	mode := os.Args[1]
	flags := flag.NewFlagSet(mode, flag.ExitOnError)
	out := flags.String("out", "childprobe.log", "where the probe writes its lines")
	tcp := flags.String("tcp", "1.1.1.1:443", "TCP destinations, comma-separated")
	udp := flags.String("udp", "1.1.1.1:53", "DNS servers asked over UDP, comma-separated")
	dualStack := flags.Bool("dualstack", false,
		"probe from AF_INET6 sockets without IPV6_V6ONLY, UDP unconnected through sendto")
	duration := flags.Duration("for", 0, "stop after this long; zero probes until killed")
	detach := flags.Bool("detach", false, "leave the helper running and exit")
	_ = flags.Parse(os.Args[2:])

	chosen := options{
		out:       *out,
		tcp:       split(*tcp),
		udp:       split(*udp),
		dualStack: *dualStack,
		duration:  *duration,
	}
	switch mode {
	case "launch":
		launch(chosen, *detach)
	case "probe":
		probe(chosen)
	default:
		fmt.Fprintln(os.Stderr, "unknown mode", mode)
		os.Exit(2)
	}
}

func split(list string) []string {
	var targets []string
	for target := range strings.SplitSeq(list, ",") {
		if target = strings.TrimSpace(target); target != "" {
			targets = append(targets, target)
		}
	}
	return targets
}

func launch(chosen options, detach bool) {
	self, err := os.Executable()
	check(err)
	directory := filepath.Join(os.TempDir(), "verqis-childprobe")
	check(os.MkdirAll(directory, 0o755))
	helper := filepath.Join(directory, "helper.exe")
	check(copyFile(self, helper))

	command := exec.Command(helper, "probe",
		"-out", chosen.out,
		"-tcp", strings.Join(chosen.tcp, ","),
		"-udp", strings.Join(chosen.udp, ","),
		"-dualstack="+strconv.FormatBool(chosen.dualStack),
		"-for", chosen.duration.String())
	check(command.Start())
	fmt.Printf("launcher %d started helper %d at %s\n", os.Getpid(), command.Process.Pid, helper)
	if detach {
		return
	}
	_ = command.Wait()
}

func probe(chosen options) {
	file, err := os.OpenFile(chosen.out, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	check(err)
	defer file.Close()
	var deadline time.Time
	if chosen.duration > 0 {
		deadline = time.Now().Add(chosen.duration)
	}
	for deadline.IsZero() || time.Now().Before(deadline) {
		line := []string{time.Now().Format("15:04:05"), "pid=" + strconv.Itoa(os.Getpid())}
		for _, target := range chosen.tcp {
			line = append(line, "tcp "+target+"="+dialTCP(target, chosen.dualStack))
		}
		for _, target := range chosen.udp {
			line = append(line, "udp "+target+"="+askUDP(target, chosen.dualStack))
		}
		_, _ = file.WriteString(strings.Join(line, " ") + "\n")
		time.Sleep(time.Second)
	}
}

func dialTCP(target string, dualStack bool) string {
	var dialer net.Dialer
	dialer.Timeout = 2 * time.Second
	if dualStack {
		// A wildcard IPv6 local address makes Go open AF_INET6 with
		// IPV6_V6ONLY off and reach an IPv4 target as ::ffff:a.b.c.d.
		dialer.LocalAddr = &net.TCPAddr{IP: net.IPv6unspecified}
	}
	connection, err := dialer.Dial("tcp", target)
	if err != nil {
		return "refused(" + err.Error() + ")"
	}
	defer connection.Close()
	return "open(from " + localOf(connection) + ")"
}

// dnsQuery asks for the A record of example.com.
var dnsQuery = []byte{0xab, 0xcd, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0,
	7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0, 0, 1, 0, 1}

func askUDP(target string, dualStack bool) string {
	if dualStack {
		return askUnconnectedUDP(target)
	}
	connection, err := net.Dial("udp", target)
	if err != nil {
		return "refused(" + err.Error() + ")"
	}
	defer connection.Close()
	_ = connection.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err = connection.Write(dnsQuery); err != nil {
		return "refused(" + err.Error() + ")"
	}
	if _, err = connection.Read(make([]byte, 512)); err != nil {
		return "silent(" + err.Error() + ")"
	}
	return "answered(from " + localOf(connection) + ")"
}

// askUnconnectedUDP sends as a call client does: one socket bound to [::]
// without IPV6_V6ONLY, sendto an IPv4 address, recvfrom whoever answers.
func askUnconnectedUDP(target string) string {
	address, err := net.ResolveUDPAddr("udp", target)
	if err != nil {
		return "refused(" + err.Error() + ")"
	}
	connection, err := net.ListenPacket("udp", "[::]:0")
	if err != nil {
		return "refused(" + err.Error() + ")"
	}
	defer connection.Close()
	_ = connection.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err = connection.WriteTo(dnsQuery, address); err != nil {
		return "refused(" + err.Error() + ")"
	}
	_, from, err := connection.ReadFrom(make([]byte, 512))
	if err != nil {
		return "silent(" + err.Error() + " bound " + localOf(connection) + ")"
	}
	return "answered(by " + from.String() + " bound " + localOf(connection) + ")"
}

// localOf reads the socket's own name: net prints a v4-mapped address as plain
// IPv4, which hides the family the runs are about.
func localOf(connection any) string {
	socket, ok := connection.(syscall.Conn)
	if !ok {
		return "?(" + errors.ErrUnsupported.Error() + ")"
	}
	raw, err := socket.SyscallConn()
	if err != nil {
		return "?(" + err.Error() + ")"
	}
	var name syscall.Sockaddr
	var nameErr error
	if err = raw.Control(func(handle uintptr) {
		name, nameErr = syscall.Getsockname(syscall.Handle(handle))
	}); err == nil {
		err = nameErr
	}
	if err != nil {
		return "?(" + err.Error() + ")"
	}
	switch name := name.(type) {
	case *syscall.SockaddrInet4:
		return "inet " + netip.AddrPortFrom(netip.AddrFrom4(name.Addr), uint16(name.Port)).String()
	case *syscall.SockaddrInet6:
		return "inet6 " + netip.AddrPortFrom(netip.AddrFrom16(name.Addr), uint16(name.Port)).String()
	default:
		return "?(" + errors.ErrUnsupported.Error() + ")"
	}
}

func copyFile(from, to string) error {
	source, err := os.Open(from)
	if err != nil {
		return err
	}
	defer source.Close()
	target, err := os.Create(to)
	if err != nil {
		return err
	}
	if _, err = io.Copy(target, source); err != nil {
		target.Close()
		return err
	}
	return target.Close()
}

func check(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
