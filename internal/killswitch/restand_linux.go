package killswitch

import (
	"errors"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"

	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"

	"verqis-service/internal/logging"
)

// laidSets are the sets in force, each an [*nftSet] under its name.
var laidSets sync.Map

// RestandSets lays again every set whose rules something outside took: `nft flush ruleset`,
// which a reload of the machine's own firewall begins with, takes them all.
// The kill switch is left to [Guard.Verify].
func RestandSets() {
	laidSets.Range(func(_, laid any) bool {
		set, ok := laid.(*nftSet)
		if !ok || set == killSwitchSet {
			return true
		}
		standing, installed, err := set.restand()
		switch {
		case err != nil:
			logging.Printf("%s: the rules could not be checked or laid again: %v", set.name, err)
		case standing < installed:
			logging.Unexpected(logging.FiltersMissing,
				"%s: %d of the %d rules were standing, laid again", set.name, standing, installed)
		}
		return true
	})
}

// restand lays the set again when fewer rules stand than went in, and answers both counts.
func (s *nftSet) restand() (standing, installed int, err error) {
	s.laying.Lock()
	defer s.laying.Unlock()
	if s.held == nil {
		return 0, 0, nil
	}
	installed = s.installed()
	standing, err = s.standing()
	if err != nil || standing >= installed {
		return standing, installed, err
	}
	return standing, installed, s.lay(s.held)
}

// WatchDeletions calls [changed] when a rule, a chain or a table of ours is deleted from nftables,
// by this service too, until stop. It must not block.
func WatchDeletions(changed func()) (stop func(), err error) {
	socket, err := nl.Subscribe(unix.NETLINK_NETFILTER, unix.NFNLGRP_NFTABLES)
	if err != nil {
		return nil, err
	}
	var stopped atomic.Bool
	go func() {
		defer logging.Recover("the nftables rules being watched")
		for {
			messages, from, err := socket.Receive()
			switch {
			case errors.Is(err, unix.ENOBUFS):
				// What overflowed the socket may have been ours.
				changed()
			case err != nil:
				if !stopped.Load() {
					logging.Printf("kill switch: deleted rules are no longer heard: %v", err)
				}
				return
			case from.Pid == nl.PidKernel && slices.ContainsFunc(messages, deletesOurs):
				changed()
			}
		}
	}()
	return func() {
		stopped.Store(true)
		socket.Close()
	}, nil
}

// deletesOurs answers whether [message] deletes from a table of the service. All of them begin
// with [nftTable], and the first attribute of a rule, a chain and a table alike names the table.
func deletesOurs(message syscall.NetlinkMessage) bool {
	switch message.Header.Type {
	case unix.NFNL_SUBSYS_NFTABLES<<8 | unix.NFT_MSG_DELRULE,
		unix.NFNL_SUBSYS_NFTABLES<<8 | unix.NFT_MSG_DELCHAIN,
		unix.NFNL_SUBSYS_NFTABLES<<8 | unix.NFT_MSG_DELTABLE:
	default:
		return false
	}
	if len(message.Data) < nl.SizeofNfgenmsg {
		return false
	}
	attributes, err := nl.ParseRouteAttr(message.Data[nl.SizeofNfgenmsg:])
	if err != nil {
		return false
	}
	return slices.ContainsFunc(attributes, func(attribute syscall.NetlinkRouteAttr) bool {
		return attribute.Attr.Type == unix.NFTA_TABLE_NAME && strings.HasPrefix(string(attribute.Value), nftTable)
	})
}
