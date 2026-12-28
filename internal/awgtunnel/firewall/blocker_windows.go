/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2019-2021 WireGuard LLC. All Rights Reserved.
 */

package firewall

import (
	"errors"
	"net"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

type wfpObjectInstaller func(uintptr) error

// Fundamental WireGuard specific WFP objects.
type baseObjects struct {
	provider windows.GUID
	filters  windows.GUID
}

var (
	firewallMutex sync.Mutex
	wfpSession    uintptr
	wfpBase       *baseObjects

	// installedFilters: the running set. addedFilters: the open transaction's.
	installedFilters []uint64
	addedFilters     []uint64
)

func createWfpSession() (uintptr, error) {
	sessionDisplayData, err := createWtFwpmDisplayData0("WireGuard", "WireGuard dynamic session")
	if err != nil {
		return 0, wrapErr(err)
	}

	session := wtFwpmSession0{
		displayData:          *sessionDisplayData,
		flags:                cFWPM_SESSION_FLAG_DYNAMIC,
		txnWaitTimeoutInMSec: windows.INFINITE,
	}

	sessionHandle := uintptr(0)

	err = fwpmEngineOpen0(nil, cRPC_C_AUTHN_WINNT, nil, &session, unsafe.Pointer(&sessionHandle))
	if err != nil {
		return 0, wrapErr(err)
	}

	return sessionHandle, nil
}

func registerBaseObjects(session uintptr) (*baseObjects, error) {
	bo := &baseObjects{}
	var err error
	bo.provider, err = windows.GenerateGUID()
	if err != nil {
		return nil, wrapErr(err)
	}
	bo.filters, err = windows.GenerateGUID()
	if err != nil {
		return nil, wrapErr(err)
	}

	//
	// Register provider.
	//
	{
		displayData, err := createWtFwpmDisplayData0("WireGuard", "WireGuard provider")
		if err != nil {
			return nil, wrapErr(err)
		}
		provider := wtFwpmProvider0{
			providerKey: bo.provider,
			displayData: *displayData,
		}
		err = fwpmProviderAdd0(session, &provider, 0)
		if err != nil {
			// TODO: cleanup entire call chain of these if failure?
			return nil, wrapErr(err)
		}
	}

	//
	// Register filters sublayer.
	//
	{
		displayData, err := createWtFwpmDisplayData0("WireGuard filters", "Permissive and blocking filters")
		if err != nil {
			return nil, wrapErr(err)
		}
		sublayer := wtFwpmSublayer0{
			subLayerKey: bo.filters,
			displayData: *displayData,
			providerKey: &bo.provider,
			weight:      ^uint16(0),
		}
		err = fwpmSubLayerAdd0(session, &sublayer, 0)
		if err != nil {
			return nil, wrapErr(err)
		}
	}

	return bo, nil
}

func EnableFirewall(luid uint64, doNotRestrict bool, restrictToDNSServers []net.IP) error {
	firewallMutex.Lock()
	defer firewallMutex.Unlock()
	if wfpSession != 0 {
		return errors.New("The firewall has already been enabled")
	}

	session, err := createWfpSession()
	if err != nil {
		return wrapErr(err)
	}

	var base *baseObjects
	objectInstaller := func(session uintptr) error {
		base, err = registerBaseObjects(session)
		if err != nil {
			return wrapErr(err)
		}
		return installRules(session, base, luid, doNotRestrict, restrictToDNSServers)
	}

	err = runRulesTransaction(session, objectInstaller)
	if err != nil {
		fwpmEngineClose0(session)
		return wrapErr(err)
	}

	wfpSession = session
	wfpBase = base
	return nil
}

// ReplaceFirewall puts the rules of another config in place of the running
// ones in one transaction of the same session, so nothing goes unfiltered
// between the two sets and no session is opened after privileges are dropped.
func ReplaceFirewall(luid uint64, doNotRestrict bool, restrictToDNSServers []net.IP) error {
	firewallMutex.Lock()
	defer firewallMutex.Unlock()
	if wfpSession == 0 {
		return errors.New("the firewall has not been enabled")
	}
	running := installedFilters
	return runRulesTransaction(wfpSession, func(session uintptr) error {
		for _, id := range running {
			if err := fwpmFilterDeleteById0(session, id); err != nil {
				return wrapErr(err)
			}
		}
		return installRules(session, wfpBase, luid, doNotRestrict, restrictToDNSServers)
	})
}

func installRules(session uintptr, baseObjects *baseObjects, luid uint64, doNotRestrict bool, restrictToDNSServers []net.IP) error {
	err := permitWireGuardService(session, baseObjects, 15)
	if err != nil {
		return wrapErr(err)
	}

	if doNotRestrict {
		return nil
	}

	if len(restrictToDNSServers) > 0 {
		err = blockDNS(restrictToDNSServers, session, baseObjects, 15, 14)
		if err != nil {
			return wrapErr(err)
		}
	}

	// Above the DNS block: a resolver on 127.0.0.1 takes no name off the machine.
	err = permitLoopback(session, baseObjects, 15)
	if err != nil {
		return wrapErr(err)
	}

	err = permitTunInterface(session, baseObjects, 12, luid)
	if err != nil {
		return wrapErr(err)
	}

	err = permitContainers(session, baseObjects, 12)
	if err != nil {
		return wrapErr(err)
	}

	err = permitDHCPIPv4(session, baseObjects, 12)
	if err != nil {
		return wrapErr(err)
	}

	err = permitDHCPIPv6(session, baseObjects, 12)
	if err != nil {
		return wrapErr(err)
	}

	err = permitNdp(session, baseObjects, 12)
	if err != nil {
		return wrapErr(err)
	}

	return blockAll(session, baseObjects, 0)
}

// runRulesTransaction keeps the filters a committed transaction added as the
// running set. An aborted one leaves the running set as it was.
func runRulesTransaction(session uintptr, operation wfpObjectInstaller) error {
	addedFilters = nil
	err := runTransaction(session, operation)
	if err == nil {
		installedFilters = addedFilters
	}
	addedFilters = nil
	return err
}

func addFilter(session uintptr, filter *wtFwpmFilter0, id *uint64) error {
	err := fwpmFilterAdd0(session, filter, 0, id)
	if err == nil {
		addedFilters = append(addedFilters, *id)
	}
	return err
}

func DisableFirewall() {
	firewallMutex.Lock()
	defer firewallMutex.Unlock()
	if wfpSession != 0 {
		fwpmEngineClose0(wfpSession)
		wfpSession = 0
		wfpBase = nil
		installedFilters = nil
	}
}
