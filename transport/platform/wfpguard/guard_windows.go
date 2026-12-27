// SPDX-License-Identifier: Apache-2.0

package wfpguard

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"runtime"
	"strings"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Filter weights inside the Chimera sublayer (higher wins).
const (
	weightTransport = 15
	weightLoopback  = 13
	weightTunnel    = 12
	weightLink      = 12 // DHCP and NDP for the physical link
	weightBlock     = 0
)

// Fixed identities of every Chimera WFP object. They must never change: a new
// version has to be able to remove what a crashed older one left behind.
var (
	providerKey = windows.GUID{Data1: 0x689101d7, Data2: 0xe647, Data3: 0x4dc9, Data4: [8]byte{0xa1, 0xf4, 0x2e, 0x42, 0x90, 0x41, 0xcd, 0xbf}}
	sublayerKey = windows.GUID{Data1: 0xd8a00bdb, Data2: 0xd7b1, Data3: 0x4b6c, Data4: [8]byte{0xb2, 0xd8, 0xdb, 0x20, 0xf4, 0x8f, 0x1f, 0xef}}
	filterKeys  = windows.GUID{Data1: 0x0140216f, Data2: 0xea53, Data3: 0x45a7, Data4: [8]byte{0x9d, 0x11, 0x4d, 0xac, 0x29, 0x51, 0x62, 0xcc}}
)

// maxFilters bounds the filter key range: two per endpoint, and the fixed
// rules, which are fewer than 40.
const maxFilters = 2*MaxEndpoints + 40

// filterKey is the fixed key of the n-th filter.
func filterKey(n int) windows.GUID {
	k := filterKeys
	k.Data1 += uint32(n)
	return k
}

// Guard is an installed kill switch. Close removes it.
type Guard struct {
	mu             sync.Mutex
	owner          windows.Handle
	session        uintptr
	sublayer       windows.GUID
	filters        []uint64
	provider       windows.GUID
	closeAttempted bool
	closeErr       error
}

// baseObjects carries the provider and sublayer keys, and records the ID of
// every filter added so the guard can be read back later.
type baseObjects struct {
	provider windows.GUID
	filters  windows.GUID
	ids      []uint64
}

func (b *baseObjects) add(session uintptr, filter *wtFwpmFilter0, id *uint64) error {
	if err := validateDefensiveFilter(filter); err != nil {
		return err
	}
	if len(b.ids) >= maxFilters {
		return errors.New("too many WFP filters")
	}
	filter.filterKey = filterKey(len(b.ids))
	if err := fwpmFilterAdd0(session, filter, 0, id); err != nil {
		return err
	}
	b.ids = append(b.ids, *id)
	return nil
}

// Available reports whether the WFP management API can be loaded.
func Available() bool { return modfwpuclnt.Load() == nil }

// ownerName marks the process that owns the kill switch. Windows releases it
// when that process ends, however it ends, while the filters stay.
const ownerName = `Global\ChimeraVPNKillSwitchOwner`

// claim takes ownership, or fails with ErrInUse while another process has it.
func claim() (windows.Handle, error) {
	name, err := windows.UTF16PtrFromString(ownerName)
	if err != nil {
		return 0, err
	}
	h, err := windows.CreateMutex(nil, false, name)
	if h != 0 && err == nil {
		return h, nil
	}
	if h != 0 {
		_ = windows.CloseHandle(h)
	}
	if errors.Is(err, windows.ERROR_ALREADY_EXISTS) || errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		return 0, ErrInUse
	}
	return 0, fmt.Errorf("claim the kill switch: %w", err)
}

// removeAll deletes every Chimera object in the current transaction. Objects
// that do not exist are fine; anything else aborts the whole transaction.
func removeAll(session uintptr) error {
	for n := range maxFilters {
		key := filterKey(n)
		if err := fwpmFilterDeleteByKey0(session, &key); err != nil && !errors.Is(err, errFilterNotFound) {
			return fmt.Errorf("remove WFP filter %d: %w", n, err)
		}
	}
	key := sublayerKey
	if err := fwpmSubLayerDeleteByKey0(session, &key); err != nil && !errors.Is(err, errSublayerNotFound) {
		return fmt.Errorf("remove WFP sublayer: %w", err)
	}
	key = providerKey
	if err := fwpmProviderDeleteByKey0(session, &key); err != nil && !errors.Is(err, errProviderNotFound) {
		return fmt.Errorf("remove WFP provider: %w", err)
	}
	return nil
}

func present(session uintptr) (bool, error) {
	key := sublayerKey
	var sub unsafe.Pointer
	err := fwpmSubLayerGetByKey0(session, &key, &sub)
	if errors.Is(err, errSublayerNotFound) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("read the Chimera WFP sublayer: %w", err)
	}
	fwpmFreeMemory0(unsafe.Pointer(&sub))
	return true, nil
}

// Present reports whether Chimera's kill switch is installed, by this process
// or an earlier one.
func Present() (bool, error) {
	if err := modfwpuclnt.Load(); err != nil {
		return false, err
	}
	session, err := openSession()
	if err != nil {
		return false, err
	}
	defer fwpmEngineClose0(session)
	return present(session)
}

// Clear removes a kill switch left by a process that has ended, and reports
// whether there was one. It fails with ErrInUse while its owner is running.
func Clear() (bool, error) {
	if err := modfwpuclnt.Load(); err != nil {
		return false, err
	}
	owner, err := claim()
	if err != nil {
		return false, err
	}
	defer windows.CloseHandle(owner)
	session, err := openSession()
	if err != nil {
		return false, fmt.Errorf("open WFP session (administrator rights required): %w", err)
	}
	defer fwpmEngineClose0(session)
	found, err := present(session)
	if err != nil {
		return false, err
	}
	return found, runTransaction(session, removeAll)
}

// Enable installs the kill switch in one WFP transaction, replacing one left
// by an ended process in the same step, so there is no unprotected moment. If
// the transaction fails, whatever was there before stays.
func Enable(c Config) (*Guard, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	if err := modfwpuclnt.Load(); err != nil {
		return nil, fmt.Errorf("Windows Filtering Platform unavailable: %w", err)
	}
	owner, err := claim()
	if err != nil {
		return nil, err
	}
	session, err := openSession()
	if err != nil {
		_ = windows.CloseHandle(owner)
		return nil, fmt.Errorf("open WFP session (administrator rights required): %w", err)
	}
	var bo *baseObjects
	install := func(session uintptr) error {
		if err := removeAll(session); err != nil {
			return err
		}
		var err error
		if bo, err = registerBaseObjects(session); err != nil {
			return err
		}
		steps := []struct {
			name string
			run  func() error
		}{
			{"transport endpoints", func() error { return permitTransport(session, bo, weightTransport, c) }},
			{"loopback", func() error { return permitLoopback(session, bo, weightLoopback) }},
			{"tunnel adapter", func() error { return permitTunInterface(session, bo, weightTunnel, c.TunnelLUID) }},
			{"DHCPv4", func() error { return permitDHCPIPv4(session, bo, weightLink) }},
			{"DHCPv6", func() error { return permitDHCPIPv6(session, bo, weightLink) }},
			{"NDP", func() error { return permitNdp(session, bo, weightLink) }},
			{"block all", func() error { return blockAll(session, bo, weightBlock) }},
		}
		for _, s := range steps {
			if err := s.run(); err != nil {
				return fmt.Errorf("WFP %s filter: %w", s.name, err)
			}
		}
		return nil
	}
	if err := runTransaction(session, install); err != nil {
		return nil, errors.Join(err, fwpmEngineClose0(session), windows.CloseHandle(owner))
	}
	g := &Guard{owner: owner, session: session, provider: bo.provider, sublayer: bo.filters, filters: append([]uint64(nil), bo.ids...)}
	if err := g.Verify(); err != nil {
		return nil, errors.Join(fmt.Errorf("WFP kill switch readback: %w", err), g.Close())
	}
	return g, nil
}

// Verify reads back the Chimera sublayer and every installed filter.
func (g *Guard) Verify() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closeAttempted || g.session == 0 {
		return errors.New("kill switch is not installed or closure is unconfirmed")
	}
	var sub unsafe.Pointer
	if err := fwpmSubLayerGetByKey0(g.session, &g.sublayer, &sub); err != nil {
		return fmt.Errorf("Chimera WFP sublayer missing: %w", err)
	}
	fwpmFreeMemory0(unsafe.Pointer(&sub))
	if len(g.filters) == 0 {
		return errors.New("no WFP filters recorded")
	}
	for n, id := range g.filters {
		var f unsafe.Pointer
		if err := fwpmFilterGetById0(g.session, id, &f); err != nil {
			return fmt.Errorf("WFP filter %d missing: %w", id, err)
		}
		if f == nil {
			return errors.New("WFP filter readback returned no object")
		}
		actual := (*wtFwpmFilter0)(f)
		var readbackErr error
		if actual.providerKey == nil || *actual.providerKey != g.provider || actual.subLayerKey != g.sublayer || actual.filterKey != filterKey(n) || actual.filterID != id {
			readbackErr = errors.New("WFP filter ownership unconfirmed")
		} else {
			readbackErr = validateInstalledFilter(actual)
		}
		fwpmFreeMemory0(unsafe.Pointer(&f))
		if readbackErr != nil {
			return fmt.Errorf("WFP filter %d: %w", id, readbackErr)
		}
	}
	return nil
}

// Close removes the filters and retires the handle once. An unsuccessful close is retained rather
// than returning false success on later calls. The resulting native state
// is uncertain, and cannot be advertised as protected or cleaned up.
func (g *Guard) Close() error { return g.close(true) }

// Release gives up the kill switch but leaves its filters in place, for the
// next Enable to replace or Clear to remove.
func (g *Guard) Release() error { return g.close(false) }

func (g *Guard) close(remove bool) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closeAttempted {
		return g.closeErr
	}
	g.closeAttempted = true
	if g.session != 0 {
		if !remove {
			// The filters are not tied to this session.
		} else if err := runTransaction(g.session, removeAll); err != nil {
			g.closeErr = fmt.Errorf("remove WFP kill switch: %w", err)
		}
		if err := fwpmEngineClose0(g.session); err != nil {
			g.closeErr = errors.Join(g.closeErr, fmt.Errorf("close WFP session: %w", err))
		}
		g.session = 0
	}
	if g.owner != 0 {
		_ = windows.CloseHandle(g.owner)
		g.owner = 0
	}
	return g.closeErr
}

// validateDefensiveFilter is applied to every submitted and read-back filter.
// No permits may suppress other providers' policy decisions. Reject all
// unexpected filter flags and nonstandard actions rather than silently
// accepting a filter outside the defensive contract.
func validateDefensiveFilter(f *wtFwpmFilter0) error {
	if f == nil {
		return errors.New("missing WFP filter")
	}
	if f.flags != cFWPM_FILTER_FLAG_NONE {
		return fmt.Errorf("unexpected WFP filter flags %#x; policy override forbidden", uint32(f.flags))
	}
	switch f.action._type {
	case cFWP_ACTION_BLOCK, cFWP_ACTION_PERMIT:
		return nil
	default:
		return errors.New("unexpected WFP filter action")
	}
}

// validateInstalledFilter checks a filter read back from Windows. The filtering
// engine marks filters it has indexed for faster lookup; that flag is its own
// bookkeeping and changes no decision. Everything else must be as submitted.
func validateInstalledFilter(f *wtFwpmFilter0) error {
	if f == nil {
		return errors.New("missing WFP filter")
	}
	submitted := *f
	submitted.flags &^= cFWPM_FILTER_FLAG_INDEXED
	return validateDefensiveFilter(&submitted)
}

// openSession opens an ordinary session: objects added through it stay when it
// closes, until they are deleted or Windows restarts.
func openSession() (uintptr, error) {
	display, err := displayData("Chimera VPN", "Chimera VPN kill switch")
	if err != nil {
		return 0, err
	}
	session := wtFwpmSession0{
		displayData:          *display,
		txnWaitTimeoutInMSec: windows.INFINITE,
	}
	handle := uintptr(0)
	if err := fwpmEngineOpen0(nil, cRPC_C_AUTHN_WINNT, nil, &session, unsafe.Pointer(&handle)); err != nil {
		return 0, err
	}
	return handle, nil
}

func registerBaseObjects(session uintptr) (*baseObjects, error) {
	bo := &baseObjects{provider: providerKey, filters: sublayerKey}
	pd, err := displayData("Chimera VPN", "Chimera VPN provider")
	if err != nil {
		return nil, err
	}
	if err := fwpmProviderAdd0(session, &wtFwpmProvider0{providerKey: bo.provider, displayData: *pd}, 0); err != nil {
		return nil, fmt.Errorf("add WFP provider: %w", err)
	}
	sd, err := displayData("Chimera VPN filters", "Chimera kill switch permits and blocks")
	if err != nil {
		return nil, err
	}
	sub := wtFwpmSublayer0{subLayerKey: bo.filters, displayData: *sd, providerKey: &bo.provider, weight: ^uint16(0)}
	if err := fwpmSubLayerAdd0(session, &sub, 0); err != nil {
		return nil, fmt.Errorf("add WFP sublayer: %w", err)
	}
	return bo, nil
}

func runTransaction(session uintptr, operation func(uintptr) error) error {
	if err := fwpmTransactionBegin0(session, 0); err != nil {
		return err
	}
	if err := operation(session); err != nil {
		return errors.Join(err, fwpmTransactionAbort0(session))
	}
	if err := fwpmTransactionCommit0(session); err != nil {
		return errors.Join(err, fwpmTransactionAbort0(session))
	}
	return nil
}

// displayData is kept alive by the caller's struct; WFP copies the strings.
func displayData(name, description string) (*wtFwpmDisplayData0, error) {
	n, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return nil, err
	}
	d, err := windows.UTF16PtrFromString(description)
	if err != nil {
		return nil, err
	}
	return &wtFwpmDisplayData0{name: n, description: d}, nil
}

// createWtFwpmDisplayData0 and filterWeight are the helper names the
// WireGuard-derived rules use.
func createWtFwpmDisplayData0(name, description string) (*wtFwpmDisplayData0, error) {
	return displayData(name, description)
}

func filterWeight(weight uint8) wtFwpValue0 {
	return wtFwpValue0{_type: cFWP_UINT8, value: uintptr(weight)}
}

func wrapErr(err error) error { return err }

func appIDFor(program string) (*wtFwpByteBlob, error) {
	if program == "" {
		var err error
		if program, err = os.Executable(); err != nil {
			return nil, err
		}
	}
	p, err := windows.UTF16PtrFromString(program)
	if err != nil {
		return nil, err
	}
	var appID *wtFwpByteBlob
	if err := fwpmGetAppIdFromFileName0(p, unsafe.Pointer(&appID)); err != nil {
		return nil, fmt.Errorf("WFP app ID for %s: %w", program, err)
	}
	return appID, nil
}

// permitTransport records a narrowly scoped exception to Chimera's own
// candidate filter policy. Existing administrator blocks remain authoritative.
func permitTransport(session uintptr, bo *baseObjects, weight uint8, c Config) error {
	appID, err := appIDFor(c.Program)
	if err != nil {
		return err
	}
	defer fwpmFreeMemory0(unsafe.Pointer(&appID))
	for _, e := range c.Endpoints {
		proto := cIPPROTO_UDP
		if strings.EqualFold(e.Protocol, "tcp") {
			proto = cIPPROTO_TCP
		}
		// The filter holds a pointer to an IPv6 address, the address of IPv4.
		a16 := &wtFwpByteArray16{e.IP.As16()}
		remote := wtFwpConditionValue0{_type: cFWP_BYTE_ARRAY16_TYPE, value: uintptr(unsafe.Pointer(a16))}
		outbound, inbound := cFWPM_LAYER_ALE_AUTH_CONNECT_V6, cFWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6
		if e.IP.Is4() {
			a4 := e.IP.As4()
			remote = wtFwpConditionValue0{_type: cFWP_UINT32, value: uintptr(binary.BigEndian.Uint32(a4[:]))}
			outbound, inbound = cFWPM_LAYER_ALE_AUTH_CONNECT_V4, cFWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4
		}
		conditions := [4]wtFwpmFilterCondition0{
			{fieldKey: cFWPM_CONDITION_ALE_APP_ID, matchType: cFWP_MATCH_EQUAL,
				conditionValue: wtFwpConditionValue0{_type: cFWP_BYTE_BLOB_TYPE, value: uintptr(unsafe.Pointer(appID))}},
			{fieldKey: cFWPM_CONDITION_IP_REMOTE_ADDRESS, matchType: cFWP_MATCH_EQUAL,
				conditionValue: remote},
			{fieldKey: cFWPM_CONDITION_IP_REMOTE_PORT, matchType: cFWP_MATCH_EQUAL,
				conditionValue: wtFwpConditionValue0{_type: cFWP_UINT16, value: uintptr(e.Port)}},
			{fieldKey: cFWPM_CONDITION_IP_PROTOCOL, matchType: cFWP_MATCH_EQUAL,
				conditionValue: wtFwpConditionValue0{_type: cFWP_UINT8, value: uintptr(proto)}},
		}
		for _, layer := range []struct {
			key  windows.GUID
			name string
		}{
			{outbound, "outbound"},
			{inbound, "inbound"},
		} {
			display, err := displayData(fmt.Sprintf("Permit Chimera transport %s %s/%s", layer.name, netip.AddrPortFrom(e.IP, e.Port), e.Protocol), "")
			if err != nil {
				return err
			}
			filter := wtFwpmFilter0{
				displayData:         *display,
				providerKey:         &bo.provider,
				layerKey:            layer.key,
				subLayerKey:         bo.filters,
				weight:              filterWeight(weight),
				flags:               cFWPM_FILTER_FLAG_NONE,
				numFilterConditions: uint32(len(conditions)),
				filterCondition:     (*wtFwpmFilterCondition0)(unsafe.Pointer(&conditions)),
				action:              wtFwpmAction0{_type: cFWP_ACTION_PERMIT},
			}
			id := uint64(0)
			if err := bo.add(session, &filter, &id); err != nil {
				return err
			}
		}
		runtime.KeepAlive(conditions)
		runtime.KeepAlive(a16)
	}
	return nil
}
