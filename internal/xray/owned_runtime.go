package xray

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"maps"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/Ati054/xroute-openwrt/internal/dnsroute"
	"github.com/Ati054/xroute-openwrt/internal/outbounddefinition"
	"github.com/Ati054/xroute-openwrt/internal/sip003"

	command "github.com/xtls/xray-core/app/proxyman/command"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type OwnedPathAPI interface {
	OwnedControl(context.Context, command.PathControlRequest) (command.PathControlResponse, error)
	OwnedInstall(context.Context, string, json.RawMessage) (command.PathControlResponse, error)
}

// OwnedResourcePreparer attaches local helpers to a reserved physical handler.
// The SIP003 adapter may remove its metadata and rewrite only the Shadowsocks
// helper endpoint. Other protocol, transport and credential fields are fixed.
// It must honor ctx and return any acquired release function even on failure.
// Release follows actual handler
// drain or core exit, never disappearance from an inventory listing.
// Release must be bounded and must not wait for this runtime or its parents
// to become idle; it is itself part of that completion boundary.
type OwnedResourcePreparer func(context.Context, map[string]any) (func(), error)

var ErrOwnedAdmissionStopped = errors.New("core no longer accepts path mutations")
var ErrOwnedCoreChanged = errors.New("owned core incarnation changed")

// OwnedRuntime belongs to one confirmed core incarnation. The daemon must share
// it between selectors, URLtest and DNS; an API address alone is not its scope.
// Its context ends only when that core's lifetime ends, not after one apply.
type OwnedRuntime struct {
	mu                          sync.Mutex
	ctx                         context.Context
	api                         OwnedPathAPI
	coreID                      string
	client                      [8]byte
	sequence                    uint64
	selectionSequence           uint64
	allocation                  chan struct{}
	limit, used                 int64
	entries                     map[string]*ownedRuntimeEntry
	live                        map[*ownedRuntimeEntry]struct{}
	byTag                       map[string]*ownedRuntimeEntry
	changed                     chan struct{}
	admissionStopped            chan struct{}
	coreChanged                 chan struct{}
	blocked                     error
	incarnationChanged          bool
	selectors                   map[string]*ownedSelector
	resources                   OwnedResourcePreparer
	resourcesClosed             chan struct{}
	wgFamilies                  map[string]*ownedRuntimeEntry
	statefulLimit, statefulUsed int64
	wgUseSequence               uint64
}

type ownedRuntimeEntry struct {
	key, tag, requestID                              string
	refs                                             int
	retiring                                         bool
	ready, done                                      chan struct{}
	err                                              error
	parents                                          []*OwnedLease
	charge                                           int64
	cancel                                           context.CancelFunc
	releaseResources                                 func()
	finishing                                        bool
	anchor                                           bool
	wgFamilies                                       []string
	statefulCharge                                   int64
	lastUsed                                         uint64
	logicalSelector, logicalNode, logicalFingerprint string
	interfaceDNS                                     dnsroute.InterfaceDNS
}

type OwnedLease struct {
	Tag      string
	runtime  *OwnedRuntime
	entry    *ownedRuntimeEntry
	once     sync.Once
	released bool // guarded by runtime.mu
}

func NewOwnedRuntime(ctx context.Context, api OwnedPathAPI, byteBudget int64) (*OwnedRuntime, error) {
	return NewOwnedRuntimeForCore(ctx, ctx, api, byteBudget)
}

func NewOwnedRuntimeForCore(ctx, operation context.Context, api OwnedPathAPI, byteBudget int64) (*OwnedRuntime, error) {
	return NewOwnedRuntimeForCoreWithResources(ctx, operation, api, byteBudget, nil)
}

func NewOwnedRuntimeForCoreWithResources(ctx, operation context.Context, api OwnedPathAPI, byteBudget int64, resources OwnedResourcePreparer) (*OwnedRuntime, error) {
	if ctx == nil || api == nil || byteBudget < 32<<10 {
		return nil, errors.New("incomplete owned path runtime")
	}
	if operation == nil {
		return nil, errors.New("missing core admission context")
	}
	query, cancel := context.WithTimeout(operation, 3*time.Second)
	defer cancel()
	identity, err := api.OwnedControl(query, command.PathControlRequest{Action: "identity"})
	decoded, decodeErr := hex.DecodeString(identity.CoreID)
	if err != nil || decodeErr != nil || len(decoded) != 16 || identity.State != "ready" {
		return nil, errors.New("core path identity unavailable")
	}
	r := &OwnedRuntime{ctx: ctx, api: api, coreID: identity.CoreID, allocation: make(chan struct{}, 1), limit: byteBudget, entries: map[string]*ownedRuntimeEntry{}, live: map[*ownedRuntimeEntry]struct{}{}, byTag: map[string]*ownedRuntimeEntry{}, selectors: map[string]*ownedSelector{}, changed: make(chan struct{}), admissionStopped: make(chan struct{}), coreChanged: make(chan struct{})}
	if _, err := rand.Read(r.client[:]); err != nil {
		return nil, errors.New("path controller identity unavailable")
	}
	r.resources = resources
	r.wgFamilies = make(map[string]*ownedRuntimeEntry)
	r.statefulLimit = 32 << 20
	if resources != nil {
		r.resourcesClosed = make(chan struct{})
		go r.releaseResourcesAfterCoreExit()
	}
	return r, nil
}

func (r *OwnedRuntime) CoreID() string { return r.coreID }

func (r *OwnedRuntime) AdmissionError() error {
	if err := r.ctx.Err(); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.blocked
}

// Withdrawal stops new work before forced core shutdown. Existing traffic and
// its cleanup remain tied to the separate, externally confirmed core lifetime.
func (r *OwnedRuntime) StopAdmission() { r.stopAdmission(ErrOwnedAdmissionStopped) }

func (r *OwnedRuntime) stopAdmission(reason error) {
	r.mu.Lock()
	if r.blocked != nil {
		r.mu.Unlock()
		return
	}
	r.blocked = reason
	close(r.admissionStopped)
	cancels := make([]context.CancelFunc, 0, len(r.live))
	for entry := range r.live {
		cancels = append(cancels, entry.cancel)
	}
	r.notify()
	r.mu.Unlock()
	for _, cancel := range cancels {
		cancel()
	}
}

func (r *OwnedRuntime) markCoreChanged() {
	r.stopAdmission(ErrOwnedCoreChanged)
	r.mu.Lock()
	r.blocked = ErrOwnedCoreChanged
	if !r.incarnationChanged {
		r.incarnationChanged = true
		close(r.coreChanged)
	}
	r.mu.Unlock()
}

func (r *OwnedRuntime) notify() { close(r.changed); r.changed = make(chan struct{}) }

func (r *OwnedRuntime) control(ctx context.Context, action, tag, requestID string) (command.PathControlResponse, error) {
	return r.call(ctx, command.PathControlRequest{Action: action, Tag: tag, RequestID: requestID})
}

func (r *OwnedRuntime) call(ctx context.Context, request command.PathControlRequest) (command.PathControlResponse, error) {
	request.CoreID = r.coreID
	result, err := r.api.OwnedControl(ctx, request)
	if err == nil && result.CoreID != r.coreID {
		r.markCoreChanged()
		return result, ErrOwnedCoreChanged
	}
	if status.Code(err) == codes.FailedPrecondition {
		query, cancel := context.WithTimeout(ctx, 3*time.Second)
		identity, identityErr := r.api.OwnedControl(query, command.PathControlRequest{Action: "identity"})
		cancel()
		if identityErr == nil && identity.CoreID != "" && identity.CoreID != r.coreID {
			r.markCoreChanged()
			return result, ErrOwnedCoreChanged
		}
	}
	return result, err
}

func (r *OwnedRuntime) Current(ctx context.Context, selector string) (string, error) {
	state, err := r.ObserveSelection(ctx, selector)
	return state.Tag, err
}

// Read the live overrides without consulting cached selection intentions.
func (r *OwnedRuntime) currentRoutingSelections(ctx context.Context, selectors []string) (map[string]string, error) {
	selected := make(map[string]string, len(selectors))
	for batch := range slices.Chunk(selectors, command.MaxPathSelectorBatch) {
		if len(batch) == 1 {
			tag, err := r.Current(ctx, batch[0])
			if err != nil {
				return nil, err
			}
			selected[batch[0]] = tag
			continue
		}
		query, cancel := context.WithTimeout(ctx, 3*time.Second)
		result, err := r.call(query, command.PathControlRequest{Action: "current-many", Selectors: batch})
		cancel()
		if err != nil {
			return nil, err
		}
		if result.State != "selected" || len(result.Selections) != len(batch) {
			return nil, errors.New("incomplete owned selector readback")
		}
		for i, observed := range result.Selections {
			if observed.Selector != batch[i] || observed.Revision == 0 || observed.Tag != "" && !observed.Installed {
				return nil, errors.New("owned selector readback invalid or handler missing")
			}
			selected[observed.Selector] = observed.Tag
		}
	}
	if len(selected) != len(selectors) {
		return nil, errors.New("repeated owned selector readback")
	}
	return selected, ctx.Err()
}

// ObserveSelection reports one core-authoritative publication revision. Empty
// overrides are valid, but a nonempty missing handler is a local invariant
// failure and must never become a successful health observation.
func (r *OwnedRuntime) ObserveSelection(ctx context.Context, selector string) (OwnedSelectionState, error) {
	query, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	result, err := r.call(query, command.PathControlRequest{Action: "current", Selector: selector})
	if err != nil {
		return OwnedSelectionState{}, err
	}
	if result.Selector != selector || result.State != "selected" || result.Revision == 0 || result.Tag != "" && !result.Installed {
		return OwnedSelectionState{}, errors.New("owned selector readback invalid or handler missing")
	}
	return OwnedSelectionState{CoreID: result.CoreID, Tag: result.Tag, Revision: result.Revision}, nil
}

func (r *OwnedRuntime) shortControl(ctx context.Context, action, tag, requestID string) (command.PathControlResponse, error) {
	query, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	return r.control(query, action, tag, requestID)
}

// allocate serializes only the small reservation RPC so this controller's
// sequence cannot arrive out of order. No registry lock spans network I/O;
// installation, status, retirement and other cores remain independent.
func (r *OwnedRuntime) allocate(ctx context.Context, entry *ownedRuntimeEntry) (command.PathControlResponse, error) {
	select {
	case r.allocation <- struct{}{}:
	case <-ctx.Done():
		return command.PathControlResponse{}, ctx.Err()
	case <-r.ctx.Done():
		return command.PathControlResponse{}, r.ctx.Err()
	case <-r.admissionStopped:
		return command.PathControlResponse{}, ErrOwnedAdmissionStopped
	}
	defer func() { <-r.allocation }()
	r.mu.Lock()
	blocked := r.blocked
	r.mu.Unlock()
	if blocked != nil {
		return command.PathControlResponse{}, blocked
	}
	r.sequence++
	if r.sequence == 0 {
		return command.PathControlResponse{}, errors.New("path allocation sequence exhausted")
	}
	var id [16]byte
	copy(id[:8], r.client[:])
	binary.BigEndian.PutUint64(id[8:], r.sequence)
	r.mu.Lock()
	entry.requestID = hex.EncodeToString(id[:])
	requestID := entry.requestID
	r.mu.Unlock()
	return r.shortControl(ctx, "reserve", "", requestID)
}

func releaseOwned(leases []*OwnedLease) {
	for _, lease := range leases {
		lease.Release()
	}
}

// Acquire validates and stages the entire immutable path before exposing its
// root. Each edge owns a lease on its parent; a shared parent keeps its own
// ancestors until its own producer and transport drain, not just its leaf's.
func (r *OwnedRuntime) Acquire(ctx context.Context, definition json.RawMessage) (*OwnedLease, error) {
	return r.AcquireFor(ctx, "default", definition)
}

// Independent probe lanes pass their own namespace; only their immutable
// parents are shared with active traffic, never the measured root handler.
func (r *OwnedRuntime) AcquireFor(ctx context.Context, namespace string, definition json.RawMessage) (*OwnedLease, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := r.AdmissionError(); err != nil {
		return nil, err
	}
	if namespace == "" || len(namespace) > 160 {
		return nil, errors.New("invalid path owner namespace")
	}
	root, parents, err := DecodePath(definition)
	if err != nil {
		return nil, err
	}
	prepared := make(map[string]*OwnedLease, len(parents))
	var temporary []*OwnedLease
	defer func() { releaseOwned(temporary) }()
	stage := func(out map[string]any, scope string, dns dnsroute.InterfaceDNS) (*OwnedLease, error) {
		delete(out, systemVPNIndexField)
		delete(out, systemVPNNetworkField)
		var dependencies []*OwnedLease
		refs := map[string]string{}
		for _, ref := range pathReferences(out) {
			if _, seen := refs[ref]; seen {
				continue
			}
			parent := prepared[ref]
			if parent == nil {
				releaseOwned(dependencies)
				return nil, errors.New("path dependency not prepared")
			}
			lease, err := r.retain(parent.entry)
			if err != nil {
				releaseOwned(dependencies)
				return nil, err
			}
			dependencies = append(dependencies, lease)
			refs[ref] = lease.Tag
		}
		rewritePathReferences(out, refs)
		body, err := json.Marshal(out)
		if err != nil {
			releaseOwned(dependencies)
			return nil, errors.New("invalid prepared path")
		}
		return r.acquireNodeWithDNS(ctx, body, dependencies, scope, dns)
	}
	for _, parent := range parents {
		out, _, err := canonicalPathOutbound(parent.Definition)
		if err != nil {
			return nil, err
		}
		lease, err := stage(out, "", dnsroute.InterfaceDNS{})
		if err != nil {
			return nil, err
		}
		prepared[parent.Tag] = lease
		temporary = append(temporary, lease)
	}
	if root["protocol"] == "wireguard" {
		carrier, err := stage(root, "", dnsroute.InterfaceDNS{})
		if err != nil {
			return nil, err
		}
		temporary = append(temporary, carrier)
		body, err := json.Marshal(ownedWGWrapper(carrier.Tag))
		if err != nil {
			return nil, err
		}
		dependency, err := r.retain(carrier.entry)
		if err != nil {
			return nil, err
		}
		return r.acquireNode(ctx, body, []*OwnedLease{dependency}, "root:"+namespace)
	}
	var dns dnsroute.InterfaceDNS
	if len(parents) == 0 {
		dns = explicitSystemVPNDNS(root)
	}
	return stage(root, "root:"+namespace, dns)
}

func explicitSystemVPNDNS(out map[string]any) dnsroute.InterfaceDNS {
	var dns dnsroute.InterfaceDNS
	if out["protocol"] != "freedom" {
		return dns
	}
	device, _ := objectMap(objectMap(out["streamSettings"])["sockopt"])["interface"].(string)
	servers, _ := objectMap(out["settings"])["interfaceDns"].([]any)
	index, present := out[systemVPNIndexField].(json.Number)
	if !present || device == "" || len(servers) == 0 || len(servers) > len(dns.Servers) || len(pathReferences(out)) != 0 {
		return dns
	}
	for i, entry := range servers {
		value, _ := entry.(string)
		ip, err := netip.ParseAddr(value)
		if err != nil || ip.Zone() != "" && ip.Zone() != device {
			// The inherited XRoute resolver uses a marker, not an address.
			return dnsroute.InterfaceDNS{}
		}
		dns.Servers[i] = ip
	}
	if value, err := index.Int64(); err == nil && value > 0 && value <= 1<<31-1 {
		dns.Index = int(value)
		dns.Network, _ = out[systemVPNNetworkField].(string)
		dns.Device = device
	}
	return dns
}

func rewritePathReferences(out any, refs map[string]string) {
	switch value := out.(type) {
	case map[string]any:
		for key, item := range value {
			if key == "sockopt" {
				if socket, ok := item.(map[string]any); ok {
					if ref, ok := socket["dialerProxy"].(string); ok {
						if physical, known := refs[ref]; known {
							socket["dialerProxy"] = physical
						}
					}
				}
			}
			if key == "proxySettings" {
				if proxy, ok := item.(map[string]any); ok {
					if ref, ok := proxy["tag"].(string); ok {
						if physical, known := refs[ref]; known {
							proxy["tag"] = physical
						}
					}
				}
			}
			rewritePathReferences(item, refs)
		}
	case []any:
		for _, item := range value {
			rewritePathReferences(item, refs)
		}
	}
}

func (r *OwnedRuntime) retain(entry *ownedRuntimeEntry) (*OwnedLease, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.retainLocked(entry)
}

func (r *OwnedRuntime) retainLocked(entry *ownedRuntimeEntry) (*OwnedLease, error) {
	select {
	case <-entry.ready:
	default:
		return nil, errors.New("path admission is not complete")
	}
	if r.ctx.Err() != nil || entry.retiring || entry.finishing || entry.err != nil {
		return nil, errors.New("path no longer accepts owners")
	}
	if r.blocked != nil {
		return nil, r.blocked
	}
	entry.refs++
	r.touchWGEntryLocked(entry)
	return &OwnedLease{Tag: entry.tag, runtime: r, entry: entry}, nil
}

// Pin holds the exact physical path across a planned publication. The caller
// must also dial that tag; pinning a mutable selector is not DNS isolation.
func (r *OwnedRuntime) Pin(tag string) (*OwnedLease, error) {
	r.mu.Lock()
	entry := r.byTag[tag]
	r.mu.Unlock()
	if entry == nil {
		return nil, errors.New("owned path unavailable")
	}
	return r.retain(entry)
}

// PinDNSPath performs only a local retain. It is safe under dnsroute's lock;
// the pin's Release schedules any core retirement asynchronously. Its lifetime
// is the actual captured core, independent of one apply/admission operation.
func (r *OwnedRuntime) PinDNSPath(tag string) (*dnsroute.PinnedPath, error) {
	lease, err := r.Pin(tag)
	if err != nil {
		return nil, err
	}
	return dnsroute.NewPinnedPathWithInterfaceDNS(r.coreID, lease.Tag, r.ctx, lease.Release, lease.entry.interfaceDNS)
}

func (r *OwnedRuntime) acquireNode(ctx context.Context, body json.RawMessage, parents []*OwnedLease, namespace string) (*OwnedLease, error) {
	return r.acquireNodeWithDNS(ctx, body, parents, namespace, dnsroute.InterfaceDNS{})
}

func (r *OwnedRuntime) acquireNodeWithDNS(ctx context.Context, body json.RawMessage, parents []*OwnedLease, namespace string, dns dnsroute.InterfaceDNS) (*OwnedLease, error) {
	if err := ctx.Err(); err != nil {
		releaseOwned(parents)
		return nil, err
	}
	body, families, err := normalizeOwnedWGBody(body)
	if err != nil {
		releaseOwned(parents)
		return nil, err
	}
	identity := sha256.New()
	identity.Write([]byte(namespace))
	identity.Write([]byte{0})
	identity.Write(body)
	if dns.Servers[0].IsValid() {
		var index [8]byte
		binary.BigEndian.PutUint64(index[:], uint64(dns.Index))
		identity.Write(index[:])
	}
	var keyBytes [32]byte
	copy(keyBytes[:], identity.Sum(nil))
	key := hex.EncodeToString(keyBytes[:])
retry:
	r.mu.Lock()
	if err := ctx.Err(); err != nil {
		r.mu.Unlock()
		releaseOwned(parents)
		return nil, err
	}
	if r.ctx.Err() != nil {
		r.mu.Unlock()
		releaseOwned(parents)
		return nil, r.ctx.Err()
	}
	if r.blocked != nil {
		err := r.blocked
		r.mu.Unlock()
		releaseOwned(parents)
		return nil, err
	}
	entry := r.entries[key]
	// A retiring incarnation cannot be reused, but must not prevent returning
	// to the same server while its previous long sessions finish. All old
	// incarnations remain in live/byTag and charged until their actual drain.
	if entry != nil && (entry.retiring || entry.err != nil) {
		entry = nil
	}
	if entry != nil {
		entry.refs++
		r.touchWGEntryLocked(entry)
		r.mu.Unlock()
		releaseOwned(parents)
	} else {
		if len(families) != 0 {
			victim, err := r.wgAdmissionLocked(families)
			if err != nil {
				r.mu.Unlock()
				releaseOwned(parents)
				return nil, err
			}
			if victim != nil {
				start := r.retireWGAnchorLocked(victim)
				r.mu.Unlock()
				if start {
					victim.cancel()
					go r.cleanup(victim)
				}
				select {
				case <-victim.done:
					goto retry
				case <-ctx.Done():
					releaseOwned(parents)
					return nil, ctx.Err()
				case <-r.ctx.Done():
					releaseOwned(parents)
					return nil, r.ctx.Err()
				case <-r.admissionStopped:
					releaseOwned(parents)
					return nil, ErrOwnedAdmissionStopped
				}
			}
		}
		charge := int64(len(body)) + 4096
		if charge > r.limit-r.used {
			r.mu.Unlock()
			releaseOwned(parents)
			return nil, errors.New("path controller resource budget exhausted")
		}
		build, cancel := context.WithCancel(r.ctx)
		entry = &ownedRuntimeEntry{key: key, refs: 1, ready: make(chan struct{}), done: make(chan struct{}), parents: parents, charge: charge, cancel: cancel, interfaceDNS: dns}
		if len(families) != 0 {
			entry.anchor, entry.wgFamilies, entry.statefulCharge = true, families, ownedWGDeviceReservation
			r.touchWGEntryLocked(entry)
			entry.refs++
			r.statefulUsed += entry.statefulCharge
			for _, family := range families {
				r.wgFamilies[family] = entry
			}
			if r.resourcesClosed == nil {
				r.resourcesClosed = make(chan struct{})
				go r.releaseResourcesAfterCoreExit()
			}
		}
		r.entries[key] = entry
		r.live[entry] = struct{}{}
		r.used += charge
		r.notify()
		r.mu.Unlock()
		go r.install(build, entry, body)
	}
	lease := &OwnedLease{runtime: r, entry: entry}
	select {
	case <-entry.ready:
		r.mu.Lock()
		err, tag := entry.err, entry.tag
		r.mu.Unlock()
		if err != nil {
			lease.Release()
			return nil, err
		}
		lease.Tag = tag
		return lease, nil
	case <-ctx.Done():
		lease.Release()
		return nil, ctx.Err()
	case <-r.ctx.Done():
		lease.Release()
		return nil, r.ctx.Err()
	case <-r.admissionStopped:
		lease.Release()
		return nil, ErrOwnedAdmissionStopped
	}
}

func (r *OwnedRuntime) install(ctx context.Context, entry *ownedRuntimeEntry, body json.RawMessage) {
	reserved, err := r.allocate(ctx, entry)
	if err == nil {
		r.mu.Lock()
		entry.tag = reserved.Tag
		r.byTag[entry.tag] = entry
		r.mu.Unlock()
		prepared, prepareErr := r.prepareResources(ctx, entry, body)
		var installed command.PathControlResponse
		installErr := prepareErr
		if installErr == nil {
			query, cancel := context.WithTimeout(ctx, 3*time.Second)
			installed, installErr = r.api.OwnedInstall(query, reserved.Tag, prepared)
			cancel()
		}
		if installErr == nil && installed.CoreID != r.coreID {
			r.markCoreChanged()
		}
		if installErr == nil && (installed.CoreID != r.coreID || installed.Tag != reserved.Tag || !installed.Installed || installed.State != "installed") {
			installErr = errors.New("path installation not confirmed")
		}
		if installErr != nil && prepareErr == nil {
			// A lost response does not imply rollback. Read the immutable ticket,
			// keeping parents alive while an admission is still uncertain.
			actual, readErr := r.shortControl(r.ctx, "status", reserved.Tag, "")
			if readErr == nil && actual.Installed && actual.State == "installed" {
				installErr = nil
			}
		}
		err = installErr
	}
	if err != nil {
		err = errors.New("path installation not confirmed; previous route retained")
	}
	r.mu.Lock()
	entry.err = err
	close(entry.ready)
	startCleanup := false
	if err != nil && entry.anchor {
		entry.anchor = false
		entry.refs--
		startCleanup = entry.refs == 0 && !entry.retiring
		if startCleanup {
			entry.retiring = true
		}
	}
	r.notify()
	r.mu.Unlock()
	if startCleanup {
		entry.cancel()
		go r.cleanup(entry)
	}
}

func (r *OwnedRuntime) prepareResources(ctx context.Context, entry *ownedRuntimeEntry, body json.RawMessage) (json.RawMessage, error) {
	if r.resources == nil && !bytes.Contains(body, []byte(sip003.Metadata)) {
		return body, nil
	}
	out, decodeErr := outbounddefinition.Decode(body)
	if decodeErr != nil || out == nil {
		return nil, errors.New("invalid resource definition")
	}
	_, usesHelper, err := sip003.DescribeOutbound(out)
	if err != nil {
		return nil, err
	}
	if r.resources == nil {
		if usesHelper {
			return nil, errors.New("Shadowsocks plugin supervisor unavailable")
		}
		return body, nil
	}
	out["tag"] = entry.tag
	protocol := out["protocol"]
	release, err := r.resources(ctx, out)
	r.mu.Lock()
	entry.releaseResources = release
	r.mu.Unlock()
	if err != nil {
		return nil, errors.New("owned helper preparation failed")
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if out["protocol"] != protocol {
		return nil, errors.New("owned helper cannot change outbound protocol")
	}
	if usesHelper && (release == nil || !sip003.PreparedEndpoint(out)) {
		return nil, errors.New("Shadowsocks plugin loopback endpoint was not prepared")
	}
	out["tag"] = entry.tag
	prepared, err := json.Marshal(out)
	if err != nil {
		return nil, err
	}
	original, _, err := canonicalPathOutbound(body)
	if err != nil {
		return nil, err
	}
	updated, _, err := canonicalPathOutbound(prepared)
	if err != nil {
		return nil, err
	}
	if !maps.Equal(pathReferenceEdges(original), pathReferenceEdges(updated)) {
		return nil, errors.New("owned helper changed reserved path dependencies")
	}
	if entry.statefulCharge != 0 {
		normalized, _, err := normalizeOwnedWGBody(prepared)
		if err != nil || !bytes.Equal(normalized, body) {
			return nil, errors.New("owned helper changed reserved WireGuard carrier")
		}
	} else {
		before, err := ownedHelperInvariant(original, usesHelper)
		if err != nil {
			return nil, err
		}
		after, err := ownedHelperInvariant(updated, usesHelper)
		if err != nil || !bytes.Equal(before, after) {
			return nil, errors.New("owned helper changed reserved transport or credentials")
		}
	}
	return prepared, nil
}

func ownedHelperInvariant(out map[string]any, usesHelper bool) ([]byte, error) {
	stable := maps.Clone(out)
	delete(stable, "tag")
	if usesHelper {
		delete(stable, sip003.Metadata)
		if settings, ok := stable["settings"].(map[string]any); ok {
			settings = maps.Clone(settings)
			delete(settings, "address")
			delete(settings, "port")
			stable["settings"] = settings
		}
	}
	return json.Marshal(stable)
}

// API replacement is not proof that the old process stopped. Only the actual
// core lifetime permits unwinding helpers without a terminal drain receipt.
func (r *OwnedRuntime) releaseResourcesAfterCoreExit() {
	<-r.ctx.Done()
	r.StopAdmission()
	r.mu.Lock()
	entries := make([]*ownedRuntimeEntry, 0, len(r.live))
	for entry := range r.live {
		entries = append(entries, entry)
	}
	r.mu.Unlock()
	for _, entry := range entries {
		entry.cancel()
		<-entry.ready
		r.complete(entry)
		<-entry.done
	}
	close(r.resourcesClosed)
}

func (r *OwnedRuntime) WaitResourceRelease(ctx context.Context) error {
	r.mu.Lock()
	closed := r.resourcesClosed
	r.mu.Unlock()
	if closed == nil {
		return nil
	}
	select {
	case <-closed:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (l *OwnedLease) Release() {
	if l == nil {
		return
	}
	l.once.Do(func() {
		r, entry := l.runtime, l.entry
		r.mu.Lock()
		l.released = true
		if entry.refs <= 0 {
			r.mu.Unlock()
			panic("owned path lease underflow")
		}
		entry.refs--
		start := entry.refs == 0 && !entry.retiring
		if start {
			entry.retiring = true
		}
		r.notify()
		r.mu.Unlock()
		if start {
			entry.cancel()
			go r.cleanup(entry)
		}
	})
}

func (l *OwnedLease) WaitReleased(ctx context.Context) error {
	select {
	case <-l.entry.done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-l.runtime.ctx.Done():
		return l.runtime.ctx.Err()
	case <-l.runtime.coreChanged:
		return ErrOwnedCoreChanged
	}
}

func (r *OwnedRuntime) cleanup(entry *ownedRuntimeEntry) {
	select {
	case <-entry.ready:
	case <-r.ctx.Done():
		return
	case <-r.coreChanged:
		return
	}
	drainSeen := false
	delay := 100 * time.Millisecond
	for r.ctx.Err() == nil {
		select {
		case <-r.coreChanged:
			return
		default:
		}
		r.mu.Lock()
		tag, requestID := entry.tag, entry.requestID
		r.mu.Unlock()
		var err error
		if requestID == "" {
			r.complete(entry)
			return
		} // No Reserve RPC could run.
		if tag == "" {
			var reservation command.PathControlResponse
			reservation, err = r.shortControl(r.ctx, "reserve", "", requestID)
			if status.Code(err) == codes.AlreadyExists {
				// In this same core incarnation, a consumed sequence with no live
				// reservation cannot own an installed handler. Never allocate a new ID.
				r.complete(entry)
				return
			}
			if err == nil {
				tag = reservation.Tag
				r.mu.Lock()
				entry.tag = tag
				r.byTag[tag] = entry
				r.mu.Unlock()
			}
		}
		if err == nil && !drainSeen {
			_, err = r.shortControl(r.ctx, "retire", tag, "")
			if err == nil {
				var terminal command.PathControlResponse
				terminal, err = r.control(r.ctx, "wait", tag, "")
				if err == nil && !terminal.Drained {
					err = errors.New("path retirement incomplete")
				}
				drainSeen = err == nil
			}
		}
		if err == nil && drainSeen {
			_, err = r.shortControl(r.ctx, "ack", tag, "")
			if status.Code(err) == codes.NotFound {
				// A lost terminal ACK is safe to confirm only after known drain
				// and only while the exact original core incarnation still answers.
				query, cancel := context.WithTimeout(r.ctx, 3*time.Second)
				identity, identityErr := r.api.OwnedControl(query, command.PathControlRequest{Action: "identity"})
				cancel()
				if identityErr == nil && identity.CoreID == r.coreID {
					err = nil
				} else if identityErr == nil && identity.CoreID != "" {
					r.markCoreChanged()
					err = ErrOwnedCoreChanged
				}
			}
			if err == nil {
				r.complete(entry)
				return
			}
		}
		// Retry unavailable control operations, not active-flow lifetimes. A
		// healthy wait RPC above completes from an event, without status polling.
		timer := time.NewTimer(delay)
		select {
		case <-timer.C:
		case <-r.ctx.Done():
			timer.Stop()
			return
		case <-r.coreChanged:
			timer.Stop()
			return
		}
		delay = min(delay*2, 5*time.Second)
	}
}

func (r *OwnedRuntime) complete(entry *ownedRuntimeEntry) {
	r.mu.Lock()
	_, known := r.live[entry]
	if !known || entry.finishing {
		r.mu.Unlock()
		return
	}
	entry.finishing = true
	if r.entries[entry.key] == entry {
		delete(r.entries, entry.key)
	}
	if r.byTag[entry.tag] == entry {
		delete(r.byTag, entry.tag)
	}
	parents := entry.parents
	entry.parents = nil
	release := entry.releaseResources
	entry.releaseResources = nil
	r.mu.Unlock()
	if release != nil {
		release()
	}
	releaseOwned(parents)
	r.mu.Lock()
	delete(r.live, entry)
	r.used -= entry.charge
	r.statefulUsed -= entry.statefulCharge
	for _, family := range entry.wgFamilies {
		if r.wgFamilies[family] == entry {
			delete(r.wgFamilies, family)
		}
	}
	close(entry.done)
	r.notify()
	r.mu.Unlock()
}

func (r *OwnedRuntime) WaitIdle(ctx context.Context) error {
	for {
		r.mu.Lock()
		var retire []*ownedRuntimeEntry
		for entry := range r.live {
			if r.retireWGAnchorLocked(entry) {
				retire = append(retire, entry)
			}
		}
		idle, changed := len(r.live) == 0, r.changed
		if idle {
			for _, selector := range r.selectors {
				if selector.pending != nil {
					idle = false
					break
				}
			}
		}
		r.mu.Unlock()
		for _, entry := range retire {
			entry.cancel()
			go r.cleanup(entry)
		}
		if idle {
			return nil
		}
		select {
		case <-changed:
		case <-ctx.Done():
			return ctx.Err()
		case <-r.ctx.Done():
			return r.ctx.Err()
		case <-r.coreChanged:
			return ErrOwnedCoreChanged
		}
	}
}
