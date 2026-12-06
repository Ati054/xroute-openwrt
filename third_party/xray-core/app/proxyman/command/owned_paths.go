package command

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"runtime/debug"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/outbound"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
)

// A ticket never reuses its physical tag, even after a failed or lost RPC.
// Retired tickets keep their reservation until producers, sessions and dialers
// have actually drained. Removing a tag from inventory is not that proof.
type ownedPath struct {
	mu                         sync.Mutex
	requestID, tag             string
	ctx                        context.Context
	cancel                     context.CancelFunc
	retired                    atomic.Bool
	attempted, busy, installed bool
	digest                     [32]byte
	handler                    outbound.Handler
	charge                     int64
	finished                   chan struct{}
}

type ownedPaths struct {
	publication        sync.Mutex
	bindings           map[string]string
	mu                 sync.Mutex
	core               *core.Instance
	coreID             string
	next               uint64
	closed             bool
	limit, used        int64
	byTag              map[string]*ownedPath
	byRequest          map[string]*ownedPath
	clientSequences    map[string]uint64
	selectionSequences map[string]uint64
	selectionReceipts  map[string]selectionReceipt // same charged keys as selectionSequences
	encoder            chan struct{}
}

func newOwnedPaths(instance *core.Instance) (*ownedPaths, error) {
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, err
	}
	// This is an admission reservation, not a claim to measure handler RSS.
	// It scales with the core's memory budget, with bounded control metadata.
	budget := debug.SetMemoryLimit(-1) / 8
	if budget > 8<<20 {
		budget = 8 << 20
	}
	if budget < 32<<10 {
		budget = 32 << 10
	}
	return &ownedPaths{core: instance, coreID: hex.EncodeToString(nonce[:]), limit: budget, byTag: map[string]*ownedPath{}, byRequest: map[string]*ownedPath{}, clientSequences: map[string]uint64{}, selectionSequences: map[string]uint64{}, encoder: make(chan struct{}, 1), bindings: map[string]string{}}, nil
}

func (*ownedPaths) Type() any              { return outbound.OwnedPathScopeType() }
func (r *ownedPaths) CoreIdentity() string { return r.coreID }
func (*ownedPaths) Start() error           { return nil }
func (r *ownedPaths) Close() error {
	r.publication.Lock()
	r.mu.Lock()
	r.closed = true
	entries := make([]*ownedPath, 0, len(r.byTag))
	for _, entry := range r.byTag {
		entries = append(entries, entry)
	}
	r.mu.Unlock()
	r.publication.Unlock()
	for _, entry := range entries {
		entry.retired.Store(true)
		entry.cancel()
	}
	return nil
}

func (r *ownedPaths) entry(tag string) (*ownedPath, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return nil, status.Error(codes.Unavailable, "owned paths closed")
	}
	entry := r.byTag[tag]
	if entry == nil {
		return nil, status.Error(codes.NotFound, "unknown path ticket")
	}
	return entry, nil
}

func (r *ownedPaths) describe(entry *ownedPath) PathControlResponse {
	entry.mu.Lock()
	defer entry.mu.Unlock()
	state := "reserved"
	if entry.busy {
		state = "preparing"
	} else if entry.attempted {
		state = "failed"
	}
	installed := entry.installed && r.manager().GetHandler(entry.tag) == entry.handler
	if installed {
		state = "installed"
	}
	drained := false
	if entry.retired.Load() {
		state = "retiring"
		if !entry.busy && !installed {
			if entry.handler == nil {
				drained = true
			} else if h, ok := entry.handler.(outbound.RetainableHandler); ok {
				select {
				case <-h.Drained():
					drained = true
				default:
				}
			}
		}
		if drained {
			state = "drained"
		}
	}
	return PathControlResponse{CoreID: r.coreID, Tag: entry.tag, State: state, Installed: installed, Drained: drained}
}

func (r *ownedPaths) manager() outbound.Manager {
	return r.core.GetFeature(outbound.ManagerType()).(outbound.Manager)
}

func (r *ownedPaths) reserve(requestID string) (*ownedPath, error) {
	decoded, err := hex.DecodeString(requestID)
	if err != nil || len(decoded) != 16 || hex.EncodeToString(decoded) != requestID {
		return nil, status.Error(codes.InvalidArgument, "invalid reservation identity")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return nil, status.Error(codes.Unavailable, "owned paths closed")
	}
	if existing := r.byRequest[requestID]; existing != nil {
		return existing, nil
	}
	// First eight bytes identify a controller; the final eight are its
	// monotonic allocation sequence. A tiny per-controller high-water mark
	// rejects delayed Reserve retries after ACK without permanent tombstones
	// for every old handler. Different controllers have independent sequences.
	client, sequence := requestID[:16], binary.BigEndian.Uint64(decoded[8:])
	previous, known := r.clientSequences[client]
	if known && sequence <= previous {
		return nil, status.Error(codes.AlreadyExists, "reservation identity already consumed")
	}
	clientCharge := int64(0)
	if !known {
		clientCharge = 1024
	}
	const charge = 16 << 10
	if r.used+charge+clientCharge > r.limit {
		return nil, status.Error(codes.ResourceExhausted, "path resource reservations exhausted")
	}
	r.next++
	if r.next == 0 {
		return nil, status.Error(codes.ResourceExhausted, "path identity space exhausted")
	}
	ctx, cancel := context.WithCancel(context.Background())
	entry := &ownedPath{requestID: requestID, tag: fmt.Sprintf("xroute-owned-%s-%016x", r.coreID, r.next), ctx: ctx, cancel: cancel, charge: charge}
	r.byRequest[requestID], r.byTag[entry.tag] = entry, entry
	r.clientSequences[client] = sequence
	r.used += charge + clientCharge
	return entry, nil
}

func (r *ownedPaths) remove(ctx context.Context, entry *ownedPath) error {
	entry.mu.Lock()
	handler := entry.handler
	entry.mu.Unlock()
	if handler == nil {
		return nil
	}
	manager, ok := r.manager().(interface {
		RemoveHandlerExact(context.Context, string, outbound.Handler) error
	})
	if !ok {
		return status.Error(codes.FailedPrecondition, "identity-safe retirement unavailable")
	}
	if err := manager.RemoveHandlerExact(ctx, entry.tag, handler); err != nil {
		return status.Error(codes.Aborted, "path retirement not confirmed")
	}
	return nil
}

func (r *ownedPaths) Control(ctx context.Context, envelope *anypb.Any) (*anypb.Any, error) {
	if err := ctx.Err(); err != nil {
		return nil, status.FromContextError(err).Err()
	}
	if envelope == nil || envelope.TypeUrl != ownedPathsEnvelope || len(envelope.Value) > 4096 {
		return nil, status.Error(codes.InvalidArgument, "invalid path control envelope")
	}
	var request PathControlRequest
	decoder := json.NewDecoder(bytes.NewReader(envelope.Value))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&request) != nil || decoder.Decode(new(any)) != io.EOF {
		return nil, status.Error(codes.InvalidArgument, "invalid path control request")
	}
	if request.Action == "identity" {
		r.mu.Lock()
		closed := r.closed
		r.mu.Unlock()
		if closed {
			return nil, status.Error(codes.Unavailable, "owned paths closed")
		}
		return pathReply(PathControlResponse{CoreID: r.coreID, State: "ready"})
	}
	if request.CoreID != "" && request.CoreID != r.coreID {
		return nil, status.Error(codes.FailedPrecondition, "core incarnation changed")
	}
	if request.Action == "select" || request.Action == "select-fence" || request.Action == "current" || request.Action == "current-many" {
		return r.selection(ctx, request)
	}
	var entry *ownedPath
	var err error
	if request.Action == "reserve" {
		entry, err = r.reserve(request.RequestID)
	} else {
		entry, err = r.entry(request.Tag)
	}
	if err != nil {
		return nil, err
	}
	switch request.Action {
	case "reserve", "status":
	case "retire":
		r.publication.Lock()
		defer r.publication.Unlock()
		if r.isSelected(entry.tag) {
			return nil, status.Error(codes.FailedPrecondition, "path still selected")
		}
		// Cancel before waiting for construction/admission or manager locks.
		entry.retired.Store(true)
		entry.cancel()
		if err := r.remove(ctx, entry); err != nil {
			return nil, err
		}
	case "wait":
		if !entry.retired.Load() {
			return nil, status.Error(codes.FailedPrecondition, "path not retired")
		}
		if err := r.wait(ctx, entry); err != nil {
			return nil, err
		}
	case "ack":
		if !r.describe(entry).Drained {
			return nil, status.Error(codes.FailedPrecondition, "path not drained")
		}
		r.mu.Lock()
		if r.byTag[entry.tag] == entry {
			delete(r.byTag, entry.tag)
			delete(r.byRequest, entry.requestID)
			r.used -= entry.charge
		}
		r.mu.Unlock()
	default:
		return nil, status.Error(codes.InvalidArgument, "unknown path control action")
	}
	return pathReply(r.describe(entry))
}

// Waiting is driven by construction completion and the actual handler drain.
// The caller deadline bounds the observation RPC, never the old client flow.
func (r *ownedPaths) wait(ctx context.Context, entry *ownedPath) error {
	for {
		entry.mu.Lock()
		busy, finished, handler := entry.busy, entry.finished, entry.handler
		entry.mu.Unlock()
		if busy {
			select {
			case <-finished:
				continue
			case <-ctx.Done():
				return status.FromContextError(ctx.Err()).Err()
			}
		}
		if handler == nil {
			return nil
		}
		observed, ok := handler.(outbound.RetainableHandler)
		if !ok {
			return status.Error(codes.FailedPrecondition, "path lifetime observation unavailable")
		}
		select {
		case <-observed.Drained():
			return nil
		case <-ctx.Done():
			return status.FromContextError(ctx.Err()).Err()
		}
	}
}

func pathReply(result PathControlResponse) (*anypb.Any, error) {
	body, err := json.Marshal(result)
	if err != nil {
		return nil, err
	}
	return &anypb.Any{TypeUrl: ownedPathsEnvelope, Value: body}, nil
}

// Done is driven by either cancellation; Err also checks ticket cancellation
// synchronously, so admission cannot slip past an AfterFunc scheduling delay.
type pathAdmissionContext struct {
	context.Context
	ticket context.Context
}

func (c pathAdmissionContext) Err() error {
	if err := c.ticket.Err(); err != nil {
		return err
	}
	return c.Context.Err()
}

func (r *ownedPaths) Install(ctx context.Context, request *AddOutboundRequest) (*anypb.Any, error) {
	if request == nil || request.Outbound == nil {
		return nil, status.Error(codes.InvalidArgument, "path outbound required")
	}
	if err := ctx.Err(); err != nil {
		return nil, status.FromContextError(err).Err()
	}
	entry, err := r.entry(request.Outbound.Tag)
	if err != nil {
		return nil, err
	}
	size := proto.Size(request.Outbound)
	if size > 8<<20 {
		return nil, status.Error(codes.InvalidArgument, "invalid path outbound size")
	}
	entry.mu.Lock()
	if entry.retired.Load() {
		entry.mu.Unlock()
		return nil, status.Error(codes.FailedPrecondition, "path ticket retired")
	}
	if entry.busy {
		entry.mu.Unlock()
		return nil, status.Error(codes.Aborted, "path admission in progress")
	}
	first := !entry.attempted
	if first {
		additional := int64(size) * 2
		r.mu.Lock()
		if r.closed || r.used+additional > r.limit {
			r.mu.Unlock()
			entry.mu.Unlock()
			return nil, status.Error(codes.ResourceExhausted, "path resource reservations exhausted")
		}
		r.used += additional
		entry.charge += additional
		r.mu.Unlock()
		entry.attempted = true
	}
	entry.busy = true
	finished := make(chan struct{})
	entry.finished = finished
	entry.mu.Unlock()
	var finishOnce sync.Once
	finish := func() {
		finishOnce.Do(func() {
			entry.mu.Lock()
			if entry.finished == finished {
				entry.busy = false
			}
			close(finished)
			entry.mu.Unlock()
		})
	}
	defer finish()
	// Reserve before serializing. Busy rejects duplicate work before encoding,
	// and one bounded encoder prevents parallel large temporary byte slices.
	select {
	case r.encoder <- struct{}{}:
	case <-ctx.Done():
		return nil, status.FromContextError(ctx.Err()).Err()
	case <-entry.ctx.Done():
		return nil, status.Error(codes.Aborted, "path ticket retired")
	}
	encoded, err := proto.MarshalOptions{Deterministic: true}.Marshal(request.Outbound)
	digest := sha256.Sum256(encoded)
	<-r.encoder
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, "path serialization failed")
	}
	entry.mu.Lock()
	if first {
		entry.digest = digest
	}
	same, installedBefore := entry.digest == digest, entry.installed
	entry.mu.Unlock()
	if !first {
		if !same {
			return nil, status.Error(codes.AlreadyExists, "path ticket definition changed")
		}
		if !installedBefore {
			return nil, status.Error(codes.FailedPrecondition, "failed path ticket requires retirement")
		}
		return pathReply(r.describe(entry))
	}
	if entry.ctx.Err() != nil {
		return nil, status.Error(codes.Aborted, "path ticket retired")
	}
	if ctx.Err() != nil {
		return nil, status.FromContextError(ctx.Err()).Err()
	}
	raw, err := core.CreateObject(r.core, request.Outbound)
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, "path handler construction failed")
	}
	handler, ok := raw.(outbound.Handler)
	if !ok {
		common.Close(raw)
		return nil, status.Error(codes.Internal, "invalid path handler")
	}
	entry.mu.Lock()
	entry.handler = handler
	entry.mu.Unlock()
	admission, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(entry.ctx, cancel)
	defer stop()
	err = r.manager().AddHandler(pathAdmissionContext{Context: admission, ticket: entry.ctx}, handler)
	installed := err == nil || r.manager().GetHandler(entry.tag) == handler
	if admission, ok := handler.(interface{ WasAdmitted() bool }); ok {
		installed = admission.WasAdmitted()
	}
	entry.mu.Lock()
	entry.installed = installed
	entry.mu.Unlock()
	if !installed {
		common.Close(handler)
	}
	if installed && entry.retired.Load() {
		cleanup, stop := context.WithTimeout(context.Background(), 3*time.Second)
		_ = r.remove(cleanup, entry)
		stop()
	}
	if err != nil {
		return nil, status.Error(codes.Aborted, "path admission not confirmed; read ticket status")
	}
	finish()
	return pathReply(r.describe(entry))
}
