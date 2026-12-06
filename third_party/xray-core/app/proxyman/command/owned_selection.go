package command

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"strings"

	"github.com/xtls/xray-core/features/routing"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/anypb"
)

const ownedTagPrefix = "xroute-owned-"

type selectionReceipt struct {
	id, tag  string
	revision uint64
}

type versionedSelectionReader interface {
	GetOverrideTargetVersion(string) (string, uint64, error)
}

func (r *ownedPaths) selectionReply(request PathControlRequest, response PathControlResponse) (*anypb.Any, error) {
	if len(request.RequestID) == 32 {
		key := request.RequestID[:16] + "\x00" + request.Selector
		r.mu.Lock()
		receipt := r.selectionReceipts[key]
		r.mu.Unlock()
		response.ReceiptID, response.ReceiptTag, response.ReceiptRevision = receipt.id, receipt.tag, receipt.revision
	}
	return pathReply(response)
}

func (r *ownedPaths) router() (routing.BalancerOverrider, bool) {
	overrides, ok := r.core.GetFeature(routing.RouterType()).(routing.BalancerOverrider)
	return overrides, ok
}

// publication is held by the caller. A raw legacy override or removed routing
// list can leave a stale cached binding, so reconcile actual router state.
func (r *ownedPaths) isSelected(tag string) bool {
	overrides, ok := r.router()
	if !ok {
		return false
	}
	for selector, bound := range r.bindings {
		if bound != tag {
			continue
		}
		actual, err := overrides.GetOverrideTarget(selector)
		if err == nil && actual == tag {
			return true
		}
		delete(r.bindings, selector)
	}
	return false
}

// Core identity and optional compare-and-set are checked in the actual server
// operation, not by a separate preflight RPC which can race core replacement.
func (r *ownedPaths) selection(ctx context.Context, request PathControlRequest) (*anypb.Any, error) {
	batch := request.Action == "current-many"
	if request.CoreID != r.coreID || !batch && request.Selector == "" || len(request.Selector) > 160 || len(request.Tag) > 160 {
		return nil, status.Error(codes.InvalidArgument, "scoped selector identity required")
	}
	if request.Action == "select" && !request.Compare {
		return nil, status.Error(codes.InvalidArgument, "scoped selector compare required")
	}
	r.publication.Lock()
	defer r.publication.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, status.FromContextError(err).Err()
	}
	r.mu.Lock()
	closed := r.closed
	r.mu.Unlock()
	if closed {
		return nil, status.Error(codes.Unavailable, "owned paths closed")
	}
	if request.Action == "select" || request.Action == "select-fence" {
		if err := r.fenceSelection(request); err != nil {
			return nil, err
		}
	}
	overrides, ok := r.router()
	if !ok {
		return nil, status.Error(codes.FailedPrecondition, "selector router unavailable")
	}
	versioned, ok := overrides.(versionedSelectionReader)
	if !ok {
		return nil, status.Error(codes.FailedPrecondition, "versioned selector state unavailable")
	}
	if batch {
		return r.readSelections(ctx, versioned, request.Selectors)
	}
	actual, revision, err := versioned.GetOverrideTargetVersion(request.Selector)
	if err != nil {
		if request.Action == "select-fence" {
			// Fence a delayed mutation even if a policy was removed. Recreating
			// its name later must not revive a cancelled old operation.
			return pathReply(PathControlResponse{CoreID: r.coreID, Selector: request.Selector, State: "fenced-absent"})
		}
		return nil, status.Error(codes.NotFound, "unknown selector")
	}
	if request.Action == "select-fence" {
		// The same publication lock covers the complete CAS and this fence.
		// An earlier operation has either finished or can never be admitted.
		return r.selectionReply(request, PathControlResponse{CoreID: r.coreID, Tag: actual, Selector: request.Selector, State: "fenced", Installed: r.manager().GetHandler(actual) != nil, Revision: revision})
	}
	if request.Action == "select" {
		if request.Compare && (actual != request.Expected || request.CompareRevision && revision != request.ExpectedRevision) {
			return nil, status.Error(codes.Aborted, "selector changed before publication")
		}
		if strings.HasPrefix(request.Tag, ownedTagPrefix) {
			entry, err := r.entry(request.Tag)
			if err != nil {
				return nil, err
			}
			entry.mu.Lock()
			admitted := entry.installed && !entry.retired.Load() && entry.handler != nil && r.manager().GetHandler(entry.tag) == entry.handler
			entry.mu.Unlock()
			if !admitted {
				return nil, status.Error(codes.FailedPrecondition, "path not available for selection")
			}
		} else {
			// Clearing a previously empty override restores the balancer's
			// configured policy. It is permitted only as an explicit CAS.
			clear := request.Tag == "" && request.Compare
			allowed := clear || request.Tag == "block" || request.Tag == "direct-wan" || strings.HasPrefix(request.Tag, "resproxy-rule-wan:")
			if !allowed || (!clear && r.manager().GetHandler(request.Tag) == nil) {
				return nil, status.Error(codes.FailedPrecondition, "static exit unavailable")
			}
		}
		atomic, ok := overrides.(interface {
			CompareAndSetOverrideTargetReceipt(context.Context, string, string, uint64, bool, string) (string, uint64, bool, error)
		})
		if !ok {
			return nil, status.Error(codes.FailedPrecondition, "atomic selector receipt unavailable")
		}
		var changed bool
		actual, revision, changed, err = atomic.CompareAndSetOverrideTargetReceipt(ctx, request.Selector, request.Expected, request.ExpectedRevision, request.CompareRevision, request.Tag)
		if err != nil || !changed {
			return nil, status.Error(codes.Aborted, "selector changed before publication")
		}
		key := request.RequestID[:16] + "\x00" + request.Selector
		r.mu.Lock()
		if r.selectionReceipts == nil {
			r.selectionReceipts = map[string]selectionReceipt{}
		}
		r.selectionReceipts[key] = selectionReceipt{id: request.RequestID, tag: actual, revision: revision}
		r.mu.Unlock()
	}
	r.rememberSelection(request.Selector, actual)
	return r.selectionReply(request, PathControlResponse{CoreID: r.coreID, Tag: actual, Selector: request.Selector, State: "selected", Installed: r.manager().GetHandler(actual) != nil, Revision: revision})
}

// The caller holds publication, just as for an individual selector read.
func (r *ownedPaths) readSelections(ctx context.Context, reader versionedSelectionReader, selectors []string) (*anypb.Any, error) {
	if len(selectors) == 0 || len(selectors) > MaxPathSelectorBatch {
		return nil, status.Error(codes.InvalidArgument, "invalid selector batch size")
	}
	seen := make(map[string]bool, len(selectors))
	for _, selector := range selectors {
		if selector == "" || len(selector) > 160 || seen[selector] {
			return nil, status.Error(codes.InvalidArgument, "invalid or repeated selector")
		}
		seen[selector] = true
	}
	manager := r.manager()
	observations := make([]PathSelectorObservation, 0, len(selectors))
	for _, selector := range selectors {
		if err := ctx.Err(); err != nil {
			return nil, status.FromContextError(err).Err()
		}
		tag, revision, err := reader.GetOverrideTargetVersion(selector)
		if err != nil {
			return nil, status.Error(codes.NotFound, "unknown selector")
		}
		if len(tag) > 160 {
			return nil, status.Error(codes.DataLoss, "invalid selector target")
		}
		observations = append(observations, PathSelectorObservation{
			Selector: selector, Tag: tag, Revision: revision, Installed: manager.GetHandler(tag) != nil,
		})
	}
	for _, observed := range observations {
		r.rememberSelection(observed.Selector, observed.Tag)
	}
	return pathReply(PathControlResponse{CoreID: r.coreID, State: "selected", Selections: observations})
}

func (r *ownedPaths) rememberSelection(selector, target string) {
	if strings.HasPrefix(target, ownedTagPrefix) {
		r.bindings[selector] = target
	} else {
		delete(r.bindings, selector)
	}
}

// A bounded high-water mark per controller and selector rejects a delayed CAS
// even if it reaches the server only after readback/rollback. Merely observing
// the previous target cannot prove that an earlier RPC will not arrive later.
// No per-operation tombstones or unbounded history are retained.
func (r *ownedPaths) fenceSelection(request PathControlRequest) error {
	decoded, err := hex.DecodeString(request.RequestID)
	if err != nil || len(decoded) != 16 || hex.EncodeToString(decoded) != request.RequestID {
		return status.Error(codes.InvalidArgument, "invalid selection operation identity")
	}
	sequence := binary.BigEndian.Uint64(decoded[8:])
	if sequence == 0 {
		return status.Error(codes.InvalidArgument, "invalid selection operation sequence")
	}
	key := request.RequestID[:16] + "\x00" + request.Selector
	r.mu.Lock()
	defer r.mu.Unlock()
	previous, known := r.selectionSequences[key]
	if request.Action == "select" && known && sequence <= previous {
		return status.Error(codes.Aborted, "selection operation already consumed or fenced")
	}
	if !known {
		charge := int64(1024 + len(key))
		if charge > r.limit-r.used {
			return status.Error(codes.ResourceExhausted, "selection fence budget exhausted")
		}
		r.used += charge
	}
	if sequence > previous {
		r.selectionSequences[key] = sequence
	}
	return nil
}
