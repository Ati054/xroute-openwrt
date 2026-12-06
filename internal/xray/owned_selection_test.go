package xray

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	command "github.com/xtls/xray-core/app/proxyman/command"
	routercommand "github.com/xtls/xray-core/app/router/command"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// Low-level RPC fixture only. Product callers publish through BeginSelection,
// which also owns selector leases and fences uncertain results before release.
func (r *OwnedRuntime) SelectFrom(ctx context.Context, selector, previous, target string) error {
	id, err := r.nextSelectionID()
	if err != nil {
		return err
	}
	result, err := r.call(ctx, command.PathControlRequest{Action: "select", RequestID: id, Selector: selector, Tag: target, Compare: true, Expected: previous})
	if err != nil {
		return err
	}
	if result.Selector != selector || result.Tag != target || result.State != "selected" || !result.Installed {
		return errors.New("test selector publication not confirmed")
	}
	return nil
}

func ownedSelectorFixture(t *testing.T) (*Embedded, *OwnedRuntime) {
	t.Helper()
	base := DefaultBaseConfig()
	base.ProbeBudget = 1
	releasePorts := ownedTestLayout(t, &base)
	body, err := RenderBase(base)
	if err != nil {
		t.Fatal(err)
	}
	releasePorts()
	engine, err := StartEmbedded(body, fmt.Sprintf("127.0.0.1:%d", base.APIPort))
	if err != nil {
		t.Fatal(err)
	}
	life, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() { engine.Close(); cancel() })
	runtime, err := NewOwnedRuntime(life, engine.APIClient, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	return engine, runtime
}

func TestOwnedSelectionRetirementCannotRemoveSelectedRoot(t *testing.T) {
	engine, runtime := ownedSelectorFixture(t)
	lease, err := runtime.Acquire(t.Context(), ownedBare(t, 443, ""))
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Release()
	const selector = "resproxy-main"
	before, err := runtime.Current(t.Context(), selector)
	if err != nil {
		t.Fatal(err)
	}
	if err := runtime.SelectFrom(t.Context(), selector, before, lease.Tag); err != nil {
		t.Fatal(err)
	}
	if _, err := command.ControlOwnedPath(t.Context(), engine.conn, command.PathControlRequest{Action: "retire", CoreID: runtime.coreID, Tag: lease.Tag}); status.Code(err) != codes.FailedPrecondition {
		t.Fatal("selected root was retired", err)
	}
	if _, err := command.NewHandlerServiceClient(engine.conn).RemoveOutbound(t.Context(), &command.RemoveOutboundRequest{Tag: lease.Tag}); status.Code(err) != codes.FailedPrecondition {
		t.Fatal("raw remove bypassed ticket protection", err)
	}
	if _, err := routercommand.NewRoutingServiceClient(engine.conn).OverrideBalancerTarget(t.Context(), &routercommand.OverrideBalancerTargetRequest{BalancerTag: selector, Target: lease.Tag}); status.Code(err) != codes.FailedPrecondition {
		t.Fatal("unscoped selection accepted owned root", err)
	}
	state, err := command.ControlOwnedPath(t.Context(), engine.conn, command.PathControlRequest{Action: "status", CoreID: runtime.coreID, Tag: lease.Tag})
	if err != nil || !state.Installed || state.State != "installed" {
		t.Fatal("rejected removal changed the working path", state, err)
	}
	if err := runtime.SelectFrom(t.Context(), selector, lease.Tag, "block"); err != nil {
		t.Fatal(err)
	}
	lease.Release()
	wait, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	if err := runtime.WaitIdle(wait); err != nil {
		t.Fatal(err)
	}
}

func TestOwnedSelectionLostAckRollbackRetainsPreviousPathAndRejectsStaleRollback(t *testing.T) {
	engine, runtime := ownedSelectorFixture(t)
	api := &lostOwnedAcknowledgement{OwnedPathAPI: engine.APIClient, action: "select"}
	api.lost.Store(true)
	runtime.api = api
	const selector = "resproxy-main"
	one, err := runtime.Acquire(t.Context(), ownedBare(t, 441, ""))
	if err != nil {
		t.Fatal(err)
	}
	defer one.Release()
	two, err := runtime.Acquire(t.Context(), ownedBare(t, 442, ""))
	if err != nil {
		t.Fatal(err)
	}
	defer two.Release()
	three, err := runtime.Acquire(t.Context(), ownedBare(t, 443, ""))
	if err != nil {
		t.Fatal(err)
	}
	defer three.Release()
	previous, err := runtime.Current(t.Context(), selector)
	if err != nil {
		t.Fatal(err)
	}
	if err := runtime.SelectFrom(t.Context(), selector, previous, one.Tag); err != nil {
		t.Fatal(err)
	}
	api.lost.Store(false)
	if err := runtime.SelectFrom(t.Context(), selector, one.Tag, two.Tag); status.Code(err) != codes.Unavailable {
		t.Fatal("fixture did not lose selector acknowledgement", err)
	}
	if actual, err := runtime.Current(t.Context(), selector); err != nil || actual != two.Tag {
		t.Fatal("selector readback did not reconcile lost acknowledgement", actual, err)
	}
	// Publication/persistence failed: the previous path still has its lease and
	// can be restored. The uncommitted candidate is not removed on one RPC error.
	if err := runtime.SelectFrom(t.Context(), selector, two.Tag, one.Tag); err != nil {
		t.Fatal("previous path was retired before rollback", err)
	}
	if err := runtime.SelectFrom(t.Context(), selector, one.Tag, two.Tag); err != nil {
		t.Fatal(err)
	}
	if err := runtime.SelectFrom(t.Context(), selector, two.Tag, three.Tag); err != nil {
		t.Fatal(err)
	}
	if err := runtime.SelectFrom(t.Context(), selector, two.Tag, one.Tag); status.Code(err) != codes.Aborted {
		t.Fatal("stale rollback overwrote newer selection", err)
	}
	if actual, err := runtime.Current(t.Context(), selector); err != nil || actual != three.Tag {
		t.Fatal("newer selection changed after stale rollback", actual, err)
	}
	if err := runtime.SelectFrom(t.Context(), selector, three.Tag, "block"); err != nil {
		t.Fatal(err)
	}
	one.Release()
	two.Release()
	three.Release()
	wait, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	if err := runtime.WaitIdle(wait); err != nil {
		t.Fatal(err)
	}
}

func TestOwnedSelectionOldCoreRequestCannotModifyReplacement(t *testing.T) {
	_, old := ownedSelectorFixture(t)
	engine, fresh := ownedSelectorFixture(t)
	before, err := fresh.Current(t.Context(), "resproxy-main")
	if err != nil {
		t.Fatal(err)
	}
	_, err = command.ControlOwnedPath(t.Context(), engine.conn, command.PathControlRequest{Action: "select", CoreID: old.coreID, Selector: "resproxy-main", Tag: "direct-wan", Compare: true, Expected: before})
	if status.Code(err) != codes.FailedPrecondition {
		t.Fatal("old core request changed replacement", err)
	}
	if after, err := fresh.Current(t.Context(), "resproxy-main"); err != nil || after != before {
		t.Fatal("replacement selection changed", after, err)
	}
}

func TestOwnedSelectionRequiresMutationIdentityAndFencesAbsentPolicy(t *testing.T) {
	engine, runtime := ownedSelectorFixture(t)
	_, err := command.ControlOwnedPath(t.Context(), engine.conn, command.PathControlRequest{Action: "select", CoreID: runtime.CoreID(), Selector: "resproxy-main", Tag: "direct-wan", Compare: true})
	if status.Code(err) != codes.InvalidArgument {
		t.Fatal("unfenced scoped selection accepted", err)
	}
	id, err := runtime.nextSelectionID()
	if err != nil {
		t.Fatal(err)
	}
	response, err := command.ControlOwnedPath(t.Context(), engine.conn, command.PathControlRequest{Action: "select-fence", CoreID: runtime.CoreID(), Selector: "removed-policy", RequestID: id})
	if err != nil || response.State != "fenced-absent" {
		t.Fatal("absent policy did not consume cancellation fence", response, err)
	}
	_, err = command.ControlOwnedPath(t.Context(), engine.conn, command.PathControlRequest{Action: "select", CoreID: runtime.CoreID(), Selector: "removed-policy", RequestID: id, Tag: "direct-wan", Compare: true})
	if status.Code(err) != codes.Aborted {
		t.Fatal("delayed mutation survived absent-policy fence", err)
	}
}
