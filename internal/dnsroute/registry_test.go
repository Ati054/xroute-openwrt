package dnsroute

import (
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

func snapshot(r *Registry, id string) (s Stamp) { r.Read(id, func(value Stamp) { s = value }); return }

func TestRegistryBatchPublishesOnlyForCapturedCore(t *testing.T) {
	r := New([]string{"main", "service"})
	core := Core{PID: 42, StartTicks: "5", Incarnation: "first"}
	r.SetCore(core)
	old := r.BatchPublisher(core)
	old(map[string]string{"main": "owned-a", "service": "owned-b", "foreign": "direct-wan"})
	if snapshot(r, "main").Tag != "owned-a" || snapshot(r, "service").Tag != "owned-b" || snapshot(r, "foreign") != (Stamp{}) {
		t.Fatal("batch missed a configured selector or installed a foreign one")
	}
	r.SetCore(Core{PID: core.PID, StartTicks: core.StartTicks, Incarnation: "next"})
	old(map[string]string{"main": "owned-a", "service": "direct-wan"})
	if snapshot(r, "main").Tag != "" || snapshot(r, "service").Tag != "" {
		t.Fatal("late batch revived old-core selectors")
	}
}

func TestRegistryABAAndStaleCorePublisher(t *testing.T) {
	r := New([]string{"resproxy-main", "resproxy-other"})
	a := Core{PID: 42, StartTicks: "100"}
	r.SetCore(a)
	publish := r.Publisher(a)
	publish("resproxy-main", "leaf-a")
	first := snapshot(r, "resproxy-main")
	publish("resproxy-main", "leaf-a")
	if snapshot(r, "resproxy-main") != first {
		t.Fatal("unchanged readback advanced epoch")
	}
	publish("resproxy-main", "leaf-b")
	publish("resproxy-main", "leaf-a")
	last := snapshot(r, "resproxy-main")
	if last.Tag != first.Tag || last.Epoch <= first.Epoch {
		t.Fatal("ABA reused epoch")
	}
	other := snapshot(r, "resproxy-other")
	publish("resproxy-probe", "probe")
	if snapshot(r, "resproxy-other") != other || snapshot(r, "resproxy-probe") != (Stamp{}) {
		t.Fatal("probe entered production registry")
	}
	r.SetCore(Core{})
	publish("resproxy-main", "leaf-a")
	if snapshot(r, "resproxy-main").Tag != "" {
		t.Fatal("withdrawn publisher revived route")
	}
	b := Core{PID: 42, StartTicks: "101"} // PID reused, different process start.
	r.SetCore(b)
	fresh := r.Publisher(b)
	fresh("resproxy-main", "leaf-b")
	publish("resproxy-main", "leaf-a")
	if snapshot(r, "resproxy-main").Tag != "leaf-b" {
		t.Fatal("old core overwrote new route")
	}
}

func TestRegistryEmbeddedReplacementUsesActualCoreNonce(t *testing.T) {
	r := New([]string{"resproxy-main"})
	first := Core{PID: 42, StartTicks: "100", Incarnation: strings.Repeat("a", 32)}
	r.SetCore(first)
	old := r.Publisher(first)
	old("resproxy-main", "old")
	next := first
	next.Incarnation = strings.Repeat("b", 32)
	r.SetCore(next)
	old("resproxy-main", "stale")
	if snapshot(r, "resproxy-main").Tag != "" {
		t.Fatal("same-PID old core publisher revived route")
	}
	fresh := r.Publisher(next)
	fresh("resproxy-main", "new")
	old("resproxy-main", "stale")
	if snapshot(r, "resproxy-main").Tag != "new" {
		t.Fatal("old embedded core overwrote new route")
	}
	process := Core{PID: 42, StartTicks: "100"}
	admitted, epoch := r.Capture(process)
	if admitted != next || epoch != r.Generation(next) {
		t.Fatal("process observer could not capture admitted nonce")
	}
	if _, epoch := r.Capture(first); epoch != 0 {
		t.Fatal("stale explicit nonce adopted replacement")
	}
	if _, epoch := r.Capture(Core{PID: 42, StartTicks: "101"}); epoch != 0 {
		t.Fatal("wrong process captured core")
	}
}

func TestRouteCleanupRunsOutsidePublicationLock(t *testing.T) {
	r := New([]string{"resproxy-main"})
	core := Core{PID: 42, StartTicks: "5"}
	r.SetCore(core)
	var cleanups int
	stop := r.Subscribe(func(_ string, _ Stamp) func() { return func() { r.Read("resproxy-main", func(Stamp) { cleanups++ }) } })
	defer stop()
	done := make(chan struct{})
	go func() { r.Publisher(core)("resproxy-main", "a"); close(done) }()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("socket cleanup held route writer lock")
	}
	if cleanups != 2 {
		t.Fatal("idle cleanup was lost")
	}
}

func TestRegistryReadIsAtomicWithPublicationAndUnsubscribe(t *testing.T) {
	r := New([]string{"resproxy-main"})
	core := Core{PID: 1, StartTicks: "20"}
	r.SetCore(core)
	publish := r.Publisher(core)
	var calls int
	stop := r.Subscribe(func(string, Stamp) func() { calls++; return nil })
	publish("resproxy-main", "a")
	stop()
	before := calls
	entered, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	go r.Read("resproxy-main", func(old Stamp) {
		close(entered)
		<-release
		if old.Tag != "a" {
			panic("unexpected route")
		}
	})
	<-entered
	var writers sync.WaitGroup
	writers.Add(1)
	go func() { defer writers.Done(); publish("resproxy-main", "b"); close(done) }()
	select {
	case <-done:
		t.Fatal("publication crossed cache read transaction")
	default:
	}
	close(release)
	writers.Wait()
	if calls != before || snapshot(r, "resproxy-main").Tag != "b" {
		t.Fatal("unsubscribe/publication failed")
	}
}

func TestParseCoreWithParenthesesAndSpaces(t *testing.T) {
	fields := make([]string, 20)
	for i := range fields {
		fields[i] = "0"
	}
	fields[0], fields[19] = "S", "12345"
	core, err := parseCore(7, "7 (a (name) with spaces) "+strings.Join(fields, " "))
	if err != nil || core != (Core{PID: 7, StartTicks: "12345"}) {
		t.Fatal(core, err)
	}
	for _, bad := range []string{"", "7 (x) S", fmt.Sprintf("7 (x) %s", strings.ReplaceAll(strings.Join(fields, " "), "12345", "bad"))} {
		if _, err := parseCore(7, bad); err == nil {
			t.Fatal("accepted malformed identity")
		}
	}
}
