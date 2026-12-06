package xdrive

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/tls"
)

func TestSharedStorageDoesNotReuseAnotherConfiguredCarrier(t *testing.T) {
	resetSharedStorage()
	t.Cleanup(resetSharedStorage)
	cloud := &Config{Service: "s3", RemoteFolder: "fixture", Secrets: []string{"test-access", "test-secret"}}
	loaded := func(stream *internet.MemoryStreamConfig, config *Config) Storage {
		t.Helper()
		root, err := sharedStorage(stream, config, func(context.Context) (Storage, error) {
			// We need distinct instance identities without an external service.
			return newLocalStorage(t.TempDir())
		})
		if err != nil {
			t.Fatal(err)
		}
		return root
	}
	stream := func(name, alpn, detour string) *internet.MemoryStreamConfig {
		return &internet.MemoryStreamConfig{
			SecurityType:     "tls",
			SecuritySettings: &tls.Config{ServerName: name, NextProtocol: []string{alpn}},
			SocketSettings:   &internet.SocketConfig{DialerProxy: detour},
		}
	}
	direct := stream("cloud.example.test", "h2", "")
	a := loaded(direct, cloud)
	if a != loaded(stream("cloud.example.test", "h2", ""), cloud) {
		t.Fatal("same ordinary carrier could not reuse its service client")
	}
	if a == loaded(stream("other.example.test", "h2", ""), cloud) ||
		a == loaded(stream("cloud.example.test", "h3", ""), cloud) {
		t.Fatal("distinct TLS identity reused the service client")
	}
	entry := stream("cloud.example.test", "h2", "route-scope")
	selected := loaded(entry, cloud)
	if selected == a || selected != loaded(entry, cloud) ||
		selected == loaded(stream("cloud.example.test", "h2", "route-scope"), cloud) {
		t.Fatal("a compiled carrier borrowed another route's service client")
	}
	first := &Config{Service: "template", RemoteFolder: "same", Template: `{"endpoint":"https://a.example.test"}`}
	second := &Config{Service: "template", RemoteFolder: "same", Template: `{"endpoint":"https://b.example.test"}`}
	if loaded(direct, first) == loaded(direct, second) {
		t.Fatal("different service templates reused one request client")
	}
}

func TestWarmSpareBelongsToCompiledStream(t *testing.T) {
	settings := &Config{Service: "s3", RemoteFolder: "same"}
	first := &internet.MemoryStreamConfig{ProtocolSettings: settings}
	second := &internet.MemoryStreamConfig{ProtocolSettings: settings}
	box := spareBoxFor(first)
	t.Cleanup(func() { spareBoxes.Delete(first); spareBoxes.Delete(second) })
	box.ch <- spareRing{session: "scope-one", at: time.Now()}
	p := params{sessionTTL: time.Minute}
	if _, ok := takeSpare(second, p); ok {
		t.Fatal("a different compiled stream borrowed a warmed session")
	}
	if own, ok := takeSpare(first, p); !ok || own.session != "scope-one" {
		t.Fatal("the owning stream lost its warmed session")
	}
}

type countedSpareStorage struct {
	Storage
	closed atomic.Int32
}

func (s *countedSpareStorage) Close() error { s.closed.Add(1); return nil }

func TestWarmSparesRetireAfterOwningStreamsDrain(t *testing.T) {
	stream := &internet.MemoryStreamConfig{ProtocolSettings: &Config{}}
	lease := stream.AcquireDialer()
	defer lease()
	box := spareBoxFor(stream)
	storage := new(countedSpareStorage)
	for range spareCount {
		box.ch <- spareRing{storage: storage, at: time.Now()}
	}
	warmSpares(stream, params{sessionTTL: time.Hour})
	stream.RetireDialers()
	if storage.closed.Load() != 0 {
		t.Fatal("retirement closed storage while a stream held its lease")
	}
	lease()
	stream.WaitDialers()
	if _, found := spareBoxes.Load(stream); found || storage.closed.Load() != spareCount {
		t.Fatal("an idle spare survived confirmed stream retirement")
	}
}

func TestScopedServiceLifetimeEndsOnlyWithOwningStream(t *testing.T) {
	resetSharedStorage()
	t.Cleanup(resetSharedStorage)
	config := &Config{Service: "s3", RemoteFolder: "fixture"}
	scope := func() *internet.MemoryStreamConfig {
		return &internet.MemoryStreamConfig{SocketSettings: &internet.SocketConfig{DialerProxy: "identical-tag"}}
	}
	first, second := scope(), scope()
	open := func(stream *internet.MemoryStreamConfig) (context.Context, *countedSpareStorage, func()) {
		t.Helper()
		release := stream.AcquireDialer()
		t.Cleanup(release)
		var lifecycle context.Context
		root := new(countedSpareStorage)
		_, err := sharedStorage(stream, config, func(ctx context.Context) (Storage, error) {
			lifecycle = ctx
			return root, nil
		})
		if err != nil || lifecycle == nil {
			t.Fatal("compiled scope did not acquire its own service client", err)
		}
		return lifecycle, root, release
	}
	firstLife, root, closeFirst := open(first)
	secondLife, _, closeSecond := open(second)
	first.RetireDialers()
	if firstLife.Err() != nil {
		t.Fatal("the original cloud client lost an active stream during retirement")
	}
	closeFirst()
	first.WaitDialers()
	if firstLife.Err() == nil || root.closed.Load() != 1 || secondLife.Err() != nil {
		t.Fatal("drained client survived or retired a separate scope")
	}
	second.RetireDialers()
	closeSecond()
	second.WaitDialers()
}
