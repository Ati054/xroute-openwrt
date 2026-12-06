package refresh

import (
	"context"
	"encoding/json"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Ati054/xroute-openwrt/internal/generation"
	"github.com/Ati054/xroute-openwrt/internal/xray"
)

type deliveryIntent struct {
	exited  chan struct{}
	retired int
}

func (i *deliveryIntent) Key() string                             { return "original-core:main:old-tag" }
func (i *deliveryIntent) Tag() string                             { return "old-tag" }
func (i *deliveryIntent) CoreExited() <-chan struct{}             { return i.exited }
func (i *deliveryIntent) BeforePublish() error                    { return nil }
func (i *deliveryIntent) Current(context.Context) (string, error) { return "new-tag", nil }
func (i *deliveryIntent) Retire(context.Context) error            { i.retired++; return nil }

type deliveryRuntime struct {
	fakeRuntime
	intent      *deliveryIntent
	publication *testSwitchPublication
}

func (r *deliveryRuntime) Switch(ctx context.Context, selector, node string, out json.RawMessage) (xray.SwitchResult, error) {
	result, err := r.fakeRuntime.Switch(ctx, selector, node, out)
	if err != nil {
		return result, err
	}
	if r.calls == 1 {
		result.Publication, result.Retirement = r.publication, r.intent
	} else {
		result.Changed, result.PreviousTag = false, result.SelectedTag
	}
	return result, nil
}

func TestPublicationRecoveryDeliversLegacyRetirementOnceBeforeAnotherSwitch(t *testing.T) {
	store := generation.Store{Root: t.TempDir()}
	intent := &deliveryIntent{exited: make(chan struct{})}
	defer close(intent.exited)
	runtime := &deliveryRuntime{fakeRuntime: fakeRuntime{previousTag: "old-tag"}, intent: intent,
		publication: &testSwitchPublication{coreExited: intent.exited, commit: func() error { return nil }, rollback: func() error { t.Error("published catalog rolled back"); return nil }}}
	var publishes atomic.Int32
	recovered := make(chan struct{})
	service := Service{Store: store, Runtime: runtime, publish: func(id string) error {
		if err := store.Publish(id); err != nil {
			return err
		}
		if publishes.Add(1) == 1 {
			return &generation.PublicationError{GenerationID: id, Visible: true, Err: errors.New("uncertain sync")}
		}
		return nil
	}, OnRecovery: func(_ string, err error) {
		if err != nil {
			t.Error(err)
		}
		close(recovered)
	}}
	defer service.Close()
	if _, err := service.Apply(t.Context(), "provider", []byte(linkCA), 10, "main", firstNode); !generation.PublicationChanged(err) || service.pending == nil || service.pending.retirement != intent || service.PeekRetirement() != nil {
		t.Fatal("uncertain publication lost or prematurely delivered cleanup", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- service.RunRecovery(ctx) }()
	defer func() {
		cancel()
		service.Close()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(5 * time.Second):
			t.Error("recovery did not stop")
		}
	}()
	select {
	case <-recovered:
	case <-time.After(5 * time.Second):
		t.Fatal("cleanup required another fetch")
	}
	if service.PeekRetirement() != intent || intent.retired != 0 {
		t.Fatal("worker lost or directly executed a cleanup obligation")
	}
	if _, err := service.Apply(t.Context(), "provider", []byte(linkCA), 10, "main", firstNode); !errors.Is(err, ErrRetirementDeliveryPending) || runtime.calls != 1 {
		t.Fatal("another switch preceded cleanup delivery", err, runtime.calls)
	}
	if service.AcknowledgeRetirement("foreign-key") || service.PeekRetirement() != intent {
		t.Fatal("foreign acknowledgement consumed cleanup")
	}
	if !service.AcknowledgeRetirement(intent.Key()) || service.AcknowledgeRetirement(intent.Key()) || service.PeekRetirement() != nil {
		t.Fatal("cleanup ownership was not transferred exactly once")
	}
	if _, err := service.Apply(t.Context(), "provider", []byte(linkCA), 10, "main", firstNode); err != nil || runtime.calls != 2 || service.PeekRetirement() != nil {
		t.Fatal("same-feed retry repeated or lost cleanup", err, runtime.calls)
	}
}
