package daemon

import (
	"context"
	"errors"
	"testing"

	"github.com/Ati054/xroute-openwrt/internal/settings"
)

func TestManualRefreshInterruptsOnlyAutomaticSourceWork(t *testing.T) {
	source := settings.Subscription{ID: "manual", Kind: "manual"}
	config := settings.Config{Subscriptions: []settings.Subscription{source}}
	controller := newSubscriptionControl(config)
	ctx := t.Context()
	automatic, finish := controller.sourceWorkContext(ctx, false)
	defer finish()
	rules, finishRules := controller.rulesetWorkContext(ctx, false)
	defer finishRules()
	signature, err := refreshSignature(config.Subscriptions, source.ID)
	if err != nil {
		t.Fatal(err)
	}
	result, handled := controller.handle(reloadRequest{operation: "refresh", source: source.ID, signature: signature, ctx: ctx})
	if !handled || result.Status != "applied" {
		t.Fatal("manual refresh was not queued")
	}
	if !errors.Is(context.Cause(automatic), errManualRefreshPending) ||
		!errors.Is(context.Cause(rules), errManualRefreshPending) || ctx.Err() != nil {
		t.Fatal("manual refresh did not interrupt the scheduled subscriptions and ruleset work")
	}
	if request := <-controller.refresh; request.source != source.ID {
		t.Fatalf("queued source = %q", request.source)
	}
	manual, finishManual := controller.sourceWorkContext(ctx, true)
	if manual.Err() != nil {
		t.Fatal("manual import was canceled")
	}
	finish()
	finishRules()
	delayed, finishDelayed := controller.rulesetWorkContext(ctx, false)
	if !errors.Is(context.Cause(delayed), errManualRefreshPending) {
		t.Fatal("automatic rules were allowed to take the lease during a manual import")
	}
	finishDelayed()
	finishManual()
	resumed, finishResumed := controller.rulesetWorkContext(ctx, false)
	defer finishResumed()
	if resumed.Err() != nil {
		t.Fatal("automatic rules could not resume")
	}
}
func TestSubscriptionAppendKeepsLiveRoutes(t *testing.T) {
	existing := settings.Subscription{ID: "existing"}
	manual := settings.Subscription{ID: "wireguard", Kind: "manual"}
	before := settings.Config{ProviderID: existing.ID, Subscriptions: []settings.Subscription{existing}}
	after := before
	after.Subscriptions = []settings.Subscription{existing, manual}
	if !subscriptionSettingsOnly(before, after) {
		t.Fatal("adding an unused manual subscription restarted the live routing plan")
	}
	if subscriptionSettingsOnly(after, before) {
		t.Fatal("removing a source was treated as a settings-only update")
	}
	after.Subscriptions = []settings.Subscription{manual, existing}
	if subscriptionSettingsOnly(before, after) {
		t.Fatal("moving an existing source was treated as appending a new source")
	}
	after.Subscriptions = []settings.Subscription{existing, manual}
	after.RouteEnabled = true
	if subscriptionSettingsOnly(before, after) {
		t.Fatal("route enablement was hidden by a simultaneous source addition")
	}
}
