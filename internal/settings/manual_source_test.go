package settings

import (
	"strings"
	"testing"
)

func TestManualSourceUsesPrivateReferenceWithoutHTTPSURL(t *testing.T) {
	values := map[string]string{"resproxy.@subscription[0].id": "MyNode", "resproxy.@subscription[0].kind": "manual", "resproxy.@subscription[0].input_ref": strings.Repeat("a", 64), "resproxy.@subscription[0].update_mode": "automatic"}
	config, err := ReadSubscriptionUCI(t.Context(), fake(values))
	if err != nil {
		t.Fatal(err)
	}
	if len(config.Subscriptions) != 1 || config.Subscriptions[0].URL != "" || config.Subscriptions[0].UpdateMode != "manual" {
		t.Fatal("manual source treated as a downloadable URL")
	}
	for key, value := range map[string]string{"resproxy.@subscription[0].input_ref": "../PRIVATE", "resproxy.@subscription[0].url": "https://example.test/feed"} {
		changed := map[string]string{}
		for k, v := range values {
			changed[k] = v
		}
		changed[key] = value
		if _, err := ReadSubscriptionUCI(t.Context(), fake(changed)); err == nil || strings.Contains(err.Error(), "PRIVATE") {
			t.Fatal("ambiguous or unsafe source accepted")
		}
	}
}
