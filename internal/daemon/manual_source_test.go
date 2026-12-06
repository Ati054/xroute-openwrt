package daemon

import (
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Ati054/xroute-openwrt/internal/settings"
	"github.com/Ati054/xroute-openwrt/internal/subscription"
)

type forbiddenManualNetwork struct{ t *testing.T }

func (r forbiddenManualNetwork) RoundTrip(*http.Request) (*http.Response, error) {
	r.t.Fatal("manual source attempted a network download")
	return nil, nil
}

func TestManualSourceNeverFetchesURIOrProfileOverNetwork(t *testing.T) {
	paths := Paths{DataRoot: t.TempDir()}
	input := "vless://11111111-1111-1111-1111-111111111111@proxy.example.test:443?security=tls#DE"
	ref, err := subscription.PutInput(t.Context(), filepath.Join(paths.DataRoot, "inputs"), strings.NewReader(input))
	if err != nil {
		t.Fatal(err)
	}
	source := settings.Subscription{ID: "node", Kind: "manual", InputRef: string(ref), UpdateMode: "manual"}
	body, _, unchanged, err := fetchSourceInput(t.Context(), source, paths, &http.Client{Transport: forbiddenManualNetwork{t}}, "old")
	if err != nil || unchanged || string(body) != input {
		t.Fatal("manual input fetch failed", err)
	}
	if sourceRefreshDue(source, time.Now(), time.Time{}, false) || !sourceRefreshDue(source, time.Now(), time.Time{}, true) {
		t.Fatal("manual source refresh scheduling")
	}
	source.InputRef = "../PRIVATE"
	if _, _, _, err := fetchSourceInput(t.Context(), source, paths, &http.Client{Transport: forbiddenManualNetwork{t}}, ""); err == nil {
		t.Fatal("invalid local ref accepted")
	}
}
