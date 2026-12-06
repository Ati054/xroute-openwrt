package xray

import (
	"encoding/json"
	"os/exec"
	"regexp"
	"strings"
	"testing"

	"github.com/Ati054/xroute-openwrt/internal/subscription"
)

func TestXDriveSetupProfilesPassPrivateImportAndCompile(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("Node.js is required to run the browser profile builder")
	}
	output, err := exec.CommandContext(t.Context(), node, "../../tools/test-xdrive-setup.mjs", "--fixtures").Output()
	if err != nil {
		t.Fatal("the XDRIVE profile builder or its validation tests failed:", err)
	}
	var profiles []json.RawMessage
	if err := json.Unmarshal(output, &profiles); err != nil || len(profiles) != 8 {
		t.Fatal("expected eight supported XDRIVE profile fixtures")
	}
	for i, profile := range profiles {
		_, count, err := subscription.PrepareManualInput(t.Context(), profile, ValidateOutbound)
		if err != nil || count != 1 {
			t.Fatalf("fixture %d was rejected by private input or the pinned Xray compiler: %v", i, err)
		}
		feed, err := json.Marshal(map[string]any{"outbounds": []json.RawMessage{profile}})
		if err != nil {
			t.Fatal(err)
		}
		nodes, stats, err := subscription.ParseValidated("fixture", feed, 10, ValidateOutbound)
		if err != nil || len(nodes) != 1 || stats.Skipped() != 0 || nodes[0].Transport != "xdrive" {
			t.Fatalf("fixture %d did not produce an XDRIVE catalog node", i)
		}
		public, err := json.Marshal(nodes[0])
		if err != nil || strings.Contains(string(public), "fake-private") {
			t.Fatalf("fixture %d exposed credentials in the catalog", i)
		}
	}
	// The Xray config build accepts the template JSON without compiling its
	// response matcher. Test the runtime RE2 syntax and href forms separately.
	var dav struct {
		Stream struct {
			Storage struct {
				Template struct {
					List struct {
						NamesRegex string
					}
				}
			} `json:"xdriveSettings"`
		} `json:"streamSettings"`
	}
	if err := json.Unmarshal(profiles[5], &dav); err != nil {
		t.Fatal(err)
	}
	pattern, err := regexp.Compile(dav.Stream.Storage.Template.List.NamesRegex)
	if err != nil {
		t.Fatal("WebDAV PROPFIND path matcher is incompatible with Xray", err)
	}
	for _, answer := range []string{
		`<d:href>/remote.php/dav/files/fixture/sessions~segment</d:href>`,
		`<DAV:href>https://webdav.test.invalid/folder/sessions~segment</DAV:href>`,
		`<href>/folder/sessions~segment</href>`,
	} {
		match := pattern.FindStringSubmatch(answer)
		if len(match) != 2 || match[1] != "sessions~segment" {
			t.Fatal("WebDAV matcher did not recover a flattened object name")
		}
	}
}
