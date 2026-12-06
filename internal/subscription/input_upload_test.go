package subscription

import (
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Ati054/xroute-openwrt/internal/catalog"
)

func TestManualUploadFormatsPrivateAtomicAndNoNetwork(t *testing.T) {
	inputs := []string{
		"vless://11111111-1111-1111-1111-111111111111@proxy.example.test:443?security=tls#DE",
		"https://user:PRIVATE@proxy.example.test:443#DE",
		`{"protocol":"http","settings":{"address":"proxy.example.test","port":80,"user":"user","pass":"PRIVATE"}}`,
		`{"remarks":"DE","outbounds":[{"protocol":"http","settings":{"address":"proxy.example.test","port":80}},{"tag":"direct","protocol":"freedom","settings":{}},{"tag":"block","protocol":"blackhole"}]}`,
		"name: DE\ntype: socks5\nserver: proxy.example.test\nport: 1080\nusername: user\npassword: PRIVATE\n",
		"proxies:\n  - name: DE\n    type: http\n    server: proxy.example.test\n    port: 8080\n",
	}
	for _, input := range inputs {
		uploadRoot, privateRoot := t.TempDir(), filepath.Join(t.TempDir(), "inputs")
		token := strings.Repeat("ab", 16)
		path := filepath.Join(uploadRoot, "xroute-input-"+token)
		if err := os.WriteFile(path, []byte(input), 0600); err != nil {
			t.Fatal(err)
		}
		validated := 0
		ref, count, err := ImportUpload(t.Context(), uploadRoot, privateRoot, token, func(catalog.Node) error { validated++; return nil })
		if err != nil || count != 1 || validated != 1 || !ref.Valid() {
			t.Fatal("manual upload failed", err, count, validated)
		}
		body, err := ReadInput(t.Context(), privateRoot, ref)
		if err != nil {
			t.Fatal(err)
		}
		_, count, err = PrepareManualInput(t.Context(), body, nil)
		if err != nil || count != 1 {
			t.Fatal("saved input cannot be loaded", err)
		}
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("credential upload was retained")
		}
	}
}

func TestManualUploadRejectsPartialInvalidOrUnsafeInput(t *testing.T) {
	for _, input := range []string{
		"vless://11111111-1111-1111-1111-111111111111@proxy.example.test:443#DE\nunknown://PRIVATE@proxy.example.test",
		`{"protocol":"http","settings":{"address":"proxy.example.test","port":80}} trailing PRIVATE`,
		"PRIVATE",
	} {
		uploadRoot, privateRoot := t.TempDir(), filepath.Join(t.TempDir(), "inputs")
		token := strings.Repeat("ab", 16)
		path := filepath.Join(uploadRoot, "xroute-input-"+token)
		if err := os.WriteFile(path, []byte(input), 0600); err != nil {
			t.Fatal(err)
		}
		if ref, _, err := ImportUpload(t.Context(), uploadRoot, privateRoot, token, nil); err == nil || ref != "" || strings.Contains(err.Error(), "PRIVATE") {
			t.Fatal("unsafe input accepted or leaked")
		}
		if _, err := os.Lstat(privateRoot); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("invalid input reached private storage")
		}
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("rejected upload retained")
		}
	}
	uploadRoot := t.TempDir()
	token := strings.Repeat("ab", 16)
	path := filepath.Join(uploadRoot, "xroute-input-"+token)
	if err := os.Symlink(filepath.Join(uploadRoot, "missing"), path); err != nil {
		t.Fatal(err)
	}
	for _, token := range []string{token, "../PRIVATE", strings.Repeat("A", 32)} {
		if ref, _, err := ImportUpload(t.Context(), uploadRoot, t.TempDir(), token, nil); err == nil || ref != "" {
			t.Fatal("unsafe slot accepted")
		}
	}
}

func TestConfigurationUploadSavesOnlyVerifiedIndependentEntries(t *testing.T) {
	const good = "vless://Lab-Case@proxy.example.test:443?security=tls#Approved"
	const unsafe = "vless://PRIVATE@bad.example.test:443?security=tls&allowInsecure=1"
	const yaml = `proxies:
  - {name: Approved, type: vless, server: proxy.example.test, port: 443, uuid: Lab-Case, tls: true}
  - {name: Rejected, type: vless, server: bad.example.test, port: 443, uuid: PRIVATE, tls: true, skip-cert-verify: true}`
	const unknownFirst = "unknown://PRIVATE@proxy.example.test:443\n" + good
	fixtures := []string{
		good + "\n" + unsafe,
		base64.StdEncoding.EncodeToString([]byte(good + "\n" + unsafe)),
		unknownFirst,
		base64.StdEncoding.EncodeToString([]byte(unknownFirst)),
		yaml,
	}
	for _, body := range fixtures {
		uploadRoot, privateRoot := t.TempDir(), filepath.Join(t.TempDir(), "inputs")
		token := strings.Repeat("ab", 16)
		if err := os.WriteFile(filepath.Join(uploadRoot, "xroute-input-"+token), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
		ref, counts, err := ImportConfigurationUpload(t.Context(), uploadRoot, privateRoot, token, nil)
		if err != nil || counts != (ManualInputCounts{Nodes: 1, Skipped: 1}) {
			t.Fatalf("expected one verified entry and one skip: %+v, %v", counts, err)
		}
		stored, err := ReadInput(t.Context(), privateRoot, ref)
		if err != nil || strings.Contains(string(stored), "PRIVATE") {
			t.Fatal("rejected entries reached private input storage", err)
		}
		graph, err := ParseConnectionGraph(t.Context(), "stored", stored, nil)
		if err != nil || graph.Stats.Skipped() != 0 || len(graph.Connections) != 1 || graph.Connections[0].Base.Label != "Approved" {
			t.Fatal("filtered input does not survive graph-managed refresh", err)
		}
	}
	configuredGraph := yaml + `
proxy-groups:
  - {name: Service, type: select, proxies: [Approved, Rejected]}`
	if _, _, err := prepareManualInput(t.Context(), []byte(configuredGraph), nil, true); !errors.Is(err, errConnectionGraphRequired) {
		t.Fatalf("a dependency graph was treated as a flat list: %v", err)
	}
}

func TestManualUploadDoesNotExposeCoreValidationError(t *testing.T) {
	_, _, err := PrepareManualInput(t.Context(), []byte("http://user:PRIVATE@proxy.example.test:8080"), func(catalog.Node) error { return errors.New("PRIVATE: invalid core settings") })
	if err == nil || strings.Contains(err.Error(), "PRIVATE") {
		t.Fatal("core input escaped into an error")
	}
}
