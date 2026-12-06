package xray

import (
	"encoding/json"
	"strings"
	"testing"
)

func pathFixture(t *testing.T, host, transit string) PathHandler {
	t.Helper()
	out := map[string]any{"protocol": "socks", "settings": map[string]any{"address": host, "port": 1080, "user": "user", "pass": "PRIVATE"}}
	if transit != "" {
		out["streamSettings"] = map[string]any{"sockopt": map[string]any{"dialerProxy": transit}}
	}
	body, _ := json.Marshal(out)
	tag, err := PathTag(body)
	if err != nil {
		t.Fatal(err)
	}
	return PathHandler{Tag: tag, Definition: body}
}

func TestPathDefinitionVersionsParentsAndValidatesBeforeMutation(t *testing.T) {
	first := pathFixture(t, "first.example.test", "")
	second := pathFixture(t, "second.example.test", first.Tag)
	root := pathFixture(t, "exit.example.test", second.Tag)
	body, err := EncodePath(root.Definition, []PathHandler{first, second})
	if err != nil {
		t.Fatal(err)
	}
	out, deps, err := DecodePath(body)
	if err != nil || out["protocol"] != "socks" || len(deps) != 2 {
		t.Fatal("path decode failed", err)
	}
	changed := pathFixture(t, "first-new.example.test", "")
	secondChanged := pathFixture(t, "second.example.test", changed.Tag)
	rootChanged := pathFixture(t, "exit.example.test", secondChanged.Tag)
	if rootChanged.Tag == root.Tag || secondChanged.Tag == second.Tag {
		t.Fatal("parent change failed to version descendants")
	}
	for _, parents := range [][]PathHandler{{second, first}, {first}, {first, first, second}, {first, second, changed}} {
		if _, err := EncodePath(root.Definition, parents); err == nil || strings.Contains(err.Error(), "PRIVATE") {
			t.Fatal("invalid path accepted or leaked")
		}
	}
	wrong := first
	wrong.Tag = "xroute-path-" + strings.Repeat("0", 64)
	if _, err := EncodePath(root.Definition, []PathHandler{wrong, second}); err == nil {
		t.Fatal("substituted dependency accepted")
	}
	if _, deps, err := DecodePath(first.Definition); err != nil || len(deps) != 0 {
		t.Fatal("bare connection compatibility lost", err)
	}
}

func TestPathRejectsHiddenBareDependenciesAndJSONAliases(t *testing.T) {
	for _, body := range []string{
		`{"protocol":"socks","streamSettings":{"sockopt":{"dialerProxy":"hidden"}}}`,
		`{"protocol":"vless","streamSettings":{"xhttpSettings":{"downloadSettings":{"sockopt":{"dialerProxy":"hidden"}}}}}`,
		`{"protocol":"vless","streamSettings":{"xhttpSettings":{"extra":{"downloadSettings":{"sockopt":{"dialerProxy":"hidden"}}}}}}`,
		`{"protocol":"vless","ProxySettings":{"tag":"hidden"}}`,
		`{"protocol":"vless","streamSettings":{"sockopt":{"DialerProxy":"hidden"}}}`,
		`{"protocol":"vless","protocol":"http"}`,
	} {
		if _, _, err := DecodePath(json.RawMessage(body)); err == nil {
			t.Fatal("hidden or ambiguous path accepted", body)
		}
		if _, err := EncodePath(json.RawMessage(body), nil); err == nil {
			t.Fatal("encoder skipped bare path validation", body)
		}
	}
}
