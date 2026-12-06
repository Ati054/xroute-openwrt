package xray

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"

	"github.com/Ati054/xroute-openwrt/internal/catalog"
	"github.com/Ati054/xroute-openwrt/internal/outbounddefinition"
	"github.com/Ati054/xroute-openwrt/internal/sip003"
)

func renderNativeOutbound(node catalog.Node, definition string) (json.RawMessage, error) {
	sum := sha256.Sum256([]byte(definition))
	if len(definition) > 64<<10 || node.Settings["native_outbound_sha256"] != hex.EncodeToString(sum[:]) {
		return nil, errors.New("native outbound does not match its catalog")
	}
	raw, err := outbounddefinition.Decode([]byte(definition))
	if err != nil || sip003.ContainsMetadata(raw) {
		return nil, errors.New("invalid native outbound")
	}
	expected := node.Protocol
	if expected == "hysteria2" {
		expected = "hysteria"
	}
	protocol, _ := raw["protocol"].(string)
	_, tagged := raw["tag"]
	if protocol != expected || tagged {
		return nil, errors.New("invalid native outbound identity")
	}
	refs, err := outbounddefinition.References(raw)
	if err != nil || len(refs) != 0 || outbounddefinition.UsesLocalXDrive(raw) {
		return nil, errors.New("native outbound references a resource outside its profile")
	}
	return json.RawMessage(definition), nil
}
