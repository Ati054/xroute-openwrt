package xray

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/netip"
	"strings"

	"github.com/xtls/xray-core/infra/conf"
	"golang.org/x/crypto/curve25519"
)

// Admission reservation for a native netstack/Device, separate from JSON
// bookkeeping. This is an admission estimate, not a claim about measured RSS.
const ownedWGDeviceReservation int64 = 8 << 20

var ErrOwnedWireGuardConflict = errors.New("WireGuard identity is still owned by an incompatible path")
var ErrOwnedWireGuardCapacity = errors.New("WireGuard device resource budget exhausted")

// The wrapper has no provider options, destination override, DNS strategy or
// masks. Its only dialer is the retained physical carrier. Never inherit a
// finalRules/default network fallback into this generated hop.
func ownedWGWrapper(tag string) map[string]any {
	return map[string]any{
		"protocol":       "freedom",
		"settings":       map[string]any{"domainStrategy": "AsIs"},
		"streamSettings": map[string]any{"network": "raw", "sockopt": map[string]any{"domainStrategy": "AsIs", "dialerProxy": tag}},
	}
}

func ownedWGKey(value string) ([]byte, error) {
	normalized, err := conf.ParseWireGuardKey(value)
	if err != nil {
		return nil, errors.New("invalid WireGuard identity")
	}
	if decoded, err := hex.DecodeString(normalized); err == nil && len(decoded) == 32 {
		return decoded, nil
	}
	return nil, errors.New("invalid WireGuard identity")
}

// Normalize only settings the pinned native Device treats as identical.
// Other options and the rewritten transit remain part of the carrier identity.
func normalizeOwnedWGBody(body json.RawMessage) (json.RawMessage, []string, error) {
	var header struct {
		Protocol string `json:"protocol"`
	}
	if err := json.Unmarshal(body, &header); err != nil {
		return nil, nil, errors.New("invalid path definition")
	}
	if !strings.EqualFold(header.Protocol, "wireguard") {
		return body, nil, nil
	}
	out, _, err := canonicalPathOutbound(body)
	if err != nil {
		return nil, nil, err
	}
	settings, ok := out["settings"].(map[string]any)
	if !ok {
		return nil, nil, errors.New("invalid WireGuard settings")
	}
	normalize := func(object map[string]any, field string, required, private bool) error {
		name, err := ownedWGField(object, field)
		if err != nil {
			return err
		}
		if name == "" {
			if required {
				return errors.New("missing WireGuard identity")
			}
			return nil
		}
		value, ok := object[name].(string)
		if !ok {
			return errors.New("invalid WireGuard identity")
		}
		if value == "" && !required {
			delete(object, name)
			return nil
		}
		key, err := ownedWGKey(value)
		if err != nil {
			return err
		}
		if private {
			if bytes.Equal(key, make([]byte, 32)) {
				return errors.New("WireGuard private key is disabled")
			}
			key[0] &= 248
			key[31] &= 127
			key[31] |= 64
		}
		delete(object, name)
		object[field] = hex.EncodeToString(key)
		return nil
	}
	if err := normalize(settings, "secretKey", true, true); err != nil {
		return nil, nil, err
	}
	if err := normalizeOwnedWGDeviceSettings(settings); err != nil {
		return nil, nil, err
	}
	peers, ok := settings["peers"].([]any)
	if !ok || len(peers) == 0 {
		return nil, nil, errors.New("WireGuard path has no peer")
	}
	for _, value := range peers {
		peer, ok := value.(map[string]any)
		if !ok {
			return nil, nil, errors.New("invalid WireGuard peer")
		}
		if err := normalize(peer, "publicKey", true, false); err != nil {
			return nil, nil, err
		}
		if err := normalize(peer, "preSharedKey", false, false); err != nil {
			return nil, nil, err
		}
		if err := omitOwnedWGDefaults(peer, "keepAlive", 0); err != nil {
			return nil, nil, err
		}
	}
	normalized, err := json.Marshal(out)
	if err != nil {
		return nil, nil, errors.New("invalid WireGuard settings")
	}
	families, err := ownedWGFamily(normalized)
	return normalized, families, err
}

func ownedWGField(object map[string]any, field string) (string, error) {
	name := ""
	for key := range object {
		if !strings.EqualFold(key, field) {
			continue
		}
		if name != "" {
			return "", errors.New("ambiguous WireGuard setting")
		}
		name = key
	}
	return name, nil
}

func omitOwnedWGDefaults(object map[string]any, field string, defaults ...int64) error {
	name, err := ownedWGField(object, field)
	if err != nil || name == "" {
		return err
	}
	if number, ok := object[name].(json.Number); ok {
		if value, err := number.Int64(); err == nil {
			for _, equivalent := range defaults {
				if value == equivalent {
					delete(object, name)
					return nil
				}
			}
		}
	}
	return nil
}

func normalizeOwnedWGDeviceSettings(settings map[string]any) error {
	// Match the pinned core's default MTU. The absence of a keepalive, a
	// zero keepalive and an empty PSK similarly produce no corresponding UAPI.
	if err := omitOwnedWGDefaults(settings, "mtu", 0, 1420); err != nil {
		return err
	}
	name, err := ownedWGField(settings, "address")
	if err != nil || name == "" {
		return err
	}
	addresses, ok := settings[name].([]any)
	if !ok {
		return nil
	}
	for i, raw := range addresses {
		value, ok := raw.(string)
		if !ok {
			return errors.New("invalid WireGuard local address")
		}
		if addr, err := netip.ParseAddr(value); err == nil {
			addresses[i] = addr.String()
			continue
		}
		prefix, err := netip.ParsePrefix(value)
		if err != nil {
			return errors.New("invalid WireGuard local address")
		}
		// Xray deliberately passes prefix.Addr() to either tunnel backend.
		addresses[i] = prefix.Addr().String()
	}
	delete(settings, name)
	settings["address"] = addresses
	return nil
}

// A peer can roam between endpoints. Two Devices using the same local public
// identity and any overlapping remote peer cannot run independently, even if
// their MTU, PSK, address, transit or allowed-IP configuration differs.
func ownedWGFamily(body json.RawMessage) ([]string, error) {
	var out struct {
		Protocol string          `json:"protocol"`
		Settings json.RawMessage `json:"settings"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, errors.New("invalid path definition")
	}
	if !strings.EqualFold(out.Protocol, "wireguard") {
		return nil, nil
	}
	var settings struct {
		SecretKey string `json:"secretKey"`
		Peers     []struct {
			PublicKey string `json:"publicKey"`
		} `json:"peers"`
	}
	if err := json.Unmarshal(out.Settings, &settings); err != nil {
		return nil, errors.New("invalid WireGuard settings")
	}
	secret, err := ownedWGKey(settings.SecretKey)
	if err != nil {
		return nil, err
	}
	if bytes.Equal(secret, make([]byte, 32)) {
		return nil, errors.New("WireGuard private key is disabled")
	}
	public, err := curve25519.X25519(secret, curve25519.Basepoint)
	if err != nil {
		return nil, errors.New("invalid WireGuard identity")
	}
	if len(settings.Peers) == 0 {
		return nil, errors.New("WireGuard path has no peer")
	}
	families := make([]string, 0, len(settings.Peers))
	seen := map[string]bool{}
	for _, peer := range settings.Peers {
		key, err := ownedWGKey(peer.PublicKey)
		if err != nil {
			return nil, err
		}
		material := append(append([]byte{}, public...), key...)
		digest := sha256.Sum256(material)
		family := hex.EncodeToString(digest[:])
		if !seen[family] {
			families = append(families, family)
			seen[family] = true
		}
	}
	return families, nil
}

func (r *OwnedRuntime) wgIdleLocked(entry *ownedRuntimeEntry) bool {
	if !entry.anchor || entry.refs != 1 || entry.retiring || entry.finishing || entry.err != nil {
		return false
	}
	select {
	case <-entry.ready:
		return true
	default:
		return false
	}
}

func (r *OwnedRuntime) touchWGEntryLocked(entry *ownedRuntimeEntry) {
	if entry.anchor {
		r.wgUseSequence++
		entry.lastUsed = r.wgUseSequence
	}
}

// Called under mu; cleanup and any wait happen outside it. The family and
// memory reservation survive this transition through terminal drain and ACK.
func (r *OwnedRuntime) retireWGAnchorLocked(entry *ownedRuntimeEntry) bool {
	if !r.wgIdleLocked(entry) {
		return false
	}
	entry.anchor = false
	entry.refs--
	entry.retiring = true
	return true
}

func (r *OwnedRuntime) wgAdmissionLocked(families []string) (*ownedRuntimeEntry, error) {
	for _, family := range families {
		if old := r.wgFamilies[family]; old != nil {
			if old.retiring || old.finishing || r.wgIdleLocked(old) {
				return old, nil
			}
			return nil, ErrOwnedWireGuardConflict
		}
	}
	if ownedWGDeviceReservation <= r.statefulLimit-r.statefulUsed {
		return nil, nil
	}
	var oldest *ownedRuntimeEntry
	for entry := range r.live {
		if r.wgIdleLocked(entry) && (oldest == nil || entry.lastUsed < oldest.lastUsed) {
			oldest = entry
		}
	}
	if oldest != nil {
		return oldest, nil
	}
	return nil, ErrOwnedWireGuardCapacity
}
