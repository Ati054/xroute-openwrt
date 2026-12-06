package capture

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"regexp"
	"slices"
)

var logicalNetwork = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_-]{0,31}$`)
var ErrSystemVPNUnavailable = errors.New("system VPN interface is unavailable")
var ipv4Broadcast = netip.AddrFrom4([4]byte{255, 255, 255, 255})

func ValidNetworkName(name string) bool { return logicalNetwork.MatchString(name) }

// ParseSystemVPNDNSAddress accepts bare unicast resolver addresses. A bare
// IPv6 link-local address is scoped to the selected tunnel at runtime.
func ParseSystemVPNDNSAddress(value string) (netip.Addr, bool) {
	address, err := netip.ParseAddr(value)
	if err != nil || address.Zone() != "" {
		return netip.Addr{}, false
	}
	address = address.Unmap()
	if address.IsLoopback() || address.IsMulticast() || address.IsUnspecified() || address == ipv4Broadcast ||
		address.Is4() && address.IsLinkLocalUnicast() {
		return netip.Addr{}, false
	}
	return address, true
}

// ResolveSystemVPN binds an explicit OpenWrt network to an active tunnel
// device. A physical WAN or a DNS resolver belonging to WAN cannot match it.
func ResolveSystemVPN(ctx context.Context, name string, configured []string) (SystemVPNBinding, error) {
	if !ValidNetworkName(name) {
		return SystemVPNBinding{}, ErrSystemVPNUnavailable
	}
	body := command(ctx, "/bin/ubus", "call", "network.interface."+name, "status")
	links := kernelLinks(ctx)
	kinds := activeVPNKinds(links)
	if err := ctx.Err(); err != nil {
		return SystemVPNBinding{}, err
	}
	// Some userspace VPN daemons create a tunnel without a netifd network.
	if body == nil && kinds[name] != "" {
		body, _ = json.Marshal(map[string]any{"up": true, "l3_device": name})
	}
	device, servers, err := parseSystemVPN(body, kinds, configured)
	if err != nil {
		return SystemVPNBinding{}, err
	}
	for _, link := range links {
		if link.name == device && link.index > 0 {
			return SystemVPNBinding{Device: device, Index: link.index, DNS: servers}, nil
		}
	}
	return SystemVPNBinding{}, ErrSystemVPNUnavailable
}

type SystemVPNBinding struct {
	Device string
	Index  int
	DNS    []string
}

func parseSystemVPN(body []byte, kinds map[string]string, configured []string) (string, []string, error) {
	var status struct {
		Up     bool   `json:"up"`
		Device string `json:"l3_device"`
	}
	if json.Unmarshal(body, &status) != nil || !status.Up || kinds[status.Device] == "" {
		return "", nil, ErrSystemVPNUnavailable
	}
	if len(configured) == 0 {
		return status.Device, nil, nil
	}
	var valid []string
	for _, server := range configured {
		address, ok := ParseSystemVPNDNSAddress(server)
		if !ok {
			return "", nil, errors.Join(ErrSystemVPNUnavailable, errors.New("VPN DNS address is invalid"))
		}
		if address.Is6() && address.IsLinkLocalUnicast() {
			address = address.WithZone(status.Device)
		}
		if ip := address.String(); !slices.Contains(valid, ip) {
			valid = append(valid, ip)
		}
		if len(valid) == 3 {
			break
		}
	}
	return status.Device, valid, nil
}
