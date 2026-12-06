package subscription

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/base64"
	"net"
	"net/netip"
	"strconv"
)

func (config warpConfig) masqueProfile(key *ecdsa.PrivateKey) (map[string]any, error) {
	if len(config.Peers) != 1 {
		return nil, errWarpProfile
	}
	peer := config.Peers[0]
	v4, v6 := "", ""
	if peer.Endpoint.V4 != "" {
		ip, err := warpMASQUEAddress(peer.Endpoint.V4, true)
		if err != nil {
			return nil, err
		}
		v4 = ip
	}
	if peer.Endpoint.V6 != "" {
		ip, err := warpMASQUEAddress(peer.Endpoint.V6, false)
		if err != nil {
			return nil, err
		}
		v6 = ip
	}
	privateDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, errWarpProfile
	}
	addresses := config.Interface.Addresses
	profile, ok, err := usqueOutbound(map[string]any{
		"private_key": base64.StdEncoding.EncodeToString(privateDER), "endpoint_pub_key": peer.PublicKey,
		"endpoint_v4": v4, "endpoint_v6": v6, "ipv4": addresses.V4, "ipv6": addresses.V6,
	})
	if !ok || err != nil {
		return nil, errWarpProfile
	}
	return profile, nil
}

func warpMASQUEAddress(endpoint string, ipv4 bool) (string, error) {
	host, port, err := net.SplitHostPort(endpoint)
	if err != nil {
		host = endpoint
	} else if port != "0" && port != "443" {
		return "", errWarpProfile
	}
	ip, err := netip.ParseAddr(host)
	if err != nil || ip.Is4() != ipv4 || ip.Zone() != "" || !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return "", errWarpProfile
	}
	return ip.String(), nil
}

func (config warpConfig) wireguardProfile(key *ecdh.PrivateKey) (map[string]any, error) {
	if len(config.Peers) != 1 {
		return nil, errWarpProfile
	}
	peer := config.Peers[0]
	server, port, err := peer.Endpoint.wireguard()
	if err != nil {
		return nil, err
	}
	public, err := base64.StdEncoding.Strict().DecodeString(peer.PublicKey)
	if err != nil || len(public) != 32 {
		return nil, errWarpProfile
	}
	var addresses []any
	for _, raw := range []string{config.Interface.Addresses.V4, config.Interface.Addresses.V6} {
		if raw == "" {
			continue
		}
		ip, err := netip.ParseAddr(raw)
		if err != nil {
			prefix, prefixErr := netip.ParsePrefix(raw)
			ip, err = prefix.Addr(), prefixErr
		}
		if err != nil || ip.Zone() != "" || !ip.IsGlobalUnicast() {
			return nil, errWarpProfile
		}
		addresses = append(addresses, netip.PrefixFrom(ip, ip.BitLen()).String())
	}
	private := key.Bytes()
	private[0] &= 248
	private[31] = (private[31] & 127) | 64
	profile := map[string]any{
		"type": "wireguard", "tag": "Cloudflare WARP",
		"server": server, "server_port": port,
		"private_key": base64.StdEncoding.EncodeToString(private), "peer_public_key": peer.PublicKey,
		"local_address": addresses, "allowed_ips": []any{"0.0.0.0/0", "::/0"}, "mtu": 1280,
	}
	if config.ClientID != "" {
		reserved, err := base64.StdEncoding.Strict().DecodeString(config.ClientID)
		if err != nil || len(reserved) != 3 {
			return nil, errWarpProfile
		}
		profile["reserved"] = config.ClientID
	}
	return translateWireGuardProfile(profile)
}

func (endpoint warpEndpoint) wireguard() (string, int, error) {
	value := firstNonEmpty(endpoint.Host, endpoint.V4, endpoint.V6)
	host, port, err := net.SplitHostPort(value)
	if err != nil {
		host, port = value, "0"
	}
	if !validReserveHost(host) {
		return "", 0, errWarpProfile
	}
	if addr, err := netip.ParseAddr(host); err == nil && (!addr.IsGlobalUnicast() || addr.IsPrivate()) {
		return "", 0, errWarpProfile
	}
	if port == "0" && len(endpoint.Ports) > 0 {
		port = strconv.Itoa(endpoint.Ports[0])
	} else if port == "0" {
		port = "2408"
	}
	number, err := strconv.ParseUint(port, 10, 16)
	if err != nil || number == 0 {
		return "", 0, errWarpProfile
	}
	return host, int(number), nil
}
