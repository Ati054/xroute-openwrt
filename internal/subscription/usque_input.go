package subscription

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/pem"
	"net/netip"
	"strings"
)

// usqueOutbound imports an already enrolled WARP MASQUE device. Account
// metadata is deliberately excluded from the private Xray definition.
func usqueOutbound(raw map[string]any) (map[string]any, bool, error) {
	if raw["private_key"] == nil || raw["endpoint_pub_key"] == nil {
		return nil, false, nil
	}
	if value(raw, "protocol", "type") != "" || raw["outbounds"] != nil || raw["routing"] != nil {
		return nil, true, invalidProtocol("WARP MASQUE")
	}
	private := value(raw, "private_key")
	public := value(raw, "endpoint_pub_key")
	keyDER, err := decodeSubscriptionBase64(private)
	if err != nil {
		return nil, true, invalidProtocol("WARP MASQUE")
	}
	key, err := x509.ParseECPrivateKey(keyDER)
	if err != nil {
		parsed, _ := x509.ParsePKCS8PrivateKey(keyDER)
		key, _ = parsed.(*ecdsa.PrivateKey)
	}
	if key == nil || key.Curve != elliptic.P256() || public == "" {
		return nil, true, invalidProtocol("WARP MASQUE")
	}
	var publicDER []byte
	if block, rest := pem.Decode([]byte(public)); block != nil && block.Type == "PUBLIC KEY" && strings.TrimSpace(string(rest)) == "" {
		publicDER = block.Bytes
	} else {
		publicDER, _ = decodeSubscriptionBase64(public)
	}
	parsed, err := x509.ParsePKIXPublicKey(publicDER)
	server, _ := parsed.(*ecdsa.PublicKey)
	if err != nil || server == nil || server.Curve != elliptic.P256() {
		return nil, true, invalidProtocol("WARP MASQUE")
	}
	var endpoint string
	for _, field := range []string{"endpoint_v4", "endpoint_v6"} {
		input := value(raw, field)
		if input == "" {
			continue
		}
		ip, err := netip.ParseAddr(input)
		if err != nil || ip.Zone() != "" || !ip.IsGlobalUnicast() || (field == "endpoint_v4") != ip.Is4() {
			return nil, true, invalidProtocol("WARP MASQUE")
		}
		if endpoint == "" {
			endpoint = ip.String()
		}
	}
	var addresses []string
	for _, field := range []string{"ipv4", "ipv6"} {
		input := value(raw, field)
		if input == "" {
			continue
		}
		ip, err := netip.ParseAddr(input)
		if err != nil && strings.Contains(input, "/") {
			prefix, prefixErr := netip.ParsePrefix(input)
			ip, err = prefix.Addr(), prefixErr
		}
		if err != nil || ip.Zone() != "" || !ip.IsGlobalUnicast() || (field == "ipv4") != ip.Is4() {
			return nil, true, invalidProtocol("WARP MASQUE")
		}
		addresses = append(addresses, netip.PrefixFrom(ip, ip.BitLen()).String())
	}
	if endpoint == "" || len(addresses) == 0 {
		return nil, true, invalidProtocol("WARP MASQUE")
	}
	return map[string]any{
		"tag": "Cloudflare WARP", "protocol": "masque",
		"settings": map[string]any{"address": endpoint, "port": 443},
		"streamSettings": map[string]any{
			"network": "masque", "security": "tls",
			"tlsSettings": map[string]any{"serverName": "consumer-masque.cloudflareclient.com", "alpn": []string{"h3"}},
			"masqueSettings": map[string]any{"host": "cloudflareaccess.com", "warp": map[string]any{
				"privateKey": private, "publicKey": public, "address": addresses,
			}},
		},
	}, true, nil
}
