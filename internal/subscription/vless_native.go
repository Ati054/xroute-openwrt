package subscription

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"maps"
	"net/url"
	"strconv"
	"strings"

	"github.com/Ati054/xroute-openwrt/internal/outbounddefinition"
	"github.com/xtls/xray-core/infra/conf"
)

// Keep Xray-specific link values in the private native definition. The
// ordinary parser still validates the endpoint, identity and common settings.
func parseVLESSSubscriptionNode(link string) (map[string]any, error) {
	parsed, err := url.Parse(link)
	if err != nil {
		return nil, invalidProtocol("VLESS")
	}
	query, err := url.ParseQuery(parsed.RawQuery)
	if err != nil {
		return nil, invalidProtocol("VLESS")
	}
	network := strings.ToLower(query.Get("type"))
	kcp := network == "kcp" || network == "mkcp"
	encryption := query.Get("encryption")
	pq := encryption != "" && encryption != "none"
	advanced := kcp || pq || query.Has("extra") || query.Has("fm") || query.Get("ech") != ""
	if !advanced {
		node, uuid, err := parseVLESSNode(parsed, query, "node", true)
		if err != nil {
			return nil, err
		}
		node["_uuid"] = uuid
		return node, nil
	}
	for _, field := range []string{"type", "encryption", "extra", "fm", "ech", "mtu", "tti", "seed", "headerType"} {
		if len(query[field]) > 1 {
			return nil, invalidProtocol("VLESS")
		}
	}
	if pq && !strings.HasPrefix(encryption, "mlkem768x25519plus.") {
		return nil, errors.New("unsupported VLESS encryption")
	}
	baseQuery := maps.Clone(query)
	for _, field := range []string{"extra", "fm", "ech"} {
		baseQuery.Del(field)
	}
	if pq {
		baseQuery.Del("encryption")
	}
	if kcp {
		baseQuery.Set("type", "tcp")
	}
	node, uuid, err := parseVLESSNode(parsed, baseQuery, "node", true)
	if err != nil {
		return nil, err
	}
	stream, err := outbounddefinition.ClientStream(node)
	if err != nil {
		return nil, err
	}
	if kcp {
		settings := map[string]any{}
		if query.Has("seed") {
			settings["seed"] = query.Get("seed")
		}
		if query.Has("headerType") {
			settings["header"] = map[string]any{"type": query.Get("headerType")}
		}
		for _, field := range []string{"mtu", "tti"} {
			if query.Has(field) {
				n, err := strconv.ParseUint(query.Get(field), 10, 32)
				if err != nil {
					return nil, invalidProtocol("VLESS mKCP")
				}
				settings[field] = n
			}
		}
		stream["network"], stream["kcpSettings"] = "kcp", settings
	}
	if raw := query.Get("extra"); raw != "" {
		extra, err := checkedLinkOptions(raw, new(conf.SplitHTTPConfig))
		if err != nil || network != "xhttp" || extra["extra"] != nil {
			return nil, invalidProtocol("VLESS XHTTP")
		}
		object(stream["xhttpSettings"])["extra"] = extra
	}
	if raw := query.Get("fm"); raw != "" {
		mask, err := checkedLinkOptions(raw, new(conf.FinalMask))
		if err != nil {
			return nil, invalidProtocol("VLESS FinalMask")
		}
		stream["finalmask"] = mask
	}
	if ech := query.Get("ech"); ech != "" {
		if stream["security"] != "tls" {
			return nil, invalidProtocol("VLESS ECH")
		}
		if !strings.Contains(ech, "://") {
			config, err := base64.StdEncoding.DecodeString(ech)
			if err != nil || !validECHConfigList(config) {
				return nil, invalidProtocol("VLESS ECH")
			}
		}
		object(stream["tlsSettings"])["echConfigList"] = ech
	}
	account := map[string]any{"address": node["server"], "port": node["server_port"], "id": uuid, "encryption": firstNonEmpty(encryption, "none")}
	if node["flow"] != nil {
		account["flow"] = node["flow"]
	}
	definition := map[string]any{"protocol": "vless", "settings": account, "streamSettings": stream}
	native, _, err := nativeStructuredNode(definition)
	if err != nil {
		return nil, err
	}
	node["_uuid"] = uuid
	node["_native_outbound"] = native["_native_outbound"]
	node["native_outbound_sha256"] = native["native_outbound_sha256"]
	if kcp {
		node["transport"] = native["transport"]
	}
	return node, nil
}

func checkedLinkOptions(raw string, options any) (map[string]any, error) {
	if len(raw) > 64<<10 {
		return nil, errStructuredUnsupported
	}
	fields, err := outbounddefinition.Decode([]byte(raw))
	if err != nil {
		return nil, err
	}
	decoder := json.NewDecoder(strings.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(options); err != nil {
		return nil, err
	}
	return fields, nil
}
