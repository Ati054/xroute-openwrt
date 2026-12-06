package subscription

// Split legacy native endpoint/account arrays before normalization. Every
// connection retains the complete native stream, mux and resolution settings;
// routing it through the URI adapter would lose those fields.
func splitNativeEndpoints(raw map[string]any) ([]map[string]any, bool, error) {
	kind := value(raw, "protocol")
	switch kind {
	case "vless", "vmess", "trojan", "shadowsocks", "http", "socks":
	default:
		return nil, false, nil
	}
	settings := object(raw["settings"])
	key := "servers"
	if kind == "vless" || kind == "vmess" {
		key = "vnext"
	}
	servers, ok := settings[key].([]any)
	if !ok || len(servers) == 0 {
		return nil, false, nil
	}
	multiple := len(servers) > 1
	for _, entry := range servers {
		server := object(entry)
		if server == nil {
			return nil, true, invalidProtocol("Native Xray")
		}
		if users, ok := server["users"].([]any); ok && len(users) > 1 {
			multiple = true
		}
	}
	if !multiple {
		return nil, false, nil
	}
	if settings["address"] != nil {
		return nil, true, invalidProtocol("Native Xray")
	}
	var result []map[string]any
	for _, entry := range servers {
		server := object(entry)
		users, hasUsers := server["users"].([]any)
		if hasUsers && len(users) == 0 {
			return nil, true, invalidProtocol("Native Xray")
		}
		count := 1
		if hasUsers {
			count = len(users)
		}
		for i := 0; i < count; i++ {
			node := make(map[string]any, len(raw))
			for field, item := range raw {
				if field != "settings" {
					node[field] = cloneJSONValue(item)
				}
			}
			copySettings := make(map[string]any, len(settings))
			for field, item := range settings {
				if field != key {
					copySettings[field] = cloneJSONValue(item)
				}
			}
			copyServer := make(map[string]any, len(server))
			for field, item := range server {
				if field != "users" {
					copyServer[field] = cloneJSONValue(item)
				}
			}
			if hasUsers {
				if object(users[i]) == nil {
					return nil, true, invalidProtocol("Native Xray")
				}
				copyServer["users"] = []any{cloneJSONValue(users[i])}
			}
			copySettings[key] = []any{copyServer}
			node["settings"] = copySettings
			result = append(result, node)
		}
	}
	return result, true, nil
}
