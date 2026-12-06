package subscription

// Legacy flat import must never erase a dependency and publish direct nodes.
// The graph importer resolves these fields before invoking the flat adapter.
func hasStructuredDependency(raw map[string]any) bool {
	if value(raw, "detour", "dialer-proxy") != "" || value(object(raw["proxySettings"]), "tag") != "" {
		return true
	}
	return value(object(object(raw["streamSettings"])["sockopt"]), "dialerProxy") != ""
}

// The first entry is the main stream. XHTTP may carry a second connection in
// either transport alias and inside its extra object. The graph represents
// one transit for the whole connection, so an explicit different one cannot
// be silently replaced.
func graphStreamSockets(raw map[string]any) []map[string]any {
	queue := []map[string]any{object(raw["streamSettings"])}
	var sockets []map[string]any
	for len(queue) != 0 {
		stream := queue[0]
		queue = queue[1:]
		sockets = append(sockets, object(stream["sockopt"]))
		for _, key := range []string{"xhttpSettings", "splithttpSettings"} {
			xhttp := object(stream[key])
			for _, settings := range []map[string]any{xhttp, object(xhttp["extra"])} {
				if download := object(settings["downloadSettings"]); download != nil {
					queue = append(queue, download)
				}
			}
		}
	}
	return sockets
}
