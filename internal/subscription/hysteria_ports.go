package subscription

import (
	"net/url"
	"strconv"
	"strings"
	"time"
)

func applySingBoxHysteriaHop(query url.Values, raw map[string]any) error {
	var ports string
	switch list := raw["server_ports"].(type) {
	case nil:
		return nil
	case string:
		ports = list
	case []any:
		if len(list) == 0 {
			return nil
		}
		ports = listValue(list)
	default:
		return invalidProtocol("Hysteria 2 port hopping")
	}
	// sing-box allows the upper bound to be omitted, meaning port 65535.
	// Keep the validation for explicit ranges and reserved port zero.
	ranges := strings.Split(ports, ",")
	for i, portRange := range ranges {
		if portRange = strings.TrimSpace(portRange); strings.HasSuffix(portRange, ":") {
			ranges[i] = portRange + "65535"
		}
	}
	normalized, _, ok := hysteriaPorts(strings.Join(ranges, ","))
	if !ok {
		return invalidProtocol("Hysteria 2 port hopping")
	}
	query.Set("ports", normalized)
	if !strings.ContainsAny(normalized, "-,") {
		return nil
	}

	minimum, err := hysteriaHopSeconds(firstNonEmpty(value(raw, "hop_interval"), "30s"))
	if err != nil {
		return err
	}
	interval := minimum
	if upper := value(raw, "hop_interval_max"); upper != "" {
		maximum, err := hysteriaHopSeconds(upper)
		if err != nil {
			return err
		}
		interval += "-" + maximum
	}
	query.Set("hop-interval", interval)
	return nil
}

func hysteriaHopSeconds(value string) (string, error) {
	duration, err := time.ParseDuration(value)
	if err != nil || duration <= 0 || duration%time.Second != 0 {
		return "", invalidProtocol("Hysteria 2 hop interval")
	}
	return strconv.FormatInt(int64(duration/time.Second), 10), nil
}

// net/url only admits numeric authority ports. Preserve Hysteria's list or
// range before parsing the remainder with net/url.
func hysteriaLinkURL(link string) (*url.URL, string, error) {
	scheme, rest, found := strings.Cut(link, "://")
	if !found {
		return nil, "", invalidProtocol("Hysteria 2")
	}
	end := len(rest)
	if next := strings.IndexAny(rest, "/?#"); next >= 0 {
		end = next
	}
	authority := rest[:end]
	hostStart := strings.LastIndexByte(authority, '@') + 1
	portSearchStart := hostStart
	if strings.HasPrefix(authority[hostStart:], "[") {
		closeBracket := strings.IndexByte(authority[hostStart:], ']')
		if closeBracket < 0 {
			return nil, "", invalidProtocol("Hysteria 2")
		}
		portSearchStart += closeBracket + 1
	}
	ports := ""
	if separator := strings.IndexByte(authority[portSearchStart:], ':'); separator >= 0 {
		colon := portSearchStart + separator
		list := authority[colon+1:]
		if strings.ContainsAny(list, ",-:") {
			var first string
			var ok bool
			ports, first, ok = hysteriaPorts(list)
			if !ok {
				return nil, "", invalidProtocol("Hysteria 2 port hopping")
			}
			link = scheme + "://" + authority[:colon+1] + first + rest[end:]
		}
	}
	u, err := url.Parse(link)
	return u, ports, err
}

func hysteriaPorts(raw string) (ports, first string, ok bool) {
	parts := strings.Split(strings.ReplaceAll(raw, ":", "-"), ",")
	if len(parts) > 256 {
		return "", "", false
	}
	for index, part := range parts {
		lower, upper, ranged := strings.Cut(strings.TrimSpace(part), "-")
		start, err := strconv.ParseUint(lower, 10, 16)
		if err != nil || start == 0 {
			return "", "", false
		}
		parts[index] = strconv.FormatUint(start, 10)
		if index == 0 {
			first = parts[index]
		}
		if ranged {
			end, err := strconv.ParseUint(upper, 10, 16)
			if err != nil || end < start {
				return "", "", false
			}
			parts[index] += "-" + strconv.FormatUint(end, 10)
		}
	}
	return strings.Join(parts, ","), first, true
}

func hysteriaHopSettings(query url.Values, authorityPorts string) (map[string]any, string, error) {
	ports := authorityPorts
	interval := firstNonEmpty(query.Get("hop-interval"), "30")
	for _, field := range []string{"ports", "mport", "hop-interval"} {
		if len(query[field]) > 1 {
			return nil, "", invalidProtocol("Hysteria 2 port hopping")
		}
	}
	for _, field := range []string{"ports", "mport"} {
		raw := query.Get(field)
		if raw == "" {
			continue
		}
		normalized, _, ok := hysteriaPorts(raw)
		if !ok || ports != "" && ports != normalized {
			return nil, "", invalidProtocol("Hysteria 2 port hopping")
		}
		ports = normalized
	}
	if !strings.ContainsAny(ports, "-,") {
		return nil, ports, nil
	}
	lower, upper, ranged := strings.Cut(interval, "-")
	minimum, err := strconv.ParseUint(lower, 10, 31)
	if err != nil || minimum < 5 {
		return nil, "", invalidProtocol("Hysteria 2 hop interval")
	}
	interval = strconv.FormatUint(minimum, 10)
	if ranged {
		maximum, err := strconv.ParseUint(upper, 10, 31)
		if err != nil || maximum < minimum {
			return nil, "", invalidProtocol("Hysteria 2 hop interval")
		}
		interval += "-" + strconv.FormatUint(maximum, 10)
	}
	first := ports[:strings.IndexAny(ports, "-,")]
	return map[string]any{"remotePorts": ports, "interval": interval}, first, nil
}
