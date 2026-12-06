package settings

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"sort"
	"strings"
)

// ReadSystemUCI uses one rpcd snapshot per package instead of spawning uci for
// every option. Large saved rule sets must not exhaust the startup deadline or
// mix values from different edits. LuCI supplies rpcd's UCI service.
func ReadSystemUCI(ctx context.Context) (Config, error) {
	config, _, err := readSystemUCI(ctx, false, false)
	return config, err
}

// RouteApplyRevision identifies the committed resproxy snapshot used to parse
// settings. Its private digest is never included in a status response.
type RouteApplyRevision struct {
	ID       string
	Disabled bool
	digest   [sha256.Size]byte
}

func (r RouteApplyRevision) Known() bool {
	return r.digest != [sha256.Size]byte{}
}

func (r RouteApplyRevision) Same(other RouteApplyRevision) bool {
	return r.Known() && r == other
}

// SnapshotRouteApplyRevision hashes the option values and section order of
// the resproxy package without retaining a second copy of UCI credentials.
func SnapshotRouteApplyRevision(sections map[string]map[string]any) RouteApplyRevision {
	main := sections["main"]
	if main == nil {
		return RouteApplyRevision{}
	}
	body, err := json.Marshal(sections)
	if err != nil {
		return RouteApplyRevision{}
	}
	id, _ := main["route_apply_id"].(string)
	return RouteApplyRevision{ID: id, Disabled: main["enabled"] == "0", digest: sha256.Sum256(body)}
}

func ReadCommittedRouteApply(ctx context.Context) (RouteApplyRevision, error) {
	sections, err := readUCIPackage(ctx, "resproxy")
	if err != nil {
		return RouteApplyRevision{}, err
	}
	return SnapshotRouteApplyRevision(sections), nil
}

func ReadSystemUCIWithRouteApply(ctx context.Context) (Config, RouteApplyRevision, error) {
	return readSystemUCI(ctx, false, true)
}

// Subscription preparation must also work while unrelated route/DNS forms
// are incomplete. It never needs or validates the runtime network settings.
func ReadSystemSubscriptions(ctx context.Context) (Config, error) {
	config, _, err := readSystemUCI(ctx, true, false)
	return config, err
}

// ReadExplicitWANResolver reads only the committed WAN DNS options. Xray uses
// this independently of the router's DNS when an active WAN has no peer DNS.
func ReadExplicitWANResolver(ctx context.Context) string {
	body, err := exec.CommandContext(ctx, "/bin/ubus", "call", "uci", "get", `{"config":"resproxy","section":"main"}`).Output()
	if err != nil {
		return ""
	}
	var reply struct {
		Values struct {
			Protocol string `json:"dns_direct_protocol"`
			Provider string `json:"dns_direct_provider"`
			URL      string `json:"dns_direct_url"`
		} `json:"values"`
	}
	if json.Unmarshal(body, &reply) != nil || reply.Values.Provider == "" && reply.Values.URL == "" {
		return ""
	}
	resolved, _ := resolveDNSProvider(reply.Values.Protocol, reply.Values.Provider, reply.Values.URL, true)
	return resolved
}

func readSystemUCI(ctx context.Context, subscriptionsOnly, identifyRouteApply bool) (Config, RouteApplyRevision, error) {
	snapshots := map[string]map[string]map[string]any{}
	packages := []string{"resproxy"}
	if !subscriptionsOnly {
		packages = append(packages, "network")
	}
	for _, name := range packages {
		sections, err := readUCIPackage(ctx, name)
		if err != nil {
			return Config{}, RouteApplyRevision{}, err
		}
		snapshots[name] = sections
	}
	get, err := snapshotGetter(snapshots)
	if err != nil {
		return Config{}, RouteApplyRevision{}, err
	}
	if subscriptionsOnly {
		config, err := ReadSubscriptionUCI(ctx, get)
		return config, RouteApplyRevision{}, err
	}
	config, err := ReadUCI(ctx, get)
	if identifyRouteApply {
		return config, SnapshotRouteApplyRevision(snapshots["resproxy"]), err
	}
	return config, RouteApplyRevision{}, err
}

func readUCIPackage(ctx context.Context, name string) (map[string]map[string]any, error) {
	request, _ := json.Marshal(map[string]string{"config": name})
	body, err := exec.CommandContext(ctx, "/bin/ubus", "call", "uci", "get", string(request)).Output()
	if err != nil {
		return nil, fmt.Errorf("read UCI package %s: %w", name, err)
	}
	return decodeUCIPackage(name, body)
}

// A file-backed UCI load leaves rpcd and command-line staging untouched.
func readCommittedUCIPackage(ctx context.Context, name string) (map[string]map[string]any, error) {
	const script = `import { cursor } from "uci";
		let sections = cursor().get_all(ARGV[0]);
		if (type(sections) != "object") exit(1);
		printf("%J", { values: sections });`
	body, err := exec.CommandContext(ctx, "/usr/bin/ucode", "-e", script, "/etc/config/"+name).Output()
	if err != nil {
		return nil, fmt.Errorf("read committed UCI package %s: %w", name, err)
	}
	return decodeUCIPackage(name, body)
}

func decodeUCIPackage(name string, body []byte) (map[string]map[string]any, error) {
	var reply struct {
		Values map[string]map[string]any `json:"values"`
	}
	if err := json.Unmarshal(body, &reply); err != nil {
		return nil, fmt.Errorf("decode UCI package %s: %w", name, err)
	}
	if len(reply.Values) == 0 {
		return nil, fmt.Errorf("empty UCI package %s", name)
	}
	return reply.Values, nil
}

func ReadSubscriptionUCI(ctx context.Context, get Getter) (Config, error) {
	if get == nil {
		return Config{}, errors.New("UCI getter is required")
	}
	return ReadUCI(ctx, func(ctx context.Context, key string) (string, error) {
		if strings.HasPrefix(key, "resproxy.@subscription[") {
			return get(ctx, key)
		}
		switch key {
		case "resproxy.main.enabled", "resproxy.main.subscription_url", "resproxy.main.provider_id", "resproxy.main.update_mode", "resproxy.main.update_interval_seconds", "resproxy.main.max_nodes":
			return get(ctx, key)
		default:
			return "", errors.New("runtime setting is not needed for subscription import")
		}
	})
}

func snapshotGetter(packages map[string]map[string]map[string]any) (Getter, error) {
	flat := map[string]string{}
	for name, sections := range packages {
		ordered := make([]string, 0, len(sections))
		for id, section := range sections {
			if _, ok := section[".index"].(float64); !ok {
				return nil, fmt.Errorf("UCI package %s lacks section order", name)
			}
			ordered = append(ordered, id)
		}
		sort.Slice(ordered, func(i, j int) bool {
			return sections[ordered[i]][".index"].(float64) < sections[ordered[j]][".index"].(float64)
		})
		counts := map[string]int{}
		for _, id := range ordered {
			section := sections[id]
			typ, ok := section[".type"].(string)
			if !ok || typ == "" {
				return nil, fmt.Errorf("UCI package %s lacks section type", name)
			}
			indexed := fmt.Sprintf("%s.@%s[%d]", name, typ, counts[typ])
			counts[typ]++
			for key, raw := range section {
				if strings.HasPrefix(key, ".") {
					continue
				}
				var value string
				switch raw := raw.(type) {
				case string:
					value = raw
				case []any:
					list := make([]string, len(raw))
					for i, item := range raw {
						text, ok := item.(string)
						if !ok {
							return nil, fmt.Errorf("UCI package %s has invalid list", name)
						}
						list[i] = text
					}
					value = strings.Join(list, " ")
				default:
					return nil, fmt.Errorf("UCI package %s has invalid option", name)
				}
				flat[name+"."+id+"."+key] = value
				flat[indexed+"."+key] = value
			}
		}
	}
	return func(ctx context.Context, key string) (string, error) {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		value, ok := flat[key]
		if !ok {
			return "", errors.New("missing UCI option")
		}
		return value, nil
	}, nil
}
