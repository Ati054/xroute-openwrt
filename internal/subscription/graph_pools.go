package subscription

import (
	"encoding/json"
	"math"
	"strconv"
	"time"

	"github.com/Ati054/xroute-openwrt/internal/connectioncatalog"
)

func importedPoolOptions(raw map[string]any, mode string, resolve func(string) (string, error)) (connectioncatalog.PoolOptions, error) {
	p := connectioncatalog.PoolOptions{Mode: mode, Dialect: "clash"}
	if value(raw, "type") == "selector" || value(raw, "type") == "urltest" {
		p.Dialect = "sing-box"
	}
	allowed := map[string]bool{}
	for _, s := range []string{"name", "tag", "type", "proxies", "outbounds", "use", "default", "default-selected", "url", "interval", "tolerance", "lazy", "timeout", "max-failed-times", "disable-udp", "idle_timeout", "interrupt_exist_connections", "expected-status", "hidden", "icon", "_display_name"} {
		allowed[s] = true
	}
	for key := range raw {
		if !allowed[key] {
			return p, graphFailure("unrepresented-pool-option")
		}
	}
	for key, dst := range map[string]*string{"url": &p.ProbeURL, "expected-status": &p.ExpectedStatus} {
		if item, exists := raw[key]; exists {
			if key == "expected-status" {
				if n, ok := poolInteger(item); ok {
					if n > 599 {
						return p, graphFailure("invalid-pool-option")
					}
					*dst = strconv.FormatUint(n, 10)
					continue
				}
			}
			s, ok := item.(string)
			if !ok {
				return p, graphFailure("invalid-pool-option")
			}
			*dst = s
		}
	}
	for key, dst := range map[string]**uint32{"tolerance": &p.ToleranceMS, "timeout": &p.TimeoutMS, "max-failed-times": &p.MaxFailures} {
		if item, exists := raw[key]; exists {
			n, ok := poolInteger(item)
			if !ok || n > math.MaxUint32 {
				return p, graphFailure("invalid-pool-option")
			}
			v := uint32(n)
			*dst = &v
		}
	}
	for key, dst := range map[string]**int64{"interval": &p.IntervalMS, "idle_timeout": &p.IdleTimeoutMS} {
		if item, exists := raw[key]; exists {
			var ms int64
			if p.Dialect == "sing-box" {
				s, ok := item.(string)
				if !ok {
					return p, graphFailure("invalid-pool-duration")
				}
				if s != "" {
					d, err := time.ParseDuration(s)
					if err != nil || d < 0 || d%time.Millisecond != 0 {
						return p, graphFailure("invalid-pool-duration")
					}
					ms = d.Milliseconds()
				}
			} else {
				n, ok := poolInteger(item)
				if !ok || n > math.MaxInt64/1000 {
					return p, graphFailure("invalid-pool-duration")
				}
				ms = int64(n) * 1000
			}
			*dst = &ms
		}
	}
	for key, dst := range map[string]*bool{"disable-udp": &p.DisableUDP, "interrupt_exist_connections": &p.InterruptExisting} {
		if item, exists := raw[key]; exists {
			v, ok := item.(bool)
			if !ok {
				return p, graphFailure("invalid-pool-option")
			}
			*dst = v
		}
	}
	if item, exists := raw["lazy"]; exists {
		v, ok := item.(bool)
		if !ok {
			return p, graphFailure("invalid-pool-option")
		}
		p.Lazy = &v
	}
	var preferred string
	for _, key := range []string{"default", "default-selected"} {
		if item, exists := raw[key]; exists {
			s, ok := item.(string)
			if !ok || preferred != "" && s != preferred {
				return p, graphFailure("invalid-pool-default")
			}
			preferred = s
		}
	}
	if preferred != "" {
		var err error
		p.Preferred, err = resolve(preferred)
		if err != nil {
			return p, err
		}
	}
	if p.Validate() != nil {
		return p, graphFailure("invalid-pool-option")
	}
	return p, nil
}

func poolInteger(raw any) (uint64, bool) {
	switch n := raw.(type) {
	case json.Number:
		v, err := strconv.ParseUint(string(n), 10, 64)
		return v, err == nil
	case int:
		if n >= 0 {
			return uint64(n), true
		}
	case uint64:
		return n, true
	case float64:
		if n >= 0 && n < math.MaxUint64 && n == math.Trunc(n) {
			return uint64(n), true
		}
	}
	return 0, false
}
