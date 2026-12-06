package xray

import (
	"errors"
	"regexp"
	"strings"

	"golang.org/x/net/idna"
)

// NormalizeRuleDomain accepts the same international hostnames as a browser.
// Explicit regex/keyword expressions retain their user-specified contents.
func NormalizeRuleDomain(value string) (string, error) {
	value = strings.TrimSpace(value)
	if len(value) > 4096 {
		return "", errors.New("domain expression is too large")
	}
	prefix, name := "", value
	if before, after, ok := strings.Cut(value, ":"); ok {
		switch strings.ToLower(before) {
		case "regexp", "keyword":
			if strings.EqualFold(before, "keyword") {
				for _, r := range after {
					if r > 127 {
						return "", errors.New("keyword uses ASCII; use full: or domain: for international domain names")
					}
				}
			}
			value = strings.ToLower(before) + ":" + after
			if !validRuleDomain(value) {
				return "", errors.New("invalid domain expression")
			}
			return value, nil
		case "full", "domain":
			prefix, name = strings.ToLower(before)+":", after
		default:
			return "", errors.New("unknown domain expression")
		}
	}
	suffix, wildcard := strings.CutPrefix(name, "*.")
	if wildcard && prefix != "" {
		return "", errors.New("use a bare wildcard domain")
	}
	ascii, err := idna.Lookup.ToASCII(strings.TrimSuffix(suffix, "."))
	if err != nil {
		return "", errors.New("invalid international domain name")
	}
	value = prefix + strings.ToLower(ascii)
	if !validRuleDomain(value) {
		return "", errors.New("invalid domain name")
	}
	if wildcard {
		return `regexp:^(?:[^.]+\.)+` + regexp.QuoteMeta(value) + `$`, nil
	}
	return value, nil
}
