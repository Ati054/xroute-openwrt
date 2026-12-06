package rulesets

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
)

const MaxExternalLists = 8
const maxExternalBytes = 512 << 10

type ExternalList struct {
	Domains []string `json:"domains,omitempty"`
	CIDRs   []string `json:"cidrs,omitempty"`
}

func ExternalKey(address string) (string, error) {
	parsed, err := url.Parse(address)
	if err != nil || len(address) > 2048 || parsed.Scheme != "https" || parsed.Hostname() == "" || parsed.User != nil || parsed.Fragment != "" {
		return "", errors.New("enter an HTTPS rule-list URL")
	}
	return validExternalHash(address), nil
}

func validExternalHash(address string) string {
	sha := sha256.Sum256([]byte(address))
	return hex.EncodeToString(sha[:])
}

func FetchExternal(ctx context.Context, client *http.Client, address string, domain, network func(string) (string, error)) (ExternalList, error) {
	var list ExternalList
	if _, err := ExternalKey(address); err != nil {
		return list, err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return list, errors.New("invalid rule-list request")
	}
	response, err := client.Do(request)
	if err != nil {
		return list, errors.New("could not download the rule list")
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK || response.ContentLength > maxExternalBytes {
		return list, errors.New("rule list is unavailable or too large")
	}
	reader := &io.LimitedReader{R: response.Body, N: maxExternalBytes + 1}
	scanner := bufio.NewScanner(reader)
	scanner.Buffer(make([]byte, 4096), 4096)
	seen := make(map[string]bool)
	for scanner.Scan() {
		line := strings.TrimSpace(strings.TrimPrefix(scanner.Text(), "\ufeff"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		ip, err := network(line)
		if err == nil {
			if !seen[ip] {
				list.CIDRs = append(list.CIDRs, ip)
				seen[ip] = true
			}
		} else {
			name, err := domain(line)
			if err != nil || strings.HasPrefix(name, "regexp:") && !strings.HasPrefix(line, "*.") || strings.HasPrefix(name, "keyword:") {
				return ExternalList{}, errors.New("rule list contains an invalid domain or IP entry")
			}
			if !seen[name] {
				list.Domains = append(list.Domains, name)
				seen[name] = true
			}
		}
		if len(seen) > 4096 {
			return ExternalList{}, errors.New("rule list exceeds 4096 entries")
		}
	}
	if scanner.Err() != nil || reader.N == 0 || len(seen) == 0 {
		return ExternalList{}, errors.New("rule list is empty, incomplete or too large")
	}
	return list, nil
}
