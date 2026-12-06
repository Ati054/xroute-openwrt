package rulesets

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"sync"

	"github.com/Ati054/xroute-openwrt/internal/releaseupdate"
)

//go:embed service-networks-v1.json
var serviceNetworkSeed []byte

const maxServiceNetworkPayload = 16 << 10

// ServiceNetworkDocument reads the signed catalogs used by older releases.
type ServiceNetworkDocument struct {
	Payload   []byte `json:"payload"`
	Signature []byte `json:"signature"`
}

type ServiceNetworkCatalog struct {
	Schema   string                            `json:"schema"`
	Revision uint64                            `json:"revision"`
	Networks map[string][]string               `json:"networks"`
	Packs    map[string]serviceNetworkBindings `json:"packs"`
}

type serviceNetworkBindings struct {
	IPSource    string               `json:"ip_source,omitempty"`
	UDPSource   string               `json:"udp_source,omitempty"`
	PortMatches []servicePortBinding `json:"port_matches,omitempty"`
}

type servicePortBinding struct {
	Network string `json:"network"`
	Ports   string `json:"ports"`
	Source  string `json:"source"`
}

var serviceNetworkName = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,39}$`)

var seedNetworkCatalog = sync.OnceValues(func() (*ServiceNetworkCatalog, error) {
	return parseServiceNetworkCatalog(serviceNetworkSeed, nil)
})

func decodeServiceNetworkJSON(body []byte, dst any) error {
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(dst); err != nil {
		return err
	}
	if decoder.Decode(&struct{}{}) != io.EOF {
		return errors.New("unexpected trailing service-network data")
	}
	return nil
}

func parseServiceNetworkCatalog(body []byte, seed *ServiceNetworkCatalog) (*ServiceNetworkCatalog, error) {
	var catalog ServiceNetworkCatalog
	if len(body) > maxServiceNetworkPayload || decodeServiceNetworkJSON(body, &catalog) != nil ||
		catalog.Schema != "xroute-service-networks-v1" || catalog.Revision == 0 || len(catalog.Packs) == 0 || len(catalog.Networks) > 32 {
		return nil, errors.New("invalid service-network catalog")
	}
	if seed != nil && (catalog.Revision < seed.Revision || len(catalog.Packs) != len(seed.Packs)) {
		return nil, errors.New("invalid service-network catalog revision or pack count")
	}
	used := make(map[string]bool)
	for id, profile := range catalog.Packs {
		if seed != nil {
			initial, ok := seed.Packs[id]
			if !ok || (profile.IPSource != "" && initial.IPSource == "") || (profile.UDPSource != "" && initial.UDPSource == "") {
				return nil, errors.New("unexpected service-network binding")
			}
		}
		if len(profile.PortMatches) > 16 || (profile.IPSource == "" && profile.UDPSource == "" && len(profile.PortMatches) == 0) {
			return nil, errors.New("invalid number of service-network bindings")
		}
		var sources []string
		for _, source := range []string{profile.IPSource, profile.UDPSource} {
			if source != "" {
				sources = append(sources, source)
			}
		}
		for _, match := range profile.PortMatches {
			if (match.Network != "tcp" && match.Network != "udp") || match.Ports == "" || !ValidPorts(match.Ports) {
				return nil, errors.New("invalid service-network transport")
			}
			sources = append(sources, match.Source)
		}
		for _, source := range sources {
			networks := catalog.Networks[source]
			if !serviceNetworkName.MatchString(source) || len(networks) == 0 || len(networks) > 512 {
				return nil, errors.New("invalid service-network source")
			}
			used[source] = true
			for _, value := range networks {
				prefix, err := netip.ParsePrefix(value)
				if err != nil || value != prefix.Masked().String() || !prefix.Addr().IsGlobalUnicast() || prefix.Addr().IsPrivate() ||
					prefix.Addr().Is4In6() || prefix.Bits() < 8 || (prefix.Addr().Is6() && prefix.Bits() < 16) ||
					(id == "whatsapp" && !prefix.IsSingleIP()) {
					return nil, fmt.Errorf("invalid prefix in service-network source %q", source)
				}
			}
		}
	}
	if len(used) != len(catalog.Networks) {
		return nil, errors.New("unused service-network source")
	}
	return &catalog, nil
}

func (doc *ServiceNetworkDocument) Catalog() (*ServiceNetworkCatalog, error) {
	return doc.catalog(releaseupdate.VerifyDetachedData)
}

func (doc *ServiceNetworkDocument) catalog(verify func([]byte, []byte) bool) (*ServiceNetworkCatalog, error) {
	seed, err := seedNetworkCatalog()
	if err != nil || doc == nil {
		return seed, err
	}
	if len(doc.Payload) > maxServiceNetworkPayload || !verify(doc.Payload, doc.Signature) {
		return nil, errors.New("service-network signature verification failed")
	}
	return parseServiceNetworkCatalog(doc.Payload, seed)
}

func (doc *ServiceNetworkDocument) CatalogWithSources(sources map[string][]string) (*ServiceNetworkCatalog, error) {
	base, err := doc.Catalog()
	if err != nil {
		return nil, err
	}
	return applyServiceNetworkUpstreams(base, sources)
}

func ValidPorts(value string) bool {
	if value == "" {
		return true
	}
	if len(value) > 512 {
		return false
	}
	for part := range strings.SplitSeq(value, ",") {
		edges := strings.Split(part, "-")
		if len(edges) > 2 {
			return false
		}
		previous := 0
		for _, edge := range edges {
			if strings.IndexFunc(edge, func(c rune) bool { return c < '0' || c > '9' }) >= 0 {
				return false
			}
			port, err := strconv.Atoi(edge)
			if err != nil || port < 1 || port > 65535 || port < previous {
				return false
			}
			previous = port
		}
	}
	return true
}

func (catalog *ServiceNetworkCatalog) entries(id string) int {
	profile := catalog.Packs[id]
	seen := make(map[string]bool)
	for _, key := range []string{profile.IPSource, profile.UDPSource} {
		seen[key] = true
	}
	for _, match := range profile.PortMatches {
		seen[match.Source] = true
	}
	count := 0
	for key := range seen {
		count += len(catalog.Networks[key])
	}
	return count
}
