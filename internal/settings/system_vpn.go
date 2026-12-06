package settings

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/Ati054/xroute-openwrt/internal/capture"
)

type SystemVPN struct {
	ID, Name, Network string
	DNS               []string `json:",omitempty"`
}

var systemVPNID = regexp.MustCompile(`^vpn-[a-z0-9-]{1,28}$`)
var ErrInvalidSystemVPNDNS = errors.New("invalid system VPN DNS settings")

func readSystemVPNs(ctx context.Context, get Getter) ([]SystemVPN, error) {
	var tunnels []SystemVPN
	for index := 0; index <= 8; index++ {
		prefix := fmt.Sprintf("resproxy.@system_vpn[%d].", index)
		id, err := get(ctx, prefix+"id")
		if err != nil {
			break
		}
		value := func(field string) string {
			v, _ := get(ctx, prefix+field)
			return strings.TrimSpace(v)
		}
		vpn := SystemVPN{ID: strings.TrimSpace(id), Name: value("name"), Network: value("network")}
		if dns := value("dns"); dns != "" {
			vpn.DNS = strings.Fields(dns)
		}
		if index == 8 || !systemVPNID.MatchString(vpn.ID) || knownSystemVPN(vpn.ID, tunnels) || !capture.ValidNetworkName(vpn.Network) ||
			vpn.Name == "" || !utf8.ValidString(vpn.Name) || utf8.RuneCountInString(vpn.Name) > 120 || strings.ContainsFunc(vpn.Name, unicode.IsControl) {
			return nil, fmt.Errorf("system VPN %d has an invalid ID, name or network", index+1)
		}
		if len(vpn.DNS) > 3 {
			return nil, fmt.Errorf("system VPN %d allows at most three DNS servers: %w", index+1, ErrInvalidSystemVPNDNS)
		}
		for i, server := range vpn.DNS {
			ip, ok := capture.ParseSystemVPNDNSAddress(server)
			if !ok {
				return nil, fmt.Errorf("system VPN %d has an invalid DNS server: %w", index+1, ErrInvalidSystemVPNDNS)
			}
			vpn.DNS[i] = ip.String()
		}
		tunnels = append(tunnels, vpn)
	}
	return tunnels, nil
}

func knownSystemVPN(id string, tunnels []SystemVPN) bool {
	return slices.ContainsFunc(tunnels, func(vpn SystemVPN) bool { return vpn.ID == id })
}
