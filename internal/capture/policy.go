package capture

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strings"
)

type Policy struct {
	// DNSListenerPort protects a listener during startup/recovery before redirects exist.
	DNSListenerPort int
	ProtocolDNS     bool // External port 53 is classified inside the transparent core.
	IPv6Mode        string
	BlockPing       bool
	DirectIPs       []string
	ClientCIDRs     []string // Empty means an explicit all-device route list.
	Automatic       Inventory
	SourceScopes    []SourceScope  `json:",omitempty"`
	OnlyScoped      bool           `json:",omitempty"`
	RetiredPorts    []ProfilePorts `json:",omitempty"` // Protect sockets retained until the next structural startup.
}

type ProfilePorts struct {
	TrafficPort int
	DNSPort     int
}

func New(mode string, values []string) (Policy, error) {
	if mode == "" {
		mode = "proxy"
	}
	if mode != "proxy" && mode != "direct" && mode != "block" {
		return Policy{}, errors.New("invalid IPv6 mode")
	}
	if len(values) > 256 {
		return Policy{}, errors.New("at most 256 direct IP addresses or networks are allowed")
	}
	result := Policy{IPv6Mode: mode}

	for _, value := range values {
		var prefix netip.Prefix
		if address, err := netip.ParseAddr(value); err == nil && address.Zone() == "" && !address.Is4In6() {
			prefix = netip.PrefixFrom(address, address.BitLen())
		} else {
			var err error
			prefix, err = netip.ParsePrefix(value)
			if err != nil || prefix.Addr().Is4In6() {
				return Policy{}, fmt.Errorf("invalid direct IP address or network: %q", value)
			}
		}
		prefix = prefix.Masked()
		covered := false
		retained := result.DirectIPs[:0]
		for _, current := range result.DirectIPs {
			old := netip.MustParsePrefix(current)
			if old.Addr().BitLen() == prefix.Addr().BitLen() {
				if old.Bits() <= prefix.Bits() && old.Contains(prefix.Addr()) {
					covered = true
				}
				if prefix.Bits() < old.Bits() && prefix.Contains(old.Addr()) {
					continue
				}
			}
			retained = append(retained, current)
		}
		result.DirectIPs = retained
		if !covered {
			result.DirectIPs = append(result.DirectIPs, prefix.String())
		}
	}
	return result, nil
}

// Render uses the kernel routing lookup for LAN destinations. Address/prefix
// changes therefore take effect without saving a discovered network into UCI.
var interfaceName = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,15}$`)

func Render(iface string, port, dnsPort int, policy Policy) (string, error) {
	return render(iface, port, dnsPort, policy, nil)
}

func render(iface string, port, dnsPort int, policy Policy, emergency []EmergencyPolicy) (string, error) {
	if !interfaceName.MatchString(iface) || port < 1024 || port > 65535 ||
		dnsPort != 0 && (dnsPort < 1024 || dnsPort > 65535 || dnsPort == port) ||
		policy.DNSListenerPort != 0 && (policy.DNSListenerPort < 1024 || policy.DNSListenerPort > 65535 || policy.DNSListenerPort == port) {
		return "", errors.New("invalid capture interface or ports")
	}
	normalized, err := New(policy.IPv6Mode, policy.DirectIPs)
	if err != nil {
		return "", err
	}
	normalized.BlockPing = policy.BlockPing
	normalized.ProtocolDNS = policy.ProtocolDNS
	autoIPs := []string{}
	for _, item := range policy.Automatic.Addresses {
		if item.Kind == "endpoint" {
			autoIPs = append(autoIPs, item.IP)
		}
	}
	automatic, err := New("proxy", autoIPs)
	if err != nil {
		return "", err
	}
	normalized.DirectIPs = append(normalized.DirectIPs, automatic.DirectIPs...)
	normalized, err = normalizeCombined(normalized)
	if err != nil {
		return "", err
	}
	clients, err := normalizeCombined(Policy{IPv6Mode: normalized.IPv6Mode, DirectIPs: policy.ClientCIDRs})
	if err != nil {
		return "", fmt.Errorf("invalid client scope: %w", err)
	}
	if len(policy.SourceScopes)+len(policy.RetiredPorts) > 8 || policy.OnlyScoped && len(policy.SourceScopes) == 0 {
		return "", errors.New("invalid capture source scopes")
	}
	scopes := make([]SourceScope, 0, len(policy.SourceScopes))
	usedPorts := map[int]bool{port: true, dnsPort: true, policy.DNSListenerPort: true}
	for _, scope := range policy.SourceScopes {
		scope, err := normalizeScope(scope, normalized.IPv6Mode)
		if err != nil || len(scope.SourceCIDRs)+len(scope.SourceMACs) == 0 {
			return "", errors.New("invalid capture source scope")
		}
		for _, value := range []int{scope.TrafficPort, scope.DNSPort} {
			if value < 1024 || value > 65535 || usedPorts[value] {
				return "", errors.New("invalid or overlapping capture scope ports")
			}
			usedPorts[value] = true
		}
		scopes = append(scopes, scope)
	}
	for _, retired := range policy.RetiredPorts {
		for _, value := range []int{retired.TrafficPort, retired.DNSPort} {
			if value < 1024 || value > 65535 || usedPorts[value] {
				return "", errors.New("invalid or overlapping retired capture ports")
			}
			usedPorts[value] = true
		}
	}
	tunnelNames := []string{}
	for _, name := range policy.Automatic.Interfaces {
		if !interfaceName.MatchString(name) {
			return "", errors.New("invalid VPN interface")
		}
		tunnelNames = append(tunnelNames, fmt.Sprintf("%q", name))
	}
	if len(tunnelNames) > 32 {
		return "", errors.New("too many VPN interfaces")
	}
	tunnelBypass := func(b *strings.Builder) {
		if len(tunnelNames) > 0 {
			fmt.Fprintf(b, "\t\tiifname %q fib daddr . mark oifname { %s } return\n", iface, strings.Join(tunnelNames, ", "))
		}
	}
	var b strings.Builder
	if len(scopes) != 0 {
		fmt.Fprint(&b, "# resproxy-profile-dns")
		if listener := max(dnsPort, policy.DNSListenerPort); listener != 0 {
			fmt.Fprintf(&b, " %d", listener)
		}
		for _, scope := range scopes {
			fmt.Fprintf(&b, " %d", scope.DNSPort)
		}
		b.WriteByte('\n')
	}
	for _, v6 := range []bool{false, true} {
		family, table, addr := "ip", "resproxy", "ip"
		if v6 {
			family, table, addr = "ip6", "resproxy6", "ip6"
		}
		sourceGuard := func() {
			if policy.OnlyScoped {
				fmt.Fprintf(&b, "\t\tiifname %q jump client_scope\n", iface)
				return
			}
			if len(clients.DirectIPs) == 0 {
				return
			}
			var prefixes []string
			for _, prefix := range clients.DirectIPs {
				if strings.Contains(prefix, ":") == v6 {
					prefixes = append(prefixes, prefix)
				}
			}
			if len(prefixes) == 0 {
				fmt.Fprintf(&b, "\t\tiifname %q return\n", iface)
			} else {
				fmt.Fprintf(&b, "\t\tiifname %q %s saddr != { %s } return\n", iface, addr, strings.Join(prefixes, ", "))
			}
		}
		// The fw4 include must replace existing private tables on every reload.
		fmt.Fprintf(&b, "add table %s %s\ndelete table %s %s\ntable %s %s {\n", family, table, family, table, family, table)
		if policy.OnlyScoped {
			b.WriteString("\tchain client_scope {\n")
			for _, scope := range scopes {
				for _, match := range scope.matches(iface, addr) {
					fmt.Fprintf(&b, "%s return\n", match)
				}
			}
			b.WriteString("\t\taccept\n\t}\n")
		}
		custom := []string{}
		for _, value := range normalized.DirectIPs {
			if strings.Contains(value, ":") == v6 {
				custom = append(custom, value)
			}
		}
		// Local resolver policy is independent of blocking external IPv6.
		// Explicit destination exceptions bypass the external port-53 redirect.
		redirectExternalDNS := !v6 || normalized.IPv6Mode == "proxy"
		b.WriteString("\tchain dns_prerouting {\n\t\ttype nat hook prerouting priority dstnat - 1; policy accept;\n")
		sourceGuard()
		if v6 {
			fmt.Fprintf(&b, "\t\tiifname %q ip6 daddr ff00::/8 return\n", iface)
		} else {
			fmt.Fprintf(&b, "\t\tiifname %q ip daddr 224.0.0.0/4 return\n", iface)
			fmt.Fprintf(&b, "\t\tiifname %q fib daddr type broadcast return\n", iface)
		}
		if emergency != nil && redirectExternalDNS {
			// Router DNS remains source-protected even inside a private IP exception.
			emergencyRules(&b, iface, addr, emergency, true, true)
			tunnelBypass(&b)
			if len(custom) > 0 {
				fmt.Fprintf(&b, "\t\tiifname %q %s daddr { %s } return\n", iface, addr, strings.Join(custom, ", "))
			}
			emergencyRules(&b, iface, addr, emergency, true, false)
		} else if emergency == nil && (!v6 || normalized.IPv6Mode != "direct") {
			// The router's DNS listener remains managed even when a private range
			// is direct. Otherwise the default private ranges disable LAN DNS.
			if dnsPort != 0 {
				for _, scope := range scopes {
					for _, match := range scope.matches(iface, addr) {
						fmt.Fprintf(&b, "%s fib daddr type local meta l4proto { tcp, udp } th dport 53 redirect to :%d\n", match, scope.DNSPort)
					}
				}
				for _, proto := range []string{"udp", "tcp"} {
					fmt.Fprintf(&b, "\t\tiifname %q fib daddr type local %s dport 53 redirect to :%d\n", iface, proto, dnsPort)
				}
			}
			if redirectExternalDNS {
				tunnelBypass(&b)
				if len(custom) > 0 {
					fmt.Fprintf(&b, "\t\tiifname %q %s daddr { %s } return\n", iface, addr, strings.Join(custom, ", "))
				}
				if dnsPort != 0 && !normalized.ProtocolDNS {
					for _, scope := range scopes {
						for _, match := range scope.matches(iface, addr) {
							fmt.Fprintf(&b, "%s meta l4proto { tcp, udp } th dport 53 redirect to :%d\n", match, scope.DNSPort)
						}
					}
					for _, proto := range []string{"udp", "tcp"} {
						fmt.Fprintf(&b, "\t\tiifname %q %s dport 53 redirect to :%d\n", iface, proto, dnsPort)
					}
				}
			}
		}
		b.WriteString("\t}\n\tchain prerouting {\n\t\ttype filter hook prerouting priority mangle + 1; policy accept;\n")
		sourceGuard()
		icmpProtocol, icmpHeader := "icmp", "icmp"
		if v6 {
			icmpProtocol, icmpHeader = "ipv6-icmp", "icmpv6"
		}
		// Link control and broadcasts never depend on editable WAN exceptions.
		if v6 {
			fmt.Fprintf(&b, "\t\tiifname %q ip6 daddr ff00::/8 return\n", iface)
			fmt.Fprintf(&b, "\t\tiifname %q ip6 hoplimit 255 icmpv6 type { nd-router-solicit, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert } return\n", iface)
		} else {
			fmt.Fprintf(&b, "\t\tiifname %q ip daddr 224.0.0.0/4 return\n", iface)
			fmt.Fprintf(&b, "\t\tiifname %q fib daddr type broadcast return\n", iface)
		}
		// Preserve related errors (including Packet Too Big) before any blocking.
		fmt.Fprintf(&b, "\t\tiifname %q meta l4proto %s ct state related return\n", iface, icmpProtocol)
		if emergency != nil && (!v6 || normalized.IPv6Mode != "direct") {
			// A strict source must not use the restored router DNS listener.
			fmt.Fprintf(&b, "\t\tiifname %q meta l4proto { tcp, udp } th dport 53 jump emergency_dns\n", iface)
		}
		fmt.Fprintf(&b, "\t\tiifname %q fib daddr type local return\n", iface)
		fmt.Fprintf(&b, "\t\tiifname %q fib daddr oifname %q return\n", iface, iface)

		// Explicit routes bypass capture for every protocol, including GRE/ESP
		// and echo replies crossing VLANs. WAN restrictions apply only after them.
		tunnelBypass(&b)
		if len(custom) > 0 {
			fmt.Fprintf(&b, "\t\tiifname %q %s daddr { %s } return\n", iface, addr, strings.Join(custom, ", "))
		}
		if v6 && normalized.IPv6Mode == "block" {
			fmt.Fprintf(&b, "\t\tiifname %q ip6 daddr { ::/127, fc00::/7, fe80::/10 } return\n", iface)
		}

		pingAction := "return"
		if normalized.BlockPing {
			pingAction = "counter drop"
		}
		fmt.Fprintf(&b, "\t\tiifname %q %s type { echo-request, echo-reply } %s\n", iface, icmpHeader, pingAction)
		if !v6 || normalized.IPv6Mode != "direct" {
			fmt.Fprintf(&b, "\t\tiifname %q meta l4proto != { tcp, udp } counter drop\n", iface)
			if v6 && normalized.IPv6Mode == "block" {
				fmt.Fprintf(&b, "\t\tiifname %q counter drop\n", iface)
			} else if emergency != nil {
				emergencyRules(&b, iface, addr, emergency, false, false)
			} else {
				if dnsPort != 0 {
					if normalized.ProtocolDNS {
						target := "127.0.0.2"
						if v6 {
							target = "[::2]"
						}
						for _, scope := range scopes {
							for _, match := range scope.matches(iface, addr) {
								fmt.Fprintf(&b, "%s meta l4proto { tcp, udp } th dport 53 tproxy to %s:%d meta mark set 0x5253 accept\n", match, target, scope.TrafficPort)
								fmt.Fprintf(&b, "%s meta l4proto { tcp, udp } th dport 53 drop\n", match)
							}
						}
						fmt.Fprintf(&b, "\t\tiifname %q meta l4proto { tcp, udp } th dport 53 tproxy to %s:%d meta mark set 0x5253 accept\n", iface, target, port)
					} else {
						for _, proto := range []string{"udp", "tcp"} {
							fmt.Fprintf(&b, "\t\tiifname %q %s dport 53 return\n", iface, proto)
						}
					}
				}
				target := "127.0.0.1"
				if v6 {
					target = "[::1]"
				}
				for _, scope := range scopes {
					for _, match := range scope.matches(iface, addr) {
						fmt.Fprintf(&b, "%s meta l4proto { tcp, udp } tproxy to %s:%d meta mark set 0x5253 accept\n", match, target, scope.TrafficPort)
						// A missing dedicated socket cannot send this device to the default profile.
						fmt.Fprintf(&b, "%s meta l4proto { tcp, udp } drop\n", match)
					}
				}
				fmt.Fprintf(&b, "\t\tiifname %q meta l4proto { tcp, udp } tproxy to %s:%d meta mark set 0x5253 accept\n", iface, target, port)
				fmt.Fprintf(&b, "\t\tiifname %q meta l4proto { tcp, udp } drop\n", iface)
			}
		}

		b.WriteString("\t}\n")
		if emergency != nil && (!v6 || normalized.IPv6Mode != "direct") {
			b.WriteString("\tchain emergency_dns {\n")
			// Exempt only external destinations: the router resolver must stay
			// protected even when its address belongs to an editable exception.
			if len(tunnelNames) > 0 {
				fmt.Fprintf(&b, "\t\tiifname %q fib daddr type != local fib daddr . mark oifname { %s } return\n", iface, strings.Join(tunnelNames, ", "))
			}
			if len(custom) > 0 {
				fmt.Fprintf(&b, "\t\tiifname %q fib daddr type != local %s daddr { %s } return\n", iface, addr, strings.Join(custom, ", "))
			}
			emergencyDNSGuard(&b, iface, addr, emergency)
			b.WriteString("\t}\n")
		}
		b.WriteString("\tchain input {\n\t\ttype filter hook input priority filter - 1; policy accept;\n")
		fmt.Fprintf(&b, "\t\tmeta mark != 0x5253 meta l4proto { tcp, udp } th dport %d counter drop\n", port)
		for _, retired := range policy.RetiredPorts {
			fmt.Fprintf(&b, "\t\tmeta mark != 0x5253 meta l4proto { tcp, udp } th dport %d counter drop\n", retired.TrafficPort)
			fmt.Fprintf(&b, "\t\tmeta l4proto { tcp, udp } th dport %d counter drop\n", retired.DNSPort)
		}
		var dnsPorts []string
		for _, scope := range scopes {
			fmt.Fprintf(&b, "\t\tmeta mark != 0x5253 meta l4proto { tcp, udp } th dport %d counter drop\n", scope.TrafficPort)
			fmt.Fprintf(&b, "\t\tiifname != { \"lo\", %q } meta l4proto { tcp, udp } th dport %d counter drop\n", iface, scope.DNSPort)
			dnsPorts = append(dnsPorts, fmt.Sprint(scope.DNSPort))
		}
		listenerPort := dnsPort
		if policy.DNSListenerPort != 0 {
			listenerPort = policy.DNSListenerPort
		}
		if listenerPort != 0 {
			// Enforce ingress independently of fw4 zone defaults and conntrack accepts.
			// Router dnsmasq uses loopback; redirected client queries retain LAN ingress.
			fmt.Fprintf(&b, "\t\tiifname != { \"lo\", %q } meta l4proto { tcp, udp } th dport %d counter drop\n", iface, listenerPort)
		}
		if len(scopes) != 0 {
			// A retained REDIRECT binding must never apply a different profile.
			scopedPorts := strings.Join(dnsPorts, ", ")
			if dnsPort != 0 {
				dnsPorts = append(dnsPorts, fmt.Sprint(dnsPort))
				allPorts := strings.Join(dnsPorts, ", ")
				for _, scope := range scopes {
					for _, match := range scope.matches(iface, addr) {
						fmt.Fprintf(&b, "%s meta l4proto { tcp, udp } th dport %d ct status dnat accept\n", match, scope.DNSPort)
					}
					for _, match := range scope.matches(iface, addr) {
						fmt.Fprintf(&b, "%s meta l4proto { tcp, udp } th dport { %s } counter drop\n", match, allPorts)
					}
				}
			}
			fmt.Fprintf(&b, "\t\tiifname %q meta l4proto { tcp, udp } th dport { %s } counter drop\n", iface, scopedPorts)
		}
		b.WriteString("\t}\n")
		if emergency == nil && (!v6 || normalized.IPv6Mode == "proxy") {
			// A TPROXY-marked packet belongs to a local socket even if the kernel
			// policy route disappears before netifd restores it.
			b.WriteString("\tchain forward {\n\t\ttype filter hook forward priority filter - 1; policy accept;\n")
			fmt.Fprintf(&b, "\t\tiifname %q meta mark 0x5253 meta l4proto { tcp, udp } counter drop\n", iface)
			b.WriteString("\t}\n")
		}
		b.WriteString("}\n")
	}
	return b.String(), nil
}

// Normalize separately bounded user/runtime lists without rejecting their union.
func normalizeCombined(p Policy) (Policy, error) {
	values := p.DirectIPs
	p.DirectIPs = nil
	for _, value := range values {
		one, err := New(p.IPv6Mode, []string{value})
		if err != nil {
			return Policy{}, err
		}
		prefix := netip.MustParsePrefix(one.DirectIPs[0])
		covered := false
		kept := p.DirectIPs[:0]
		for _, current := range p.DirectIPs {
			old := netip.MustParsePrefix(current)
			if old.Addr().BitLen() == prefix.Addr().BitLen() {
				if old.Bits() <= prefix.Bits() && old.Contains(prefix.Addr()) {
					covered = true
				}
				if prefix.Bits() < old.Bits() && prefix.Contains(old.Addr()) {
					continue
				}
			}
			kept = append(kept, current)
		}
		p.DirectIPs = kept
		if !covered {
			p.DirectIPs = append(p.DirectIPs, prefix.String())
		}
	}
	return p, nil
}
