package capture

import (
	"context"
	"net"
	"testing"
)

func TestVPNDiscoveryReadsKernelWithoutIPCommand(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	interfaces, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	links := kernelLinks(t.Context())
	for _, iface := range interfaces {
		if iface.Flags&net.FlagLoopback == 0 {
			continue
		}
		for _, link := range links {
			if link.name == iface.Name && link.up == (iface.Flags&net.FlagUp != 0) {
				if kinds := DiscoverVPNKinds(t.Context()); kinds == nil || kinds[iface.Name] != "" {
					t.Fatalf("loopback was not classified as a non-VPN device: %v", kinds)
				}
				ctx, cancel := context.WithCancel(t.Context())
				cancel()
				if links := kernelLinks(ctx); links != nil {
					t.Fatal("cancelled read returned a link snapshot")
				}
				return
			}
		}
	}
	t.Fatal("kernel inventory omitted the loopback interface")
}
