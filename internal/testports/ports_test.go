package testports

import (
	"fmt"
	"net"
	"testing"
)

func TestReserveHoldsBothProtocolsForEveryPort(t *testing.T) {
	starts, release := Reserve(t, 3)
	defer release()
	for n := range 3 {
		addr := fmt.Sprintf("127.0.0.1:%d", starts[0]+n)
		if tcp, err := net.Listen("tcp", addr); err == nil {
			tcp.Close()
			t.Fatalf("TCP port %s was available during test fixture reservation", addr)
		}
		if udp, err := net.ListenPacket("udp", addr); err == nil {
			udp.Close()
			t.Fatalf("UDP port %s was available during test fixture reservation", addr)
		}
	}
}
