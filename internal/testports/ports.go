// Package testports reserves an entire localhost fixture layout before any
// port is released. It is used only by integration tests, not by the daemon.
package testports

import (
	"fmt"
	"io"
	"net"
	"sync"
	"testing"
)

// Reserve returns the start of each requested consecutive TCP/UDP port span.
// Keep the reservation through configuration validation; release immediately
// before starting the fixture listeners. Cleanup also releases on test failure.
func Reserve(t testing.TB, spans ...int) ([]int, func()) {
	t.Helper()
	var held []io.Closer
	release := sync.OnceFunc(func() {
		for _, listener := range held {
			listener.Close()
		}
	})
	t.Cleanup(release)
	starts := make([]int, 0, len(spans))
	for _, span := range spans {
		if span < 1 || span > 128 {
			t.Fatal("invalid fixture port span")
		}
		admitted := false
		for attempt := 0; attempt < 80; attempt++ {
			first, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			base := first.Addr().(*net.TCPAddr).Port
			candidate := []io.Closer{first}
			valid := base > 1024 && base+span <= 65536
			for n := 0; valid && n < span; n++ {
				addr := fmt.Sprintf("127.0.0.1:%d", base+n)
				if n != 0 {
					listener, err := net.Listen("tcp", addr)
					if err != nil {
						valid = false
						break
					}
					candidate = append(candidate, listener)
				}
				listener, err := net.ListenPacket("udp", addr)
				if err != nil {
					valid = false
					break
				}
				candidate = append(candidate, listener)
			}
			if valid {
				held = append(held, candidate...)
				starts = append(starts, base)
				admitted = true
				break
			}
			for _, listener := range candidate {
				listener.Close()
			}
		}
		if !admitted {
			t.Fatal("cannot reserve complete fixture port span")
		}
	}
	return starts, release
}
