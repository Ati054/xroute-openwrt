package dnsproxy

import (
	"fmt"
	"net"
	"strconv"
	"testing"
	"time"
)

func TestRetireInitialAndAddedProfileListeners(t *testing.T) {
	config, releaseMain := preparedFixture(t)
	defer releaseMain()
	extra, releaseExtra := preparedFixture(t)
	defer releaseExtra()
	port := extra.Port
	config.ProfilePorts = map[int]string{port: "initial"}
	config.PolicyProxyPorts = map[string]int{"main": 19080, "initial": 19081}
	config.Policies = append(config.Policies, Policy{ID: "initial", SourceCIDRs: []string{"192.0.2.1/32"}})
	prepared, err := Prepare(config)
	if err != nil {
		t.Fatal(err)
	}
	releaseExtra()
	releaseMain()
	stop, _, err := prepared.Start(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	keep := map[string]int{"main": 19080}
	address := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	for i := range 12 {
		if i != 0 {
			id := fmt.Sprintf("device-%d", i/2)
			ports := map[string]int{"main": 19080, id: 19081}
			rollback, err := prepared.StageProfileTopology(t.Context(), ports, map[int]string{port: id})
			if err != nil {
				t.Fatal(i, err)
			}
			if i%2 == 0 {
				rollback()
				if _, err := prepared.StageProfileTopology(t.Context(), ports, map[int]string{port: id}); err != nil {
					t.Fatal("rollback retained a listener", i, err)
				}
			}
		}
		active, err := net.DialTimeout("tcp4", address, time.Second)
		if err != nil {
			t.Fatal("missing profile TCP socket", i, err)
		}
		prepared.RetireProfileTopology(keep, nil)
		next := prepared.server.currentProfileTopology()
		if len(next.proxyPorts) != 1 || len(next.clients) != 1 || len(next.scopes) != 0 {
			t.Fatal("retained removed profile resources", i)
		}
		_ = active.SetDeadline(time.Now().Add(2 * time.Second))
		_, readErr := active.Read(make([]byte, 1))
		active.Close()
		if readErr == nil {
			t.Fatal("retired TCP session survived", i)
		}
		if err, ok := readErr.(net.Error); ok && err.Timeout() {
			t.Fatal("retired TCP session was left open", i)
		}
		pair, err := bindDNSPort(t.Context(), port)
		if err != nil {
			t.Fatal("retired profile port remains occupied", i, err)
		}
		pair.close()
	}
}
