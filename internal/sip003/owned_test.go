package sip003

import (
	"context"
	"encoding/json"
	"os"
	"testing"
)

func TestOwnedHelperLeaseSurvivesEmptyInventoryAndLegacyRelease(t *testing.T) {
	t.Setenv("RESPROXY_TEST_PLUGIN_HELPER", "1")
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	m := NewManager()
	defer m.Close()
	m.BinaryPath = func(string) string { return binary }
	definition := func() map[string]any {
		var out map[string]any
		json.Unmarshal([]byte(`{"tag":"physical-owned-handler","protocol":"shadowsocks","settings":{"address":"remote.example","port":8388,"password":"synthetic"},"_resproxy_plugin":{"name":"v2ray-plugin","options":""}}`), &out)
		return out
	}
	releaseA, err := m.AcquireOwned(context.Background(), definition())
	if err != nil {
		t.Fatal(err)
	}
	defer releaseA()
	releaseB, err := m.AcquireOwned(context.Background(), definition())
	if err != nil {
		t.Fatal(err)
	}
	defer releaseB()
	m.Release("physical-owned-handler")
	m.Sweep(context.Background(), map[string]bool{})
	m.mu.Lock()
	count := m.owned["physical-owned-handler"]
	key := m.tags["physical-owned-handler"]
	running := key != "" && m.entries[key].cmd != nil
	m.mu.Unlock()
	if count != 2 || !running {
		t.Fatal("inventory sweep revoked an owned helper")
	}
	releaseA()
	releaseA()
	m.mu.Lock()
	count = m.owned["physical-owned-handler"]
	m.mu.Unlock()
	if count != 1 {
		t.Fatal("duplicate release revoked another lease")
	}
	if err := m.Prepare(context.Background(), definition()); err == nil {
		t.Fatal("legacy prepare adopted an owned handler")
	}
	releaseB()
	m.mu.Lock()
	count = m.owned["physical-owned-handler"]
	key = m.tags["physical-owned-handler"]
	m.mu.Unlock()
	if count != 0 || key != "" {
		t.Fatal("final lease did not release helper ownership")
	}
	legacy := definition()
	legacy["tag"] = "legacy-handler"
	if err := m.Prepare(context.Background(), legacy); err != nil {
		t.Fatal(err)
	}
	upgrade := definition()
	upgrade["tag"] = "legacy-handler"
	if release, err := m.AcquireOwned(context.Background(), upgrade); err == nil || release != nil {
		t.Fatal("owned acquire silently adopted a live legacy owner")
	}
	m.Release("legacy-handler")
}
