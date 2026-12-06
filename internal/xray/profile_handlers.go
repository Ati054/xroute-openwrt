package xray

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"reflect"
	"slices"
	"strconv"
)

func (m *Manager) InboundPorts(ctx context.Context) (map[string][]int, error) {
	body, err := m.command(ctx, "lsi", "--server="+m.Server)
	if err != nil {
		return nil, err
	}
	var ports map[string][]int
	if err := json.Unmarshal(body, &ports); err != nil || ports == nil {
		return nil, errors.New("could not read local Xray inbound inventory")
	}
	return ports, nil
}

// ProfileHandlers prepares only new sockets. A failed bind can register a
// handler before Xray reports the error, so rollback owns every attempted tag.
type ProfileHandlers struct {
	manager             *Manager
	inbounds, outbounds []string
}

func addedProfileHandlers(before, after []any) ([]map[string]any, error) {
	old := make(map[string]map[string]any, len(before))
	for _, spec := range before {
		definition := spec.(map[string]any)
		old[definition["tag"].(string)] = definition
	}
	var added []map[string]any
	for _, spec := range after {
		definition := spec.(map[string]any)
		tag := definition["tag"].(string)
		if was, exists := old[tag]; exists {
			if !reflect.DeepEqual(was, definition) {
				return nil, errors.New("live profile addition would change an existing Xray handler")
			}
			delete(old, tag)
		} else {
			added = append(added, definition)
		}
	}
	if len(old) != 0 {
		return nil, errors.New("live profile addition would remove an existing Xray handler")
	}
	return added, nil
}

func (m *Manager) StageProfileHandlers(ctx context.Context, previous, next BaseConfig) (*ProfileHandlers, error) {
	before, after := renderBase(previous, nil), renderBase(next, nil)
	inbounds, err := addedProfileHandlers(before["inbounds"].([]any), after["inbounds"].([]any))
	if err != nil {
		return nil, err
	}
	outbounds, err := addedProfileHandlers(before["outbounds"].([]any), after["outbounds"].([]any))
	if err != nil {
		return nil, err
	}
	ports, err := m.InboundPorts(ctx)
	if err != nil {
		return nil, err
	}
	for _, definition := range inbounds {
		if _, exists := ports[definition["tag"].(string)]; exists {
			return nil, errors.New("a retired Xray handler still owns the new profile tag")
		}
	}
	for _, definition := range outbounds {
		if loaded, err := m.loaded(ctx, definition["tag"].(string)); err != nil || loaded {
			return nil, errors.Join(err, errors.New("new profile DNS outbound is already present or could not be inspected"))
		}
	}
	t := &ProfileHandlers{manager: m}
	for _, definition := range outbounds {
		t.outbounds = append(t.outbounds, definition["tag"].(string))
		if err := m.add(ctx, definition); err != nil {
			return t, err
		}
	}
	for _, definition := range inbounds {
		t.inbounds = append(t.inbounds, definition["tag"].(string))
		if err := m.addHandler(context.WithoutCancel(ctx), "adi", "inbounds", definition); err != nil {
			return t, fmt.Errorf("start new device profile inlet: %w", err)
		}
		if definition["protocol"] != "http" {
			continue // A successful AddInbound starts the transparent sockets, including nonlocal loopback addresses.
		}
		address := net.JoinHostPort(definition["listen"].(string), strconv.Itoa(definition["port"].(int)))
		conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", address)
		if err != nil {
			return t, fmt.Errorf("confirm new device profile inlet: %w", err)
		}
		_ = conn.Close()
	}
	return t, nil
}

// RetireProfileHandlers releases only the handlers unique to the removed
// profiles. Call after durable publication so a rollback never has to rebind
// the ports of a working profile. Removal and its readback can be retried.
func (m *Manager) RetireProfileHandlers(ctx context.Context, previous, next BaseConfig) error {
	before, after := renderBase(previous, nil), renderBase(next, nil)
	t := &ProfileHandlers{manager: m}
	for _, group := range []struct {
		key  string
		tags *[]string
	}{{"inbounds", &t.inbounds}, {"outbounds", &t.outbounds}} {
		removed, err := addedProfileHandlers(after[group.key].([]any), before[group.key].([]any))
		if err != nil {
			return err
		}
		for _, definition := range removed {
			*group.tags = append(*group.tags, definition["tag"].(string))
		}
	}
	return t.remove(ctx)
}

func (t *ProfileHandlers) Rollback(ctx context.Context) error {
	return t.remove(ctx)
}

func (t *ProfileHandlers) remove(ctx context.Context) error {
	for _, tag := range slices.Backward(t.inbounds) {
		_, _ = t.manager.command(ctx, "rmi", "--server="+t.manager.Server, tag)
	}
	ports, err := t.manager.InboundPorts(ctx)
	if err != nil {
		return err
	}
	for _, tag := range t.inbounds {
		if _, exists := ports[tag]; exists {
			return errors.New("unconfirmed removal of a device profile inlet")
		}
	}
	for _, tag := range slices.Backward(t.outbounds) {
		_, _ = t.manager.command(ctx, "rmo", "--server="+t.manager.Server, tag)
		if loaded, err := t.manager.loaded(ctx, tag); err != nil || loaded {
			return errors.Join(err, errors.New("unconfirmed removal of a device profile DNS outbound"))
		}
	}
	return nil
}
