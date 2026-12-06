package xray

import (
	"context"
	"encoding/json"

	"github.com/Ati054/xroute-openwrt/internal/catalog"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/infra/conf"
)

// ValidateOutbound compiles connection settings without opening sockets or
// replacing handlers. Caller reports counts, not credential-bearing errors.
func ValidateOutbound(node catalog.Node) error {
	body, err := RenderOutbound(node)
	if err != nil {
		return err
	}
	_, _, err = compileOutbound(body)
	return err
}

// ValidateCatalogOutbound records the cascade constraint without compiling twice.
// A graph admission failure limits cascade use while preserving valid direct imports.
func ValidateCatalogOutbound(ctx context.Context, node *catalog.Node) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	body, err := RenderOutbound(*node)
	if err != nil {
		return err
	}
	plugin, usesHelper, admissionErr := inspectOwnedDefinition(body)
	protocolName, built, err := compileOutbound(body)
	if err != nil {
		return err
	}
	node.CascadeExitUnsupported = admissionErr != nil
	if admissionErr == nil {
		capability, err := compiledCapabilities(ctx, protocolName, built, plugin, usesHelper)
		node.CascadeExitUnsupported = err != nil || capability.UnresolvedDetour
	}
	node.CascadeExitChecked = true
	return ctx.Err()
}

func compileOutbound(body json.RawMessage) (string, *core.OutboundHandlerConfig, error) {
	var outbound conf.OutboundDetourConfig
	if err := json.Unmarshal(body, &outbound); err != nil {
		return "", nil, err
	}
	built, err := outbound.Build()
	return outbound.Protocol, built, err
}
