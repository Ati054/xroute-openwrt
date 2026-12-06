package xray

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"

	"github.com/Ati054/xroute-openwrt/internal/sip003"

	command "github.com/xtls/xray-core/app/proxyman/command"
	confserial "github.com/xtls/xray-core/infra/conf/serial"
)

// OwnedControl uses the same local API connection as handler mutations. No
// external helper, second core or public listener is introduced.
func (e *APIClient) OwnedControl(ctx context.Context, request command.PathControlRequest) (command.PathControlResponse, error) {
	return command.ControlOwnedPath(ctx, e.conn, request)
}

func (e *APIClient) OwnedInstall(ctx context.Context, tag string, definition json.RawMessage) (command.PathControlResponse, error) {
	var result command.PathControlResponse
	if tag == "" || len(definition) == 0 || len(definition) > maxPathDefinitionBytes {
		return result, errors.New("invalid owned outbound")
	}
	var out map[string]any
	if json.Unmarshal(definition, &out) != nil || out == nil || out["_xroute_path"] != nil {
		return result, errors.New("invalid owned outbound")
	}
	if sip003.ContainsMetadata(out) {
		return result, errors.New("owned outbound requires plugin preparation")
	}
	out["tag"] = tag
	body, err := json.Marshal(map[string]any{"outbounds": []any{out}})
	if err != nil {
		return result, errors.New("invalid owned outbound")
	}
	config, err := confserial.DecodeJSONConfig(bytes.NewReader(body))
	if err != nil || len(config.OutboundConfigs) != 1 {
		return result, errors.New("owned outbound could not be decoded")
	}
	compiled, err := config.OutboundConfigs[0].Build()
	if err != nil {
		return result, errors.New("owned outbound could not be compiled")
	}
	if err := ctx.Err(); err != nil {
		return result, err
	}
	return command.InstallOwnedPath(ctx, e.conn, compiled)
}
