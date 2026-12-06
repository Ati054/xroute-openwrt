package command

import (
	"context"
	"encoding/json"

	"github.com/xtls/xray-core/core"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/anypb"
)

const ownedPathsService = "xroute.app.proxyman.command.OwnedPaths"
const ownedPathsEnvelope = "type.xroute.dev/owned-path-control-v1"

const MaxPathSelectorBatch = 16

// The private extension uses standard protobuf messages on the existing local
// control transport. Its JSON envelope contains identities, never credentials.
type PathControlRequest struct {
	Action string `json:"action"`
	CoreID string `json:"core_id,omitempty"`
	// 16 lowercase hex digits of controller nonce + 16 of increasing sequence.
	// Never reuse a sequence after terminal acknowledgement.
	RequestID        string   `json:"request_id,omitempty"`
	Tag              string   `json:"tag,omitempty"`
	Selector         string   `json:"selector,omitempty"`
	Selectors        []string `json:"selectors,omitempty"`
	Compare          bool     `json:"compare,omitempty"`
	Expected         string   `json:"expected,omitempty"`
	CompareRevision  bool     `json:"compare_revision,omitempty"`
	ExpectedRevision uint64   `json:"expected_revision,omitempty"`
}

type PathControlResponse struct {
	CoreID          string                    `json:"core_id"`
	Tag             string                    `json:"tag,omitempty"`
	State           string                    `json:"state"`
	Installed       bool                      `json:"installed"`
	Drained         bool                      `json:"drained"`
	Selector        string                    `json:"selector,omitempty"`
	Revision        uint64                    `json:"revision,omitempty"`
	ReceiptID       string                    `json:"receipt_id,omitempty"`
	ReceiptRevision uint64                    `json:"receipt_revision,omitempty"`
	ReceiptTag      string                    `json:"receipt_tag,omitempty"`
	Selections      []PathSelectorObservation `json:"selections,omitempty"`
}

type PathSelectorObservation struct {
	Selector  string `json:"selector"`
	Tag       string `json:"tag"`
	Revision  uint64 `json:"revision"`
	Installed bool   `json:"installed"`
}

func ControlOwnedPath(ctx context.Context, conn grpc.ClientConnInterface, request PathControlRequest) (PathControlResponse, error) {
	var result PathControlResponse
	body, err := json.Marshal(request)
	if err != nil {
		return result, err
	}
	response := &anypb.Any{}
	err = conn.Invoke(ctx, "/"+ownedPathsService+"/Control", &anypb.Any{TypeUrl: ownedPathsEnvelope, Value: body}, response)
	if err != nil {
		return result, err
	}
	limit := 4096
	if request.Action == "current-many" {
		limit = MaxPathSelectorBatch * limit
	}
	if response.TypeUrl != ownedPathsEnvelope || len(response.Value) > limit || json.Unmarshal(response.Value, &result) != nil {
		return result, status.Error(codes.DataLoss, "invalid owned path response")
	}
	return result, nil
}

func InstallOwnedPath(ctx context.Context, conn grpc.ClientConnInterface, definition *core.OutboundHandlerConfig) (PathControlResponse, error) {
	var result PathControlResponse
	response := &anypb.Any{}
	if err := conn.Invoke(ctx, "/"+ownedPathsService+"/Install", &AddOutboundRequest{Outbound: definition}, response); err != nil {
		return result, err
	}
	if response.TypeUrl != ownedPathsEnvelope || len(response.Value) > 4096 || json.Unmarshal(response.Value, &result) != nil {
		return result, status.Error(codes.DataLoss, "invalid owned path response")
	}
	return result, nil
}

type ownedPathsServer interface {
	Control(context.Context, *anypb.Any) (*anypb.Any, error)
	Install(context.Context, *AddOutboundRequest) (*anypb.Any, error)
}

func registerOwnedPaths(server *grpc.Server, registry *ownedPaths) {
	server.RegisterService(&grpc.ServiceDesc{
		ServiceName: ownedPathsService, HandlerType: (*ownedPathsServer)(nil),
		Methods: []grpc.MethodDesc{
			{MethodName: "Control", Handler: func(srv any, ctx context.Context, decode func(any) error, interceptor grpc.UnaryServerInterceptor) (any, error) {
				in := &anypb.Any{}
				if err := decode(in); err != nil {
					return nil, err
				}
				invoke := func(ctx context.Context, request any) (any, error) {
					return srv.(ownedPathsServer).Control(ctx, request.(*anypb.Any))
				}
				if interceptor == nil {
					return invoke(ctx, in)
				}
				return interceptor(ctx, in, &grpc.UnaryServerInfo{Server: srv, FullMethod: "/" + ownedPathsService + "/Control"}, invoke)
			}},
			{MethodName: "Install", Handler: func(srv any, ctx context.Context, decode func(any) error, interceptor grpc.UnaryServerInterceptor) (any, error) {
				in := &AddOutboundRequest{}
				if err := decode(in); err != nil {
					return nil, err
				}
				invoke := func(ctx context.Context, request any) (any, error) {
					return srv.(ownedPathsServer).Install(ctx, request.(*AddOutboundRequest))
				}
				if interceptor == nil {
					return invoke(ctx, in)
				}
				return interceptor(ctx, in, &grpc.UnaryServerInfo{Server: srv, FullMethod: "/" + ownedPathsService + "/Install"}, invoke)
			}},
		},
	}, registry)
}
