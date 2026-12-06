package xray

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"time"

	"github.com/xtls/xray-core/app/proxyman"
	handler "github.com/xtls/xray-core/app/proxyman/command"
	router "github.com/xtls/xray-core/app/router/command"
	stats "github.com/xtls/xray-core/app/stats/command"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/core"
	confserial "github.com/xtls/xray-core/infra/conf/serial"
	_ "github.com/xtls/xray-core/main/distro/all"
	"google.golang.org/grpc"
	"google.golang.org/grpc/backoff"
	"google.golang.org/grpc/credentials/insecure"
)

// APIClient reuses separate mutation/telemetry and heartbeat transports.
// Command retains the transaction/readback contract without starting a
// second Go runtime for each handler or routing operation.
type APIClient struct {
	conn      *grpc.ClientConn
	heartbeat *grpc.ClientConn
	server    string
}

type Embedded struct {
	*APIClient
	core *core.Instance
}

func StartEmbedded(config []byte, server string) (*Embedded, error) {
	instance, err := core.StartInstance("json", config)
	if err != nil {
		return nil, err
	}
	client, err := NewAPIClient(server)
	if err != nil {
		instance.Close()
		return nil, err
	}
	return &Embedded{core: instance, APIClient: client}, nil
}

// NewAPIClient shares a bounded, persistent control connection for either core
// execution model. A process comparison must not reintroduce CLI subprocesses.
func NewAPIClient(server string) (*APIClient, error) {
	options := apiClientDialOptions(server)
	controlOptions := append(append([]grpc.DialOption(nil), options...),
		grpc.WithDefaultCallOptions(grpc.MaxCallRecvMsgSize(32<<20), grpc.MaxCallSendMsgSize(32<<20)))
	conn, err := grpc.NewClient(server, controlOptions...)
	if err != nil {
		return nil, err
	}
	// Handler/routing mutations can fill or stall their HTTP/2 transport.
	// Keep the small watchdog RPC independent so transport backpressure does
	// not cause a healthy core and all its client streams to be restarted.
	heartbeat, err := grpc.NewClient(server, options...)
	if err != nil {
		conn.Close()
		return nil, err
	}
	return &APIClient{conn: conn, heartbeat: heartbeat, server: server}, nil
}

func apiClientDialOptions(server string) []grpc.DialOption {
	options := []grpc.DialOption{grpc.WithTransportCredentials(insecure.NewCredentials())}
	host, _, err := net.SplitHostPort(server)
	if err == nil && net.ParseIP(host).IsLoopback() {
		// The client is created before the local core finishes starting. The
		// remote-server backoff otherwise hides its ready API for extra seconds.
		policy := backoff.DefaultConfig
		policy.BaseDelay, policy.MaxDelay = 100*time.Millisecond, time.Second
		options = append(options, grpc.WithConnectParams(grpc.ConnectParams{
			Backoff: policy, MinConnectTimeout: 20 * time.Second,
		}))
	}
	return options
}

func (e *APIClient) Close() error { return errors.Join(e.heartbeat.Close(), e.conn.Close()) }
func (e *Embedded) Close() error  { return errors.Join(e.APIClient.Close(), e.core.Close()) }

func (e *APIClient) Command(parent context.Context, _ string, args ...string) ([]byte, error) {
	if err := parent.Err(); err != nil {
		return nil, err
	}
	if len(args) < 2 || args[0] != "api" {
		return nil, errors.New("embedded API requires an action")
	}
	flags := flag.NewFlagSet(args[1], flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	server := e.server
	flags.StringVar(&server, "server", e.server, "")
	flags.StringVar(&server, "s", e.server, "")
	timeout := 5
	flags.IntVar(&timeout, "timeout", 5, "")
	flags.IntVar(&timeout, "t", 5, "")
	balancer := flags.String("b", "", "")
	email := flags.String("email", "", "")
	statName := flags.String("name", "", "")
	appendRules := flags.Bool("append", false, "")
	if err := flags.Parse(args[2:]); err != nil {
		return nil, err
	}
	if server != e.server || timeout <= 0 || timeout > 600 {
		return nil, errors.New("invalid embedded API endpoint or timeout")
	}
	ctx, cancel := context.WithTimeout(parent, time.Duration(timeout)*time.Second)
	defer cancel()
	rest := flags.Args()
	routing := router.NewRoutingServiceClient(e.conn)
	handlers := handler.NewHandlerServiceClient(e.conn)
	switch args[1] {
	case "bi":
		if len(rest) != 1 {
			return nil, errors.New("balancer tag required")
		}
		result, err := routing.GetBalancerInfo(ctx, &router.GetBalancerInfoRequest{Tag: rest[0]})
		if err != nil {
			return nil, err
		}
		target := result.GetBalancer().GetOverride().GetTarget()
		if target == "" {
			return []byte("  - Selects:\n"), nil
		}
		return []byte(fmt.Sprintf("  - Selecting Override:\n    1   %s\n  - Selects:\n", target)), nil
	case "bo":
		if *balancer == "" || len(rest) != 1 {
			return nil, errors.New("balancer and target required")
		}
		_, err := routing.OverrideBalancerTarget(ctx, &router.OverrideBalancerTargetRequest{BalancerTag: *balancer, Target: rest[0]})
		return nil, err
	case "lso":
		result, err := handlers.ListOutbounds(ctx, &handler.ListOutboundsRequest{})
		if err != nil {
			return nil, err
		}
		// Project tags only. Never return credentials to callers of inventory.
		tags := make([]map[string]string, 0, len(result.Outbounds))
		for _, out := range result.Outbounds {
			tags = append(tags, map[string]string{"tag": out.Tag})
		}
		return json.Marshal(map[string]any{"outbounds": tags})
	case "lsi":
		result, err := handlers.ListInbounds(ctx, &handler.ListInboundsRequest{})
		if err != nil {
			return nil, err
		}
		inlets := make(map[string][]int, len(result.Inbounds))
		for _, inlet := range result.Inbounds {
			inlets[inlet.Tag] = nil
			if receiver := inlet.ReceiverSettings; receiver != nil {
				message, err := receiver.GetInstance()
				if err != nil {
					return nil, err
				}
				if config, ok := message.(*proxyman.ReceiverConfig); ok {
					for _, ports := range config.GetPortList().GetRange() {
						for port := ports.GetFrom(); port <= ports.GetTo() && port <= 65535; port++ {
							inlets[inlet.Tag] = append(inlets[inlet.Tag], int(port))
						}
					}
				}
			}
		}
		return json.Marshal(inlets)
	case "rmi":
		if len(rest) != 1 {
			return nil, errors.New("inbound tag required")
		}
		_, err := handlers.RemoveInbound(ctx, &handler.RemoveInboundRequest{Tag: rest[0]})
		return nil, err
	case "rmo":
		if len(rest) != 1 {
			return nil, errors.New("outbound tag required")
		}
		_, err := handlers.RemoveOutbound(ctx, &handler.RemoveOutboundRequest{Tag: rest[0]})
		return nil, err
	case "adi", "ado", "adrules":
		if len(rest) != 1 {
			return nil, errors.New("one configuration file required")
		}
		f, err := os.Open(rest[0])
		if err != nil {
			return nil, err
		}
		defer f.Close()
		info, err := f.Stat()
		if err != nil {
			return nil, err
		}
		if !info.Mode().IsRegular() || info.Size() > 32<<20 {
			return nil, errors.New("invalid API configuration file")
		}
		config, err := confserial.DecodeJSONConfig(io.LimitReader(f, 32<<20))
		if err != nil {
			return nil, err
		}
		if err = ctx.Err(); err != nil {
			return nil, err
		}
		if args[1] == "adi" {
			if len(config.InboundConfigs) != 1 {
				return nil, errors.New("one inbound required")
			}
			inlet, err := config.InboundConfigs[0].Build()
			if err != nil {
				return nil, err
			}
			_, err = handlers.AddInbound(ctx, &handler.AddInboundRequest{Inbound: inlet})
			return nil, err
		}
		if args[1] == "ado" {
			if len(config.OutboundConfigs) != 1 {
				return nil, errors.New("one outbound required")
			}
			out, err := config.OutboundConfigs[0].Build()
			if err != nil {
				return nil, err
			}
			if err = ctx.Err(); err != nil {
				return nil, err
			}
			_, err = handlers.AddOutbound(ctx, &handler.AddOutboundRequest{Outbound: out})
			return nil, err
		}
		if config.RouterConfig == nil {
			return nil, errors.New("routing configuration required")
		}
		rules, err := config.RouterConfig.Build()
		if err != nil {
			return nil, err
		}
		if err = ctx.Err(); err != nil {
			return nil, err
		}
		_, err = routing.AddRule(ctx, &router.AddRuleRequest{Config: serial.ToTypedMessage(rules), ShouldAppend: *appendRules})
		return nil, err
	case "statsquery":
		result, err := stats.NewStatsServiceClient(e.conn).QueryStats(ctx, &stats.QueryStatsRequest{Pattern: "sb-gateway>>>active>>>"})
		if err != nil {
			return nil, err
		}
		return json.Marshal(result.GetStat())
	case "stats":
		if *statName == "" {
			return nil, errors.New("counter name required")
		}
		result, err := stats.NewStatsServiceClient(e.heartbeat).GetStats(ctx, &stats.GetStatsRequest{Name: *statName})
		if err != nil {
			return nil, err
		}
		return json.Marshal(result)
	case "statssys":
		result, err := stats.NewStatsServiceClient(e.conn).GetSysStats(ctx, &stats.SysStatsRequest{})
		if err != nil {
			return nil, err
		}
		return json.Marshal(result)
	case "statsonline":
		result, err := stats.NewStatsServiceClient(e.conn).GetStatsOnline(ctx, &stats.GetStatsRequest{Name: "user>>>" + *email + ">>>online"})
		if err != nil {
			return nil, err
		}
		return json.Marshal(map[string]any{"stat": map[string]any{"name": result.GetStat().GetName(), "value": result.GetStat().GetValue()}})
	default:
		return nil, fmt.Errorf("unsupported embedded API action %q", args[1])
	}
}
