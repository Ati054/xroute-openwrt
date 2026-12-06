package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/Ati054/xroute-openwrt/internal/daemon"
	"github.com/Ati054/xroute-openwrt/internal/settings"
	"github.com/Ati054/xroute-openwrt/internal/subscription"
	"github.com/Ati054/xroute-openwrt/internal/xray"
)

func warpSettings() error {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	config, err := settings.ReadSystemSubscriptions(ctx)
	if err != nil {
		return errors.New("WARP settings unavailable")
	}
	root := filepath.Join(daemon.DefaultPaths().DataRoot, "inputs")
	profiles := make(map[subscription.InputRef]subscription.WARPSettings)
	seen := make(map[subscription.InputRef]bool)
	for _, source := range config.Subscriptions {
		ref := subscription.InputRef(source.InputRef)
		if source.Kind != "manual" || !ref.Valid() || seen[ref] {
			continue
		}
		seen[ref] = true
		if profile, ok := subscription.ReadWARPSettings(ctx, root, ref); ok {
			profiles[ref] = profile
		}
		if ctx.Err() != nil {
			break
		}
	}
	return json.NewEncoder(os.Stdout).Encode(profiles)
}

func warpRegister(args []string) error {
	usage := errors.New("usage: warp-register {masque|wireguard} --accept-terms [--route {wan|proxy}] [--endpoint IP:PORT] [--transport {h3|h2}] [--sni NAME] [--tls-fragment] [--udp-noise] [--udp-ports PORTS]")
	if len(args) < 2 || args[1] != "--accept-terms" || args[0] != "masque" && args[0] != "wireguard" {
		return usage
	}
	var options subscription.WARPTunnelOptions
	flags := flag.NewFlagSet("warp-register", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	route := flags.String("route", "wan", "")
	flags.StringVar(&options.Endpoint, "endpoint", "", "")
	flags.StringVar(&options.Transport, "transport", "", "")
	flags.StringVar(&options.ServerName, "sni", "", "")
	flags.BoolVar(&options.Fragment, "tls-fragment", false, "")
	flags.BoolVar(&options.UDPNoise, "udp-noise", false, "")
	flags.StringVar(&options.UDPPorts, "udp-ports", "", "")
	if err := flags.Parse(args[2:]); err != nil || flags.NArg() != 0 || (*route != "wan" && *route != "proxy") {
		return usage
	}
	var proxyPort int
	if *route == "proxy" {
		proxyPort = xray.DefaultBaseConfig().HTTPPort
	}
	ctx, cancel := context.WithTimeout(context.Background(), 14*time.Second)
	defer cancel()
	ref, err := subscription.RegisterWARPInput(ctx, filepath.Join(daemon.DefaultPaths().DataRoot, "inputs"), args[0], true, proxyPort, options, xray.ValidateOutbound)
	if err != nil {
		// Registration errors are fixed codes. Never pass a transport or
		// upstream validation error to the web UI or the command log.
		return json.NewEncoder(os.Stdout).Encode(map[string]string{"error": err.Error()})
	}
	return json.NewEncoder(os.Stdout).Encode(struct {
		Ref   subscription.InputRef `json:"ref"`
		Nodes int                   `json:"nodes"`
	}{ref, 1})
}
