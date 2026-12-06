package daemon

import (
	"context"
	"errors"
	"os"
	"path/filepath"

	"github.com/Ati054/xroute-openwrt/internal/settings"
)

func protectionFile(paths Paths) string {
	return filepath.Join(paths.RunRoot, "capture-protected.active")
}
func ProtectionActive(paths Paths) bool { _, err := os.Stat(protectionFile(paths)); return err == nil }

func TransitionProtectionActive(paths Paths) bool {
	body, err := os.ReadFile(protectionFile(paths))
	return err == nil && string(body) == "planned routing transition\n"
}

type capturePreflight uint8

const (
	capturePreflightAlreadyChecked capturePreflight = iota
	capturePreflightRequired
	capturePreflightUnlessGuarded
)

func ProtectCapture(ctx context.Context, config settings.Config, paths Paths) error {
	return protectCapture(ctx, config, paths, capturePreflightRequired, "transition")
}

// ReassertCapture reinstalls a transition guard after the old daemon exits.
// The firewall still validates the replacement batch before committing it.
func ReassertCapture(ctx context.Context, config settings.Config, paths Paths) error {
	return protectCapture(ctx, config, paths, capturePreflightUnlessGuarded, "transition")
}

func protectCapture(ctx context.Context, config settings.Config, paths Paths, preflight capturePreflight, operation string) error {
	if !config.Enabled || !config.RouteEnabled {
		return nil
	}
	return withCaptureLifecycle(ctx, paths, func() error {
		if StartupFailed(paths) {
			return applyCaptureRecovery(ctx, paths)
		}
		if preflight == capturePreflightRequired || (preflight == capturePreflightUnlessGuarded && !ProtectionActive(paths)) {
			if err := requireCaptureCompatibility(ctx); err != nil {
				return err
			}
		}
		// The script publishes the marker before releasing the firewall lock.
		return installCaptureGuard(ctx, config, paths, operation)
	})
}
func ClearProtection(paths Paths) error {
	err := os.Remove(protectionFile(paths))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}
