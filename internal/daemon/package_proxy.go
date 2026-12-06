package daemon

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"time"

	"github.com/Ati054/xroute-openwrt/internal/xray"
)

func packageProxyReadyValue(ctx context.Context, base xray.BaseConfig, confirm func(context.Context, string) (xray.OwnedSelectionState, error)) []byte {
	selector := base.PackageProxySelector()
	if selector == "" {
		return nil
	}
	state, err := confirm(ctx, selector)
	if err != nil || state.Pending || state.Tag == "block" || state.Tag == "direct-wan" || state.Tag == "" || state.Fingerprint == "" {
		return nil
	}
	return []byte(fmt.Sprintf("%s %d\n", base.PackagePolicy, xray.PackageProxyPort))
}

func replacePackageProxyReady(path string, value []byte) error {
	return replaceRuntimeValue(path, value)
}

func replaceRuntimeValue(path string, value []byte) error {
	if len(value) == 0 {
		err := os.Remove(path)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if existing, err := os.ReadFile(path); err == nil && bytes.Equal(existing, value) {
		return nil
	}
	file, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+"-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	_, writeErr := file.Write(value)
	if err := errors.Join(writeErr, file.Close()); err != nil {
		return err
	}
	return os.Rename(file.Name(), path)
}

func readPackageProxyReady(ctx context.Context, base xray.BaseConfig, current func() xray.BaseConfig, acquire xray.CoreScopeProvider) []byte {
	if base.PackagePolicy == "" {
		return nil
	}
	scope, err := acquire()
	if err != nil {
		return nil
	}
	check, stop := context.WithTimeout(ctx, 400*time.Millisecond)
	defer stop()
	value := packageProxyReadyValue(check, base, scope.ConfirmedSelection)
	latest := current()
	if scope.Err() != nil || latest.PackagePolicy != base.PackagePolicy || latest.PackageProxySelector() != base.PackageProxySelector() {
		return nil
	}
	return value
}

func watchPackageProxyReady(ctx context.Context, path string, current func() xray.BaseConfig, acquire xray.CoreScopeProvider, changes <-chan struct{}) {
	const interval = 500 * time.Millisecond
	ticker := time.NewTicker(interval)
	ticker.Stop()
	defer ticker.Stop()
	defer replacePackageProxyReady(path, nil)
	var checks <-chan time.Time
	var lastErr string
	// The startup check may have published a marker before the watch began.
	published := true
	for {
		base := current()
		value := readPackageProxyReady(ctx, base, current, acquire)
		if published || len(value) != 0 {
			if err := replacePackageProxyReady(path, value); err != nil {
				if message := err.Error(); message != lastErr {
					log.Printf("resproxy: system package proxy readiness unavailable: %v", err)
					lastErr = message
				}
			} else {
				lastErr = ""
				published = len(value) != 0
			}
		}
		// Keep retrying transient marker removal failures after disablement.
		needChecks := base.PackagePolicy != "" || published
		if needChecks && checks == nil {
			ticker.Reset(interval)
			checks = ticker.C
		} else if !needChecks && checks != nil {
			ticker.Stop()
			checks = nil
		}
		select {
		case <-ctx.Done():
			return
		case <-checks:
		case <-changes:
		}
	}
}
