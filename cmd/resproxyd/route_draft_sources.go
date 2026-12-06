package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"time"

	"github.com/Ati054/xroute-openwrt/internal/catalog"
	"github.com/Ati054/xroute-openwrt/internal/daemon"
	"github.com/Ati054/xroute-openwrt/internal/selection"
)

func checkRouteDraftSources(paths daemon.Paths, input io.Reader) error {
	const maxDraftCheck = 1 << 20
	body, err := io.ReadAll(io.LimitReader(input, maxDraftCheck+1))
	if err != nil || len(body) > maxDraftCheck {
		return errors.New("could not read the route draft source check")
	}
	var request selection.DraftSourceCheck
	if json.Unmarshal(body, &request) != nil {
		return errors.New("invalid route draft source check")
	}
	// The LuCI transaction holds a shared settings lock around this check.
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	result := make(chan error, 1)
	go func() {
		result <- request.Check(ctx, func(ctx context.Context) ([]catalog.Node, error) {
			return daemon.CatalogInventory(ctx, paths)
		})
	}()
	select {
	case err := <-result:
		return err
	case <-ctx.Done():
		// Flat catalog metadata may still be blocked in a filesystem read.
		// This short-lived CLI process can exit and release the caller's lock.
		return ctx.Err()
	}
}
