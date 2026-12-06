package subscription

import (
	"context"
	"errors"

	"github.com/Ati054/xroute-openwrt/internal/catalog"
)

// StreamValidated emits one accepted connection at a time. Zero removes the
// count cap; byte, structured-record and YAML limits remain independently active.
// A storage or cancellation error aborts the transaction, never truncates it.
func StreamValidated(ctx context.Context, providerID string, body []byte, maxNodes int, validate func(catalog.Node) error, emit func(catalog.Node) error) (ParseStats, error) {
	var prepare func(*catalog.Node) error
	if validate != nil {
		prepare = func(node *catalog.Node) error { return validate(*node) }
	}
	return StreamPrepared(ctx, providerID, body, maxNodes, prepare, emit)
}

// StreamPrepared passes the validated node, including derived metadata, to emit.
func StreamPrepared(ctx context.Context, providerID string, body []byte, maxNodes int, prepare func(*catalog.Node) error, emit func(catalog.Node) error) (ParseStats, error) {
	if emit == nil || providerID == "" {
		return ParseStats{}, errors.New("subscription destination and source are required")
	}
	var check func(map[string]any) error
	var node catalog.Node
	if prepare != nil {
		// The parser emits each accepted record immediately after validation.
		check = func(raw map[string]any) error {
			node = catalogNode(providerID, raw)
			return prepare(&node)
		}
	}
	_, stats, err := parseProxySubscriptionTo(body, maxNodes, check, func(raw map[string]any) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if prepare == nil {
			node = catalogNode(providerID, raw)
		}
		err := emit(node)
		node = catalog.Node{}
		return err
	})
	if ctx.Err() != nil {
		return stats, ctx.Err()
	}
	return stats, err
}
