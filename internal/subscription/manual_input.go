package subscription

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"unicode/utf8"

	"github.com/Ati054/xroute-openwrt/internal/catalog"
	"github.com/Ati054/xroute-openwrt/internal/connectiongraph"
)

var errManualInput = errors.New("connection input is invalid or contains unsupported settings; previous input retained")

// ManualGraphValidator checks an entire normalized graph document without
// publishing it. Its count is the number of connection nodes, excluding pools.
type ManualGraphValidator func(context.Context, []byte) (int, error)

type ManualFileGraphValidator func(context.Context, []byte) (ManualInputCounts, error)

func strictManualGraphValidator(graph []ManualGraphValidator) ManualFileGraphValidator {
	if len(graph) != 1 || graph[0] == nil {
		return nil
	}
	return func(ctx context.Context, body []byte) (ManualInputCounts, error) {
		count, err := graph[0](ctx, body)
		return ManualInputCounts{Nodes: count}, err
	}
}

// PrepareManualInput accepts the same connection documents as a subscription,
// plus a single native outbound or Clash proxy object. It never follows URLs.
// A manual edit is all-or-nothing: a partially understood file is not saved.
func PrepareManualInput(ctx context.Context, body []byte, validate func(catalog.Node) error, graph ...ManualGraphValidator) ([]byte, int, error) {
	prepared, counts, err := prepareManualInput(ctx, body, validate, false, strictManualGraphValidator(graph))
	return prepared, counts.Nodes, err
}

type ManualInputCounts struct {
	Nodes   int `json:"nodes"`
	Skipped int `json:"skipped"`
}

func prepareManualInput(ctx context.Context, body []byte, validate func(catalog.Node) error, filterList bool, graph ...ManualFileGraphValidator) ([]byte, ManualInputCounts, error) {
	var empty ManualInputCounts
	if len(body) > MaxFeedBytes || !utf8.Valid(body) {
		return nil, empty, errors.New("connection input must be UTF-8 within the size limit")
	}
	text := connectionJSON(bytes.TrimPrefix(bytes.TrimSpace(body), []byte("\xef\xbb\xbf")))
	sip008 := false
	if len(text) > 0 && text[0] == '{' {
		var single map[string]json.RawMessage
		if json.Unmarshal(text, &single) != nil {
			return nil, empty, errors.New("invalid connection JSON")
		}
		sip008 = single["servers"] != nil
		// SIP008 allows vendor metadata with these names.
		if !sip008 && (single["protocol"] != nil || single["type"] != nil) {
			body = append(append([]byte{'['}, text...), ']')
		} else if !sip008 && single["endpoint_pub_key"] != nil {
			raw, err := decodeGraphDocument(text)
			if err != nil {
				return nil, empty, errManualInput
			}
			outbound, usque, err := usqueOutbound(raw)
			if err != nil || !usque {
				return nil, empty, errManualInput
			}
			body, err = canonicalJSON(map[string]any{"outbounds": []any{outbound}})
			if err != nil {
				return nil, empty, errManualInput
			}
		}
	} else if len(text) > 0 && text[0] != '[' && !supportedProxyLink(strings.ToLower(string(text))) {
		// Also accept one proxy copied from a YAML proxies list.
		if single, err := decodeGraphDocument(text); err == nil && value(single, "type", "protocol") != "" {
			body, err = canonicalJSON(map[string]any{"proxies": []any{single}})
			if err != nil {
				return nil, empty, errors.New("invalid connection YAML")
			}
		}
	}
	var count int
	var stats ParseStats
	var err error
	batchGraph := filterList && len(graph) == 1 && graph[0] != nil
	if !batchGraph {
		count, stats, err = countManualNodes(ctx, body, validate)
	}
	if batchGraph || errors.Is(err, errConnectionGraphRequired) {
		if len(graph) != 1 || graph[0] == nil {
			return nil, empty, errConnectionGraphRequired
		}
		counts, err := graph[0](ctx, body)
		if err != nil {
			return nil, empty, safeManualGraphError(err)
		}
		if ctx.Err() != nil {
			return nil, empty, ctx.Err()
		}
		if counts.Nodes <= 0 || counts.Skipped < 0 {
			return nil, empty, errManualInput
		}
		return body, counts, nil
	}
	if ctx.Err() != nil {
		return nil, empty, ctx.Err()
	}
	if err != nil || count <= 0 {
		// Parser/core errors can contain credentials or entire input fragments.
		return nil, empty, safeManualGraphError(err)
	}
	if stats.Skipped() == 0 {
		return body, ManualInputCounts{Nodes: count}, nil
	}
	if !filterList {
		if sip008 && stats.Unsupported != 0 {
			return nil, empty, graphFailure("sip008-unsupported-plugin")
		}
		return nil, empty, errManualInput
	}
	if sip008 {
		return body, ManualInputCounts{Nodes: count, Skipped: stats.Skipped()}, nil
	}
	filtered, err := filterManualList(ctx, body, validate)
	if err != nil {
		return nil, empty, safeManualGraphError(err)
	}
	verifiedCount, verifiedStats, err := countManualNodes(ctx, filtered, validate)
	if err != nil || verifiedCount != count || verifiedStats.Skipped() != 0 {
		return nil, empty, errManualInput
	}
	return filtered, ManualInputCounts{Nodes: count, Skipped: stats.Skipped()}, nil
}

func countManualNodes(ctx context.Context, body []byte, validate func(catalog.Node) error) (int, ParseStats, error) {
	count := 0
	stats, err := StreamValidated(ctx, "manual-input", body, 0, validate, func(catalog.Node) error {
		count++
		return nil
	})
	return count, stats, err
}

// filterManualList is called only after the flat parser has accepted the input
// as independent connections. It keeps the original definitions of accepted
// entries so a later graph refresh can validate the stored file on its own.
func filterManualList(ctx context.Context, body []byte, validate func(catalog.Node) error) ([]byte, error) {
	text := graphInputBody(body)
	structured := bytes.HasPrefix(text, []byte("{")) || bytes.HasPrefix(text, []byte("[")) || isStructuredSubscriptionYAML(text)
	if !structured {
		var accepted bytes.Buffer
		for len(text) > 0 {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			var line []byte
			line, text = cutGraphLine(text)
			if !supportedProxyLink(strings.ToLower(string(line))) {
				continue
			}
			count, stats, err := countManualNodes(ctx, line, validate)
			if err == nil && count == 1 && stats.Skipped() == 0 {
				accepted.Write(line)
				accepted.WriteByte('\n')
			}
		}
		return accepted.Bytes(), ctx.Err()
	}
	root, err := decodeGraphDocument(text)
	if err != nil {
		return nil, err
	}
	var key string
	for _, candidate := range []string{"proxies", "outbounds", "endpoints"} {
		if root[candidate] == nil {
			continue
		}
		if key != "" {
			return nil, errManualInput
		}
		key = candidate
	}
	entries, ok := root[key].([]any)
	if !ok {
		return nil, errManualInput
	}
	accepted := make([]any, 0, len(entries))
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		single, err := canonicalJSON(map[string]any{key: []any{entry}})
		if err != nil {
			return nil, err
		}
		count, stats, err := countManualNodes(ctx, single, validate)
		if err == nil && count > 0 && stats.Skipped() == 0 {
			accepted = append(accepted, entry)
		}
	}
	root[key] = accepted
	return canonicalJSON(root)
}

// ValidateManualGraph admits the graph with the same compiler and canonical
// definition boundary as subscription refresh, without writing a catalog.
func ValidateManualGraph(ctx context.Context, body []byte, validate func(catalog.Node) error,
	admitNode func(context.Context, catalog.Node) (connectiongraph.Transport, error), render func(catalog.Node) (json.RawMessage, error),
	admitOwn GraphAdmitter,
) (int, error) {
	const source = "manual-input"
	graph, err := ParseConnectionGraphAdmitted(ctx, source, body, validate, admitNode)
	if err != nil {
		return 0, safeManualGraphError(err)
	}
	if graph.Stats.Skipped() != 0 || len(graph.Connections) == 0 {
		return 0, errManualInput
	}
	if _, err := graph.CatalogDraft(ctx, source, render, admitOwn); err != nil {
		return 0, safeManualGraphError(err)
	}
	return len(graph.Connections), nil
}

// ValidateManualFileGraph uses the same batch policy as refreshing this file
// later. The private store retains the original document and its references.
func ValidateManualFileGraph(ctx context.Context, body []byte, validate func(catalog.Node) error,
	admitNode func(context.Context, catalog.Node) (connectiongraph.Transport, error), render func(catalog.Node) (json.RawMessage, error),
	admitOwn GraphAdmitter,
) (ManualInputCounts, error) {
	const source = "manual-input"
	graph, err := ParseSubscriptionGraph(ctx, source, body, validate, admitNode)
	if err != nil {
		return ManualInputCounts{}, safeManualGraphError(err)
	}
	if _, err := graph.CatalogDraft(ctx, source, render, admitOwn); err != nil {
		return ManualInputCounts{}, safeManualGraphError(err)
	}
	return ManualInputCounts{Nodes: len(graph.Connections), Skipped: graph.Stats.Skipped()}, nil
}

func safeManualGraphError(err error) error {
	if errors.Is(err, context.Canceled) {
		return context.Canceled
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return context.DeadlineExceeded
	}
	var parse *subscriptionParseError
	if errors.As(err, &parse) && strings.HasPrefix(parse.message, "Subscription connection graph: ") {
		return parse
	}
	var graph *connectiongraph.ValidationError
	if errors.As(err, &graph) {
		return graph
	}
	return errManualInput
}
