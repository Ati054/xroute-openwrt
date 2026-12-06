package xray

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strconv"
	"strings"

	"github.com/Ati054/xroute-openwrt/internal/outbounddefinition"
	"github.com/Ati054/xroute-openwrt/internal/sip003"
)

// PathHandler is a private runtime definition, assembled on demand. Catalogs
// store each connection once; they never duplicate every ancestor per leaf.
type PathHandler struct {
	Tag        string          `json:"tag"`
	Definition json.RawMessage `json:"definition"`
}

type pathEnvelope struct {
	Version      int             `json:"_xroute_path"`
	Root         json.RawMessage `json:"root"`
	Dependencies []PathHandler   `json:"dependencies"`
}

const maxPathDefinitionBytes = 8 << 20

// The validated root references content-addressed parents, so its canonical
// digest includes transit semantics without depending on JSON formatting,
// physical handler incarnations or the topological order of sibling parents.
func PathFingerprint(body json.RawMessage) (string, error) {
	root, _, err := DecodePath(body)
	if err != nil {
		return "", err
	}
	canonical, err := json.Marshal(root)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(canonical)
	return hex.EncodeToString(sum[:]), nil
}

func canonicalPathOutbound(body json.RawMessage) (map[string]any, json.RawMessage, error) {
	if len(body) == 0 || len(body) > maxPathDefinitionBytes {
		return nil, nil, errors.New("invalid path outbound size")
	}
	out, decodeErr := outbounddefinition.Decode(body)
	if decodeErr != nil || out["_xroute_path"] != nil {
		return nil, nil, errors.New("invalid path outbound")
	}
	if _, err := outbounddefinition.References(out); err != nil {
		return nil, nil, errors.New("invalid path dependency")
	}
	protocol, ok := out["protocol"].(string)
	if !ok || protocol == "" {
		return nil, nil, errors.New("path outbound protocol is missing")
	}
	// The pinned core dispatches protocol identifiers case-insensitively.
	// Canonicalize before identity/ownership checks, including stateful carriers.
	out["protocol"] = strings.ToLower(protocol)
	delete(out, "tag")
	if _, _, err := sip003.DescribeOutbound(out); err != nil {
		return nil, nil, errors.New("invalid path helper")
	}
	canonical, err := json.Marshal(out)
	if err != nil {
		return nil, nil, errors.New("invalid path outbound")
	}
	return out, canonical, nil
}

// PathTag is content-addressed, including the already-versioned transit tag.
// A changed parent therefore versions all descendants without changing names.
func PathTag(body json.RawMessage) (string, error) {
	_, canonical, err := canonicalPathOutbound(body)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(canonical)
	return "xroute-path-" + hex.EncodeToString(sum[:]), nil
}

func pathReferences(out map[string]any) []string {
	refs, _ := outbounddefinition.References(out)
	return refs
}

// Ownership includes the location of each edge, not just its destination.
// Moving an allowed parent from upload to download (or to inactive options)
// changes the actual path even when the multiset of physical tags is equal.
func pathReferenceEdges(out any) map[string]string {
	edges := map[string]string{}
	var visit func(any, string)
	visit = func(value any, path string) {
		switch value := value.(type) {
		case map[string]any:
			for key, item := range value {
				escaped := strings.ReplaceAll(strings.ReplaceAll(key, "~", "~0"), "/", "~1")
				next := path + "/" + escaped
				if key == "dialerProxy" {
					if tag, ok := item.(string); ok {
						edges[next] = tag
					}
				}
				visit(item, next)
			}
		case []any:
			for index, item := range value {
				visit(item, path+"/"+strconv.Itoa(index))
			}
		}
	}
	visit(out, "")
	return edges
}

func EncodePath(root json.RawMessage, parents []PathHandler) (json.RawMessage, error) {
	if len(parents) == 0 {
		if _, _, err := DecodePath(root); err != nil {
			return nil, err
		}
		return root, nil
	}
	body, err := json.Marshal(pathEnvelope{Version: 1, Root: root, Dependencies: parents})
	if err != nil {
		return nil, errors.New("invalid path definition")
	}
	if _, _, err = DecodePath(body); err != nil {
		return nil, err
	}
	return body, nil
}

// DecodePath validates the entire private bundle before any API mutation.
// Bare definitions remain compatible with existing catalogs and probe lanes.
func DecodePath(body json.RawMessage) (map[string]any, []PathHandler, error) {
	if len(body) > maxPathDefinitionBytes {
		return nil, nil, errors.New("path definition exceeds its byte budget")
	}
	if _, err := outbounddefinition.Decode(body); err != nil {
		return nil, nil, errors.New("invalid path JSON")
	}
	var header struct {
		Version int `json:"_xroute_path"`
	}
	if json.Unmarshal(body, &header) != nil {
		return nil, nil, errors.New("invalid path definition")
	}
	if header.Version == 0 {
		out, _, err := canonicalPathOutbound(body)
		if err == nil && len(pathReferences(out)) != 0 {
			return nil, nil, errors.New("bare outbound has an unowned dependency")
		}
		return out, nil, err
	}
	var path pathEnvelope
	if header.Version != 1 || json.Unmarshal(body, &path) != nil || len(path.Dependencies) == 0 {
		return nil, nil, errors.New("invalid path envelope")
	}
	root, _, err := canonicalPathOutbound(path.Root)
	if err != nil {
		return nil, nil, err
	}
	known := make(map[string][]string, len(path.Dependencies))
	for i, parent := range path.Dependencies {
		out, canonical, err := canonicalPathOutbound(parent.Definition)
		if err != nil {
			return nil, nil, err
		}
		tag, err := PathTag(canonical)
		if err != nil || tag != parent.Tag || !strings.HasPrefix(tag, "xroute-path-") {
			return nil, nil, errors.New("path dependency identity mismatch")
		}
		if _, duplicate := known[tag]; duplicate {
			return nil, nil, errors.New("duplicate path dependency")
		}
		refs := pathReferences(out)
		for _, ref := range refs {
			if _, ok := known[ref]; !ok {
				return nil, nil, errors.New("path dependencies are missing or not ordered")
			}
		}
		known[tag] = refs
		path.Dependencies[i].Definition = canonical
	}
	reachable := map[string]bool{}
	queue := pathReferences(root)
	for len(queue) > 0 {
		tag := queue[len(queue)-1]
		queue = queue[:len(queue)-1]
		if reachable[tag] {
			continue
		}
		refs, ok := known[tag]
		if !ok {
			return nil, nil, errors.New("root transit is absent from its path")
		}
		reachable[tag] = true
		queue = append(queue, refs...)
	}
	if len(reachable) != len(known) {
		return nil, nil, errors.New("unreferenced path dependency")
	}
	return root, path.Dependencies, nil
}
