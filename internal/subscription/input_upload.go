package subscription

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"

	"github.com/Ati054/xroute-openwrt/internal/catalog"
)

// ImportUpload reads only a one-use random upload slot, not a caller-supplied
// filesystem path. Uploaded credentials never appear in command arguments.
func ImportUpload(ctx context.Context, uploadRoot, privateRoot, token string, validate func(catalog.Node) error, graph ...ManualGraphValidator) (InputRef, int, error) {
	ref, counts, err := importUpload(ctx, uploadRoot, privateRoot, token, validate, false, strictManualGraphValidator(graph))
	return ref, counts.Nodes, err
}

// ImportConfigurationUpload keeps verified independent entries and reports
// rejected ones. Graphs are staged only after all remaining references are validated.
func ImportConfigurationUpload(ctx context.Context, uploadRoot, privateRoot, token string, validate func(catalog.Node) error, graph ...ManualFileGraphValidator) (InputRef, ManualInputCounts, error) {
	return importUpload(ctx, uploadRoot, privateRoot, token, validate, true, graph...)
}

func importUpload(ctx context.Context, uploadRoot, privateRoot, token string, validate func(catalog.Node) error, filterList bool, graph ...ManualFileGraphValidator) (InputRef, ManualInputCounts, error) {
	var empty ManualInputCounts
	body, err := ConsumePrivateUpload(ctx, uploadRoot, token, MaxFeedBytes)
	if err != nil {
		return "", empty, err
	}
	body, counts, err := prepareManualInput(ctx, body, validate, filterList, graph...)
	if err != nil {
		return "", empty, err
	}
	ref, err := PutInput(ctx, privateRoot, bytes.NewReader(body))
	return ref, counts, err
}

// ConsumePrivateUpload accepts a one-use upload slot and rejects filesystem aliases.
func ConsumePrivateUpload(ctx context.Context, uploadRoot, token string, limit int64) ([]byte, error) {
	decoded, err := hex.DecodeString(token)
	if err != nil || len(decoded) != 16 || hex.EncodeToString(decoded) != token {
		return nil, errors.New("invalid connection upload slot")
	}
	path := filepath.Join(uploadRoot, "xroute-input-"+token)
	before, err := os.Lstat(path)
	if err != nil || !before.Mode().IsRegular() || before.Mode().Perm()&0077 != 0 {
		return nil, errors.New("connection upload unavailable or permissions too broad")
	}
	file, err := openPrivateInput(path)
	if err != nil {
		return nil, errors.New("connection upload unavailable")
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil || !os.SameFile(before, opened) {
		return nil, errors.New("connection upload changed")
	}
	defer func() {
		if current, err := os.Lstat(path); err == nil && os.SameFile(opened, current) {
			_ = os.Remove(path)
		}
	}()
	if opened.Size() > limit {
		return nil, errors.New("connection upload exceeds the size limit")
	}
	body, err := io.ReadAll(io.LimitReader(contextInputReader{ctx, file}, limit+1))
	if err != nil || len(body) == 0 || int64(len(body)) > limit {
		return nil, errors.New("connection upload is empty, invalid or too large")
	}
	return body, ctx.Err()
}
