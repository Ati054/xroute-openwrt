package settings

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
	"strings"

	"github.com/Ati054/xroute-openwrt/internal/subscription"
)

const MaxBackupBytes = 2 << 20

type backupFile struct {
	Version  int                       `json:"version"`
	Sections map[string]map[string]any `json:"sections"`
	Inputs   map[string][]byte         `json:"inputs,omitempty"`
}

var backupKey = regexp.MustCompile(`^[a-zA-Z0-9_]+$`)

func validBackupKey(key string) bool {
	return backupKey.MatchString(key) && key != "__proto__" && key != "constructor" && key != "prototype"
}

func ExportBackup(ctx context.Context, inputRoot string) ([]byte, error) {
	sections, err := readCommittedUCIPackage(ctx, "resproxy")
	if err != nil {
		return nil, err
	}
	backup := backupFile{Version: 1, Sections: sections, Inputs: make(map[string][]byte)}
	remaining := MaxBackupBytes
	for _, section := range sections {
		ref, _ := section["input_ref"].(string)
		if section[".type"] != "subscription" || ref == "" || backup.Inputs[ref] != nil {
			continue
		}
		body, err := subscription.ReadInput(ctx, inputRoot, subscription.InputRef(ref))
		if err != nil {
			return nil, errors.New("manual connection data is unavailable")
		}
		remaining -= len(body)
		if remaining < 0 {
			return nil, errors.New("backup exceeds the size limit")
		}
		backup.Inputs[ref] = body
	}
	encoded, err := json.Marshal(backup)
	if len(encoded) > MaxBackupBytes {
		return nil, errors.New("backup exceeds the size limit")
	}
	return encoded, err
}

func ImportBackup(ctx context.Context, inputRoot string, body []byte) (map[string]map[string]any, error) {
	var backup backupFile
	if len(body) > MaxBackupBytes || json.Unmarshal(body, &backup) != nil || backup.Version != 1 || len(backup.Sections) > 256 || backup.Sections["main"][".type"] != "main" {
		return nil, errors.New("invalid XRoute backup")
	}
	indexes := make(map[float64]bool)
	references := make(map[string]bool)
	for id, section := range backup.Sections {
		typ, _ := section[".type"].(string)
		index, ordered := section[".index"].(float64)
		if !validBackupKey(id) || !validBackupKey(typ) || !ordered || index < 0 || index >= float64(len(backup.Sections)) || index != float64(int(index)) || indexes[index] {
			return nil, errors.New("invalid backup section metadata")
		}
		indexes[index] = true
		for option := range section {
			if !strings.HasPrefix(option, ".") && !validBackupKey(option) {
				return nil, errors.New("invalid backup option name")
			}
		}
		if ref, _ := section["input_ref"].(string); typ == "subscription" && ref != "" {
			references[ref] = true
		}
	}
	if len(references) != len(backup.Inputs) {
		return nil, errors.New("missing or unrelated connection data in backup")
	}
	for ref := range references {
		body := backup.Inputs[ref]
		sha := sha256.Sum256(body)
		if len(body) == 0 || hex.EncodeToString(sha[:]) != ref {
			return nil, errors.New("connection data in backup failed verification")
		}
	}
	network, err := readCommittedUCIPackage(ctx, "network")
	if err != nil {
		return nil, err
	}
	sections, _, err := migrateRouteSchema(ctx, backup.Sections, network)
	if err != nil {
		return nil, errors.New("backup settings are invalid on this router")
	}
	for _, body := range backup.Inputs {
		if _, err := subscription.PutInput(ctx, inputRoot, bytes.NewReader(body)); err != nil {
			return nil, err
		}
	}
	return sections, nil
}
