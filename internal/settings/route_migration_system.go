package settings

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
)

var routeConfigChanged = errors.New("the routing configuration changed during migration")
var errRouteRecoveryFile = errors.New("the displaced routing configuration needs recovery")

// MigrateSystemRoutes runs before the upgraded daemon starts. LuCI's saved
// input stays intact if validation fails or an edit raced with the migration.
func MigrateSystemRoutes(ctx context.Context) error {
	const configPath = "/etc/config/resproxy"
	const data = "/etc/resproxy"
	const marker = data + "/.route-schema-v5"
	if _, err := os.Stat(marker); err == nil {
		return nil
	}
	original, err := os.ReadFile(configPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	pending, err := exec.CommandContext(ctx, "/sbin/uci", "changes", "resproxy").Output()
	if err != nil || len(bytes.TrimSpace(pending)) != 0 {
		return errors.New("the router has pending routing changes")
	}
	routes, err := readUCIPackage(ctx, "resproxy")
	if err != nil {
		return err
	}
	network, err := readUCIPackage(ctx, "network")
	if err != nil {
		return err
	}
	sections, changed, err := migrateRouteSchema(ctx, routes, network)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(data, 0700); err != nil {
		return err
	}
	if !changed {
		return markMigrated(marker, configPath, original)
	}
	directory, err := os.MkdirTemp(filepath.Dir(configPath), ".xroute-migration-")
	if err != nil {
		return err
	}
	keepRecovery := false
	defer func() {
		if !keepRecovery {
			os.RemoveAll(directory)
		}
	}()
	staged := filepath.Join(directory, "resproxy")
	newConfig := encodeUCISections(sections)
	if err := writeMigrationFile(staged, newConfig); err != nil {
		return err
	}
	if err := exec.CommandContext(ctx, "/sbin/uci", "-c", directory, "-t", directory, "show", "resproxy").Run(); err != nil {
		return errors.New("OpenWrt rejected the migrated configuration")
	}
	backupPath := filepath.Join(data, fmt.Sprintf("route-schema-before-%x.uci", sha256.Sum256(original)))
	if err := preserveMigrationBackup(backupPath, original); err != nil {
		return err
	}
	if err := replaceRouteConfig(configPath, staged, original, newConfig); err != nil {
		keepRecovery = errors.Is(err, errRouteRecoveryFile)
		return err
	}
	if err := syncMigrationDirectory(filepath.Dir(configPath)); err != nil {
		return fmt.Errorf("route migration installed but could not sync the configuration directory: %w", err)
	}
	return markMigrated(marker, configPath, newConfig)
}

func preserveMigrationBackup(path string, original []byte) error {
	file, err := os.CreateTemp(filepath.Dir(path), ".route-schema-backup-")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	_, err = file.Write(original)
	if err := errors.Join(err, file.Sync(), file.Close()); err != nil {
		return err
	}
	if err := os.Link(file.Name(), path); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	backup, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(backup, original) {
		return errors.New("the saved migration backup differs from the routing configuration")
	}
	return syncMigrationDirectory(filepath.Dir(path))
}

func markMigrated(path, configPath string, expected []byte) error {
	current, err := os.ReadFile(configPath)
	if err != nil || !bytes.Equal(current, expected) {
		return errors.Join(routeConfigChanged, err)
	}
	if err := writeMigrationFile(path, nil); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	return nil
}

func syncMigrationDirectory(path string) error {
	parent, err := os.Open(path)
	if err != nil {
		return err
	}
	defer parent.Close()
	return parent.Sync()
}

func writeMigrationFile(path string, body []byte) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	if _, err := file.Write(body); err != nil {
		file.Close()
		return err
	}
	return errors.Join(file.Sync(), file.Close())
}

func encodeUCISections(sections uciSections) []byte {
	var body strings.Builder
	quote := func(value string) string { return "'" + strings.ReplaceAll(value, "'", "'\\''") + "'" }
	for _, sid := range orderedUCISections(sections, "") {
		section := sections[sid]
		fmt.Fprintf(&body, "config %s", quote(uciText(section, ".type")))
		if section[".anonymous"] != true {
			fmt.Fprintf(&body, " %s", quote(sid))
		}
		body.WriteByte('\n')
		var keys []string
		for key := range section {
			if !strings.HasPrefix(key, ".") {
				keys = append(keys, key)
			}
		}
		slices.Sort(keys)
		for _, key := range keys {
			switch value := section[key].(type) {
			case string:
				fmt.Fprintf(&body, "\toption %s %s\n", quote(key), quote(value))
			case []any:
				for _, item := range value {
					fmt.Fprintf(&body, "\tlist %s %s\n", quote(key), quote(item.(string)))
				}
			}
		}
		body.WriteByte('\n')
	}
	return []byte(body.String())
}
