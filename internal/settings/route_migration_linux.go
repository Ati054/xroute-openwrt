package settings

import (
	"bytes"
	"errors"
	"io"
	"os"

	"golang.org/x/sys/unix"
)

func replaceRouteConfig(path, staged string, original, updated []byte) error {
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()
	// libuci locks the existing configuration while reading it for commit.
	if err := unix.Flock(int(file.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return routeConfigChanged
	}
	locked, err := file.Stat()
	if err != nil {
		return err
	}
	current, err := os.Stat(path)
	if err != nil || !os.SameFile(locked, current) {
		return routeConfigChanged
	}
	content, err := io.ReadAll(file)
	if err != nil || !bytes.Equal(content, original) {
		return routeConfigChanged
	}
	swap := func() error {
		return unix.Renameat2(unix.AT_FDCWD, staged, unix.AT_FDCWD, path, unix.RENAME_EXCHANGE)
	}
	if err := swap(); err != nil {
		return err
	}
	// libuci can complete its rename after releasing its lock. Inspect the
	// exact file exchanged by the kernel, in case that writer won the race.
	previous, err := os.ReadFile(staged)
	if err == nil && bytes.Equal(previous, original) {
		return nil
	}
	if newest, readErr := os.ReadFile(path); readErr == nil && bytes.Equal(newest, updated) {
		if err := swap(); err != nil {
			// Leave the displaced file in the migration directory for recovery.
			return errors.Join(errRouteRecoveryFile, routeConfigChanged, &os.PathError{Op: "restore displaced routing configuration", Path: staged, Err: err})
		}
	}
	return routeConfigChanged
}
