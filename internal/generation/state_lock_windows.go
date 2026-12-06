//go:build windows

package generation

import (
	"errors"
	"golang.org/x/sys/windows"
	"os"
)

func lockStateFile(file *os.File) error {
	err := windows.LockFileEx(windows.Handle(file.Fd()), windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, new(windows.Overlapped))
	if errors.Is(err, windows.ERROR_LOCK_VIOLATION) {
		return ErrStateBusy
	}
	return err
}
