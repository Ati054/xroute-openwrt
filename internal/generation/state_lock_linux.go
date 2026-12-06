//go:build linux

package generation

import (
	"errors"
	"os"
	"syscall"
)

func lockStateFile(file *os.File) error {
	err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
	if errors.Is(err, syscall.EAGAIN) || errors.Is(err, syscall.EWOULDBLOCK) {
		return ErrStateBusy
	}
	return err
}
