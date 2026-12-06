//go:build !linux && !windows

package generation

import "os"

func lockStateFile(*os.File) error { return ErrInvalidState }
