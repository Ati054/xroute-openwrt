//go:build !linux

package subscription

import "os"

// ReadInput checks Lstat against the opened handle as a portable fallback.
func openPrivateInput(path string) (*os.File, error) { return os.Open(path) }

func syncPrivateInputRoot(path string) error { return nil }
