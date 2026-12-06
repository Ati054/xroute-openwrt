//go:build !linux

package capture

import "context"

func kernelLinks(context.Context) []link { return nil }
