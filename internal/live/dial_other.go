//go:build !windows

package live

import (
	"fmt"
	"io"
	"runtime"
)

// namedPipeDialer is unavailable off Windows: the live backend targets X-Ways,
// a Windows application, over a Windows named pipe. The protocol client itself
// is portable and is exercised in tests via an injected in-memory transport.
func namedPipeDialer(pipeName string) dialFunc {
	return func() (io.ReadWriteCloser, error) {
		return nil, fmt.Errorf("live: named-pipe transport is only available on Windows (running %s)", runtime.GOOS)
	}
}
