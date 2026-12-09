//go:build windows

package live

import (
	"io"
	"os"
)

// namedPipeDialer connects to the X-Tension's per-process named pipe. Opening
// the pipe path with CreateFile semantics (via os.OpenFile) is the client-side
// operation for a byte-mode named pipe; the returned *os.File is a duplex
// io.ReadWriteCloser. A failure here surfaces as a connection error that the
// single-reconnect logic in call() may retry once.
func namedPipeDialer(pipeName string) dialFunc {
	return func() (io.ReadWriteCloser, error) {
		return os.OpenFile(pipeName, os.O_RDWR, 0)
	}
}
