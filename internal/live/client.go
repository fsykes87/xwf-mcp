package live

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/fsykes87/xwf-mcp/internal/backend"
)

// maxResponseLine bounds a single response line so a malfunctioning or hostile
// peer cannot exhaust memory with an unterminated stream.
const maxResponseLine = 8 << 20 // 8 MiB

// dialFunc opens a fresh connection to the bridge. It is injected so tests can
// substitute an in-memory transport for the Windows named pipe.
type dialFunc func() (io.ReadWriteCloser, error)

// Client is the live backend. Requests are serialized: at most one is in flight,
// which keeps response correlation trivial and matches the single-threaded
// X-Ways execution model on the far side.
type Client struct {
	session Session
	dial    dialFunc

	mu     sync.Mutex
	conn   io.ReadWriteCloser
	reader *bufio.Reader
	nextID int64
}

// request and response are the newline-delimited JSON wire messages.
type request struct {
	ID     int64  `json:"id"`
	Token  string `json:"token"`
	Method string `json:"method"`
	Params any    `json:"params,omitempty"`
}

type wireError struct {
	Message string `json:"error"`
	HintMsg string `json:"hint"`
}

func (e *wireError) Error() string { return e.Message }
func (e *wireError) Hint() string  { return e.HintMsg }

type response struct {
	ID     int64           `json:"id"`
	Result json.RawMessage `json:"result,omitempty"`
	Error  *wireError      `json:"error,omitempty"`
}

// Connect loads the session file (default path when sessionPath is empty) and
// returns a live client using the Windows named-pipe dialer. The connection is
// established lazily on the first request.
func Connect(sessionPath string) (*Client, error) {
	if sessionPath == "" {
		sessionPath = DefaultSessionPath()
	}
	session, err := loadSession(sessionPath)
	if err != nil {
		return nil, err
	}
	return newClient(session, namedPipeDialer(session.PipeName)), nil
}

// newClient builds a client from a session and an injected dialer.
func newClient(session Session, dial dialFunc) *Client {
	return &Client{session: session, dial: dial}
}

func (c *Client) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.closeConnLocked()
}

func (c *Client) closeConnLocked() error {
	if c.conn == nil {
		return nil
	}
	err := c.conn.Close()
	c.conn = nil
	c.reader = nil
	return err
}

func (c *Client) connectLocked() error {
	if c.conn != nil {
		return nil
	}
	conn, err := c.dial()
	if err != nil {
		return fmt.Errorf("live: connecting to bridge: %w", err)
	}
	c.conn = conn
	c.reader = bufio.NewReaderSize(conn, 64<<10)
	return nil
}

// call performs one request/response round trip, decoding the result into out.
// On a transport failure it reconnects exactly once and retries; a second
// failure is returned. It never loops indefinitely.
func (c *Client) call(ctx context.Context, method string, params, out any) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	var lastErr error
	for attempt := 0; attempt < 2; attempt++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := c.connectLocked(); err != nil {
			lastErr = err
			continue // reconnect attempt
		}
		result, err := c.roundTripLocked(method, params)
		if err != nil {
			var werr *wireError
			if errors.As(err, &werr) {
				// A structured remote error is a definitive answer, not a
				// transport failure: return it without reconnecting.
				return werr
			}
			// Transport-level failure: drop the connection and allow one retry.
			c.closeConnLocked()
			lastErr = err
			continue
		}
		if out == nil {
			return nil
		}
		if err := json.Unmarshal(result, out); err != nil {
			return fmt.Errorf("live: decoding %s result: %w", method, err)
		}
		return nil
	}
	return fmt.Errorf("live: %s failed after one reconnect: %w", method, lastErr)
}

func (c *Client) roundTripLocked(method string, params any) (json.RawMessage, error) {
	c.nextID++
	id := c.nextID
	req := request{ID: id, Token: c.session.Token, Method: method, Params: params}
	line, err := json.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("live: encoding request: %w", err)
	}
	line = append(line, '\n')
	if _, err := c.conn.Write(line); err != nil {
		return nil, fmt.Errorf("live: writing request: %w", err)
	}

	respLine, err := c.readLine()
	if err != nil {
		return nil, err
	}
	var resp response
	if err := json.Unmarshal(respLine, &resp); err != nil {
		return nil, fmt.Errorf("live: decoding response: %w", err)
	}
	if resp.ID != id {
		return nil, fmt.Errorf("live: response id %d does not match request id %d", resp.ID, id)
	}
	if resp.Error != nil {
		return nil, resp.Error
	}
	return resp.Result, nil
}

// readLine reads one newline-delimited response, bounding its size.
func (c *Client) readLine() ([]byte, error) {
	line, err := c.reader.ReadBytes('\n')
	if err != nil {
		if err == io.EOF && len(line) == 0 {
			return nil, io.ErrUnexpectedEOF
		}
		if err != io.EOF {
			return nil, fmt.Errorf("live: reading response: %w", err)
		}
	}
	if len(line) > maxResponseLine {
		return nil, fmt.Errorf("live: response exceeds %d bytes", maxResponseLine)
	}
	return line, nil
}

// TokenAge reports how long the session has been active, used by Status. It is
// derived from the session start time, never from the token value.
func (c *Client) tokenAge() string {
	if c.session.StartTime.IsZero() {
		return "unknown"
	}
	return time.Since(c.session.StartTime).Truncate(time.Second).String()
}

var _ backend.Backend = (*Client)(nil)
