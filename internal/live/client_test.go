package live

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/fsykes87/xwf-mcp/internal/backend"
)

// fakeBridge is an in-memory stand-in for the X-Tension pipe server. Each dial
// creates a fresh net.Pipe pair with a goroutine running responder; this lets
// tests exercise the protocol, auth, reconnect and error paths without X-Ways.
type fakeBridge struct {
	mu          sync.Mutex
	expectToken string
	dials       int
	failDials   int // first N dials return a connection error
	responder   func(req request) (raw []byte, keepOpen bool)
}

func (f *fakeBridge) dial() (io.ReadWriteCloser, error) {
	f.mu.Lock()
	f.dials++
	fail := f.dials <= f.failDials
	f.mu.Unlock()
	if fail {
		return nil, errors.New("dial refused")
	}
	cli, srv := net.Pipe()
	go f.serve(srv)
	return cli, nil
}

func (f *fakeBridge) serve(conn net.Conn) {
	defer conn.Close()
	r := bufio.NewReader(conn)
	for {
		line, err := r.ReadBytes('\n')
		if err != nil {
			return
		}
		var req request
		if err := json.Unmarshal(line, &req); err != nil {
			return
		}
		raw, keepOpen := f.responder(req)
		if _, err := conn.Write(append(raw, '\n')); err != nil {
			return
		}
		if !keepOpen {
			return
		}
	}
}

func (f *fakeBridge) dialCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.dials
}

func testSession() Session {
	return Session{PipeName: `\\.\pipe\test`, Token: "good-token", PID: 1, StartTime: time.Now().Add(-time.Minute), CaseName: "T"}
}

// okResponse marshals a successful response echoing the request id.
func okResponse(id int64, result any) []byte {
	rb, _ := json.Marshal(result)
	b, _ := json.Marshal(response{ID: id, Result: rb})
	return b
}

func TestLiveSuccessfulRequest(t *testing.T) {
	var gotToken, gotMethod string
	bridge := &fakeBridge{responder: func(req request) ([]byte, bool) {
		gotToken, gotMethod = req.Token, req.Method
		return okResponse(req.ID, backend.CaseInfo{Name: "Live Case", Examiner: "Ex"}), true
	}}
	c := newClient(testSession(), bridge.dial)
	ci, err := c.Case(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if ci.Name != "Live Case" || ci.Backend != "live" {
		t.Fatalf("case = %+v", ci)
	}
	if gotToken != "good-token" {
		t.Errorf("bridge saw token %q, want the session token", gotToken)
	}
	if gotMethod != "case" {
		t.Errorf("method = %q, want case", gotMethod)
	}
}

func TestPipeRejectsWrongToken(t *testing.T) {
	// The bridge enforces the token; the client must surface the structured
	// rejection as a hinted error.
	bridge := &fakeBridge{expectToken: "good-token", responder: func(req request) ([]byte, bool) {
		if req.Token != "good-token" {
			b, _ := json.Marshal(response{ID: req.ID, Error: &wireError{Message: "unauthorized", HintMsg: "restart the X-Tension to get a fresh session token"}})
			return b, true
		}
		return okResponse(req.ID, backend.CaseInfo{}), true
	}}
	badSession := testSession()
	badSession.Token = "wrong"
	c := newClient(badSession, bridge.dial)
	_, err := c.Case(context.Background())
	var he interface{ Hint() string }
	if !errors.As(err, &he) {
		t.Fatalf("got %T (%v), want a hinted error", err, err)
	}
}

func TestLiveStructuredRemoteError(t *testing.T) {
	bridge := &fakeBridge{responder: func(req request) ([]byte, bool) {
		b, _ := json.Marshal(response{ID: req.ID, Error: &wireError{Message: "item 5 was not found in evidence object 1", HintMsg: "verify the item id"}})
		return b, true
	}}
	c := newClient(testSession(), bridge.dial)
	_, err := c.Item(context.Background(), 1, 5)
	if err == nil || err.Error() != "item 5 was not found in evidence object 1" {
		t.Fatalf("err = %v", err)
	}
	// A structured remote error is definitive: it must NOT trigger a reconnect.
	if bridge.dialCount() != 1 {
		t.Fatalf("remote error caused %d dials, want 1 (no reconnect)", bridge.dialCount())
	}
}

func TestLiveConnectionFailure(t *testing.T) {
	bridge := &fakeBridge{failDials: 100, responder: func(req request) ([]byte, bool) { return nil, false }}
	c := newClient(testSession(), bridge.dial)
	_, err := c.Case(context.Background())
	if err == nil {
		t.Fatal("expected a connection error")
	}
	// One initial attempt plus exactly one reconnect => 2 dials, never more.
	if bridge.dialCount() != 2 {
		t.Fatalf("dials = %d, want 2 (reconnect at most once)", bridge.dialCount())
	}
}

func TestLiveBackendReconnectsOnce(t *testing.T) {
	// Every connection serves exactly one request then drops, forcing the
	// second call to reconnect and still succeed.
	bridge := &fakeBridge{responder: func(req request) ([]byte, bool) {
		return okResponse(req.ID, backend.CaseInfo{Name: "C"}), false // close after one
	}}
	c := newClient(testSession(), bridge.dial)
	if _, err := c.Case(context.Background()); err != nil {
		t.Fatalf("first call: %v", err)
	}
	if _, err := c.Case(context.Background()); err != nil {
		t.Fatalf("second call (should reconnect): %v", err)
	}
	if bridge.dialCount() != 2 {
		t.Fatalf("dials = %d, want 2", bridge.dialCount())
	}
}

func TestLiveMalformedResponse(t *testing.T) {
	bridge := &fakeBridge{responder: func(req request) ([]byte, bool) {
		return []byte("this is not json"), true
	}}
	c := newClient(testSession(), bridge.dial)
	if _, err := c.Case(context.Background()); err == nil {
		t.Fatal("malformed response accepted")
	}
}

func TestLiveResponseIDMismatch(t *testing.T) {
	bridge := &fakeBridge{responder: func(req request) ([]byte, bool) {
		return okResponse(req.ID+999, backend.CaseInfo{}), true
	}}
	c := newClient(testSession(), bridge.dial)
	if _, err := c.Case(context.Background()); err == nil {
		t.Fatal("id mismatch accepted")
	}
}

func TestLiveShutdown(t *testing.T) {
	bridge := &fakeBridge{responder: func(req request) ([]byte, bool) {
		return okResponse(req.ID, backend.CaseInfo{}), true
	}}
	c := newClient(testSession(), bridge.dial)
	if _, err := c.Case(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := c.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	// Close must be safe to call twice.
	if err := c.Close(); err != nil {
		t.Fatalf("second close: %v", err)
	}
}

func TestLiveContextCancellation(t *testing.T) {
	bridge := &fakeBridge{responder: func(req request) ([]byte, bool) {
		return okResponse(req.ID, backend.CaseInfo{}), true
	}}
	c := newClient(testSession(), bridge.dial)
	cctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := c.Case(cctx); err == nil {
		t.Fatal("cancelled context should abort the call")
	}
}

func TestLiveLimitCapEnforcedClientSide(t *testing.T) {
	// The client must reject an over-cap limit before it ever reaches the
	// bridge, so the shared policy applies to the live backend too.
	bridge := &fakeBridge{responder: func(req request) ([]byte, bool) {
		t.Error("request reached bridge despite over-cap limit")
		return okResponse(req.ID, backend.ItemPage{}), true
	}}
	c := newClient(testSession(), bridge.dial)
	if _, err := c.Items(context.Background(), backend.ItemQuery{Page: backend.Page{Limit: 5000}}); err == nil {
		t.Fatal("over-cap limit accepted")
	}
}
