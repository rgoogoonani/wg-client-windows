// Package ipc carries the JSON RPC API between the UI and the service over
// a local transport (a named pipe on Windows, a unix socket elsewhere).
package ipc

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"
)

// Caller is implemented by the service core.
type Caller interface {
	Call(ctx context.Context, method string, params json.RawMessage) (any, error)
}

// Subscriber provides the event stream.
type Subscriber interface {
	Subscribe() (<-chan []byte, func())
}

type request struct {
	Method string          `json:"method"`
	Params json.RawMessage `json:"params,omitempty"`
}

// Response is the wire format of an RPC response.
type Response struct {
	Result json.RawMessage `json:"result,omitempty"`
	Error  *Error          `json:"error,omitempty"`
}

// Error is an RPC error.
type Error struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

func (e *Error) Error() string { return e.Message }

// ErrorCode returns the stable machine readable code.
func (e *Error) ErrorCode() string { return e.Code }

// MaxRequestBytes bounds request bodies (imports carry base64 files).
const MaxRequestBytes = 96 << 20

// Handler returns the HTTP handler serving /rpc and /events.
func Handler(c Caller, s Subscriber) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/rpc", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var req request
		if err := json.NewDecoder(io.LimitReader(r.Body, MaxRequestBytes)).Decode(&req); err != nil {
			writeJSON(w, Response{Error: &Error{Code: "bad_request", Message: "invalid request"}})
			return
		}
		res, err := c.Call(r.Context(), req.Method, req.Params)
		if err != nil {
			e := &Error{Code: "error", Message: err.Error()}
			var coded interface{ ErrorCode() string }
			if errors.As(err, &coded) && coded.ErrorCode() != "" {
				e.Code = coded.ErrorCode()
			}
			writeJSON(w, Response{Error: e})
			return
		}
		b, err := json.Marshal(res)
		if err != nil {
			writeJSON(w, Response{Error: &Error{Code: "internal", Message: err.Error()}})
			return
		}
		writeJSON(w, Response{Result: b})
	})
	mux.HandleFunc("/events", func(w http.ResponseWriter, r *http.Request) {
		fl, ok := w.(http.Flusher)
		if !ok {
			http.Error(w, "streaming unsupported", http.StatusInternalServerError)
			return
		}
		ch, cancel := s.Subscribe()
		defer cancel()
		w.Header().Set("Content-Type", "application/x-ndjson")
		w.Header().Set("Cache-Control", "no-cache")
		w.WriteHeader(http.StatusOK)
		fl.Flush()
		ping := time.NewTicker(15 * time.Second)
		defer ping.Stop()
		for {
			select {
			case <-r.Context().Done():
				return
			case msg, ok := <-ch:
				if !ok {
					return
				}
				if _, err := w.Write(append(msg, '\n')); err != nil {
					return
				}
				fl.Flush()
			case <-ping.C:
				if _, err := w.Write([]byte("{\"type\":\"ping\"}\n")); err != nil {
					return
				}
				fl.Flush()
			}
		}
	})
	return mux
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

// Serve serves the API on ln until ctx is cancelled.
func Serve(ctx context.Context, ln net.Listener, c Caller, s Subscriber) error {
	srv := &http.Server{Handler: Handler(c, s), ReadHeaderTimeout: 10 * time.Second}
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
	}()
	err := srv.Serve(ln)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// Client talks to the service.
type Client struct {
	http *http.Client
	// stream has no overall timeout.
	stream *http.Client
}

// NewClient creates a client that reaches the service with dial.
func NewClient(dial func(ctx context.Context) (net.Conn, error)) *Client {
	tr := &http.Transport{
		DialContext:         func(ctx context.Context, _, _ string) (net.Conn, error) { return dial(ctx) },
		MaxIdleConns:        4,
		IdleConnTimeout:     30 * time.Second,
		DisableCompression:  true,
		TLSHandshakeTimeout: time.Second,
	}
	return &Client{
		http:   &http.Client{Transport: tr, Timeout: 3 * time.Minute},
		stream: &http.Client{Transport: tr},
	}
}

// ErrServiceUnavailable means the service could not be reached.
var ErrServiceUnavailable = errors.New("the Green Ping Client service is not running")

// CallRaw performs an RPC with already encoded params and returns the raw
// JSON result.
func (c *Client) CallRaw(ctx context.Context, method string, params json.RawMessage) (json.RawMessage, error) {
	body, _ := json.Marshal(request{Method: method, Params: params})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://service/rpc", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrServiceUnavailable, err)
	}
	defer resp.Body.Close()
	var r Response
	if err := json.NewDecoder(io.LimitReader(resp.Body, MaxRequestBytes)).Decode(&r); err != nil {
		return nil, fmt.Errorf("invalid response from service: %w", err)
	}
	if r.Error != nil {
		return nil, r.Error
	}
	return r.Result, nil
}

// Call performs an RPC, decoding the result into out (which may be nil).
func (c *Client) Call(ctx context.Context, method string, params, out any) error {
	var raw json.RawMessage
	if params != nil {
		b, err := json.Marshal(params)
		if err != nil {
			return err
		}
		raw = b
	}
	res, err := c.CallRaw(ctx, method, raw)
	if err != nil {
		return err
	}
	if out != nil && len(res) > 0 {
		return json.Unmarshal(res, out)
	}
	return nil
}

// Events streams events until ctx is cancelled or the connection drops.
// Each event is passed to fn as raw JSON.
func (c *Client) Events(ctx context.Context, fn func(json.RawMessage)) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://service/events", nil)
	if err != nil {
		return err
	}
	resp, err := c.stream.Do(req)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrServiceUnavailable, err)
	}
	defer resp.Body.Close()
	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 64*1024), 8<<20)
	for sc.Scan() {
		line := sc.Bytes()
		if len(line) == 0 || bytes.Equal(line, []byte(`{"type":"ping"}`)) {
			continue
		}
		fn(append(json.RawMessage(nil), line...))
	}
	if err := sc.Err(); err != nil && ctx.Err() == nil {
		return err
	}
	return ctx.Err()
}
