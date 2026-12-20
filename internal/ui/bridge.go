// Package ui is the desktop app's Go side: a bridge that forwards the web
// frontend's calls to the service (and answers a few "ui.*" calls itself),
// relays service events, and a small HTTP server used to run the frontend
// in a normal browser during development and screenshot tests.
package ui

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"time"
)

// Service is the connection to the background service (ipc.Client).
type Service interface {
	CallRaw(ctx context.Context, method string, params json.RawMessage) (json.RawMessage, error)
	Events(ctx context.Context, fn func(json.RawMessage)) error
}

// LocalFunc answers a "ui.*" call in the app process itself.
type LocalFunc func(ctx context.Context, params json.RawMessage) (any, error)

// Bridge connects the frontend to the service.
type Bridge struct {
	svc   Service
	mu    sync.Mutex
	local map[string]LocalFunc
	subs  map[chan []byte]struct{}
	up    bool
	// OnEvent, when set, sees every service event (tray, notifications).
	OnEvent func(typ string, data json.RawMessage)
}

// NewBridge creates a bridge to svc.
func NewBridge(svc Service) *Bridge {
	return &Bridge{svc: svc, local: map[string]LocalFunc{}, subs: map[chan []byte]struct{}{}}
}

// Handle registers a local method; its name must start with "ui.".
func (b *Bridge) Handle(name string, fn LocalFunc) {
	if !strings.HasPrefix(name, "ui.") {
		panic("local methods must start with ui.: " + name)
	}
	b.mu.Lock()
	b.local[name] = fn
	b.mu.Unlock()
}

// envelope is what the frontend receives: a result or a coded error. Errors
// travel inside the envelope so their codes survive the webview bridge.
type envelope struct {
	Result json.RawMessage `json:"result,omitempty"`
	Error  *callError      `json:"error,omitempty"`
}

type callError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// CallTimeout bounds a single call (imports of large zips included).
var CallTimeout = 3 * time.Minute

// Call is bound to the frontend: params and the result are JSON text.
func (b *Bridge) Call(method string, params string) string {
	ctx, cancel := context.WithTimeout(context.Background(), CallTimeout)
	defer cancel()
	res, err := b.call(ctx, method, json.RawMessage(params))
	var env envelope
	if err != nil {
		code := "error"
		var coded interface{ ErrorCode() string }
		if errors.As(err, &coded) && coded.ErrorCode() != "" {
			code = coded.ErrorCode()
		} else if strings.Contains(err.Error(), "service is not running") {
			code = "service_unavailable"
		}
		env.Error = &callError{Code: code, Message: err.Error()}
	} else {
		env.Result = res
	}
	out, _ := json.Marshal(env)
	return string(out)
}

func (b *Bridge) call(ctx context.Context, method string, params json.RawMessage) (json.RawMessage, error) {
	if len(params) == 0 || string(params) == "undefined" {
		params = nil
	}
	if strings.HasPrefix(method, "ui.") {
		b.mu.Lock()
		fn := b.local[method]
		b.mu.Unlock()
		if fn == nil {
			return nil, &codedError{"not_found", "unknown method " + method}
		}
		v, err := fn(ctx, params)
		if err != nil {
			return nil, err
		}
		return json.Marshal(v)
	}
	return b.svc.CallRaw(ctx, method, params)
}

type codedError struct{ code, msg string }

func (e *codedError) Error() string     { return e.msg }
func (e *codedError) ErrorCode() string { return e.code }

// CodedError returns an error with a code the frontend translates.
func CodedError(code, msg string) error { return &codedError{code, msg} }

// Subscribe returns frontend events (service events plus
// {"type":"service","data":{"up":bool}} when the service comes and goes).
func (b *Bridge) Subscribe() (<-chan []byte, func()) {
	ch := make(chan []byte, 256)
	b.mu.Lock()
	b.subs[ch] = struct{}{}
	up := b.up
	b.mu.Unlock()
	ch <- serviceEvent(up)
	return ch, func() {
		b.mu.Lock()
		if _, ok := b.subs[ch]; ok {
			delete(b.subs, ch)
			close(ch)
		}
		b.mu.Unlock()
	}
}

// ServiceUp reports whether the service event stream is connected.
func (b *Bridge) ServiceUp() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.up
}

func serviceEvent(up bool) []byte {
	msg, _ := json.Marshal(map[string]any{"type": "service", "data": map[string]bool{"up": up}})
	return msg
}

// Publish sends an event to the frontend.
func (b *Bridge) Publish(msg []byte) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for ch := range b.subs {
		select {
		case ch <- msg:
		default:
		}
	}
}

func (b *Bridge) setUp(up bool) {
	b.mu.Lock()
	changed := b.up != up
	b.up = up
	b.mu.Unlock()
	if changed {
		// OnEvent first, so the tray has caught up when the page hears.
		if b.OnEvent != nil {
			data, _ := json.Marshal(map[string]bool{"up": up})
			b.OnEvent("service", data)
		}
		b.Publish(serviceEvent(up))
	}
}

// Run relays service events until ctx ends, reconnecting when the service
// restarts.
func (b *Bridge) Run(ctx context.Context) {
	delay := 500 * time.Millisecond
	for ctx.Err() == nil {
		cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		_, err := b.svc.CallRaw(cctx, "app.info", nil)
		cancel()
		if err == nil {
			b.setUp(true)
			delay = 500 * time.Millisecond
			_ = b.svc.Events(ctx, b.relay)
		}
		b.setUp(false)
		select {
		case <-ctx.Done():
		case <-time.After(delay):
		}
		if delay < 4*time.Second {
			delay *= 2
		}
	}
}

func (b *Bridge) relay(raw json.RawMessage) {
	if b.OnEvent != nil {
		var ev struct {
			Type string          `json:"type"`
			Data json.RawMessage `json:"data"`
		}
		if json.Unmarshal(raw, &ev) == nil {
			b.OnEvent(ev.Type, ev.Data)
		}
	}
	b.Publish(raw)
}
