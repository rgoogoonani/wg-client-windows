package service

import (
	"encoding/json"
	"sync"
)

// Event is pushed to connected UIs.
type Event struct {
	Type string `json:"type"`
	Data any    `json:"data,omitempty"`
}

// Bus fans events out to subscribers. Slow subscribers lose events rather
// than blocking the service.
type Bus struct {
	mu   sync.Mutex
	subs map[chan []byte]struct{}
}

// NewBus creates an event bus.
func NewBus() *Bus { return &Bus{subs: map[chan []byte]struct{}{}} }

// Publish sends an event to all subscribers.
func (b *Bus) Publish(typ string, data any) {
	msg, err := json.Marshal(Event{Type: typ, Data: data})
	if err != nil {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	for ch := range b.subs {
		select {
		case ch <- msg:
		default:
		}
	}
}

// Subscribe returns a channel of JSON encoded events and a cancel function.
func (b *Bus) Subscribe() (<-chan []byte, func()) {
	ch := make(chan []byte, 256)
	b.mu.Lock()
	b.subs[ch] = struct{}{}
	b.mu.Unlock()
	return ch, func() {
		b.mu.Lock()
		if _, ok := b.subs[ch]; ok {
			delete(b.subs, ch)
			close(ch)
		}
		b.mu.Unlock()
	}
}
