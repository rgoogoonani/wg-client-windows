package ovpn

import (
	"io"
	"net"
	"slices"
	"strings"
	"sync"
	"time"
)

// replyTimeout is how long a command to OpenVPN may stay unanswered before
// the next one is sent anyway.
const replyTimeout = 3 * time.Second

// holdRelease lets OpenVPN go on after a hold.
const holdRelease = "hold release"

// management is our end of OpenVPN's management interface. It sends one
// command at a time and waits for the reply before the next. On Windows,
// OpenVPN reads the socket again while it writes the reply to a command
// (management_io in manage.c), and a command that arrives at that moment is
// joined to the one being handled or dropped. It also throws away messages
// it has not sent yet, such as >REMOTE:, when a command arrives, so nothing
// may be sent that OpenVPN does not wait for.
type management struct {
	conn net.Conn
	logf func(string, ...any)

	mu      sync.Mutex
	waiting []string
	current string // sent, not answered yet
	timer   *time.Timer
	closed  bool
}

// send sends commands in this order, after those already waiting.
func (m *management) send(lines ...string) {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.waiting = append(m.waiting, lines...)
	m.next()
}

// release answers a hold. A release that has not been answered yet is for
// the same hold: OpenVPN reports the first one while the commands that end
// it are still on their way.
func (m *management) release() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.current == holdRelease || slices.Contains(m.waiting, holdRelease) {
		return
	}
	m.waiting = append(m.waiting, holdRelease)
	m.next()
}

// terminate asks OpenVPN to stop, instead of everything still waiting.
func (m *management) terminate() {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.waiting = []string{"signal SIGTERM"}
	m.next()
}

// next sends the next command. m.mu is held.
func (m *management) next() {
	if m.closed || m.current != "" || len(m.waiting) == 0 {
		return
	}
	line := m.waiting[0]
	m.waiting = m.waiting[1:]
	m.current = line
	var timer *time.Timer
	timer = time.AfterFunc(replyTimeout, func() {
		m.mu.Lock()
		defer m.mu.Unlock()
		if m.timer != timer {
			return // answered just now
		}
		// Only the kind of command: the rest can be a password.
		kind, _, _ := strings.Cut(line, " ")
		m.logf("openvpn: no answer to the command %q", kind)
		m.current, m.timer = "", nil
		m.next()
	})
	m.timer = timer
	_ = m.conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, _ = io.WriteString(m.conn, line+"\n")
}

// answered notes a reply when the line is one.
func (m *management) answered(line string) {
	if !strings.HasPrefix(line, "SUCCESS:") && !strings.HasPrefix(line, "ERROR:") {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.timer != nil {
		m.timer.Stop()
	}
	m.current, m.timer = "", nil
	m.next()
}

// close ends the conversation.
func (m *management) close() {
	m.mu.Lock()
	if m.timer != nil {
		m.timer.Stop()
	}
	m.closed, m.timer = true, nil
	m.mu.Unlock()
	m.conn.Close()
}
