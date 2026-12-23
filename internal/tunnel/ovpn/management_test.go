package ovpn

import (
	"bufio"
	"net"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// Commands go out one by one, each after the reply to the last one or, if
// that never comes, after replyTimeout.
func TestManagementOneCommandAtATime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ours, theirs := net.Pipe()
		defer theirs.Close()
		var mu sync.Mutex
		var got []string
		go func() {
			sc := bufio.NewScanner(theirs)
			for sc.Scan() {
				mu.Lock()
				got = append(got, sc.Text())
				mu.Unlock()
			}
		}()
		var logged []string
		m := &management{conn: ours, logf: func(f string, args ...any) { logged = append(logged, args[0].(string)) }}
		defer m.close()
		sent := func(want ...string) {
			t.Helper()
			synctest.Wait()
			mu.Lock()
			defer mu.Unlock()
			if strings.Join(got, "|") != strings.Join(want, "|") {
				t.Fatalf("sent %q, want %q", got, want)
			}
			got = nil
		}

		m.send("log on", "state on", holdRelease)
		sent("log on")
		m.release() // the same hold
		m.answered(">HOLD:Waiting for hold release:0")
		m.answered(">LOG:1700000000,I,SUCCESS: not a reply")
		sent()
		m.answered("SUCCESS: real-time log notification set to ON")
		sent("state on")
		time.Sleep(replyTimeout - time.Millisecond)
		sent()
		time.Sleep(2 * time.Millisecond)
		sent(holdRelease)
		m.release()
		m.answered("SUCCESS: hold release succeeded")
		sent()
		m.release() // the next hold
		sent(holdRelease)
		m.answered("SUCCESS: hold release succeeded")

		m.send(`username "Auth" "reza"`, `password "Auth" "secret"`)
		sent(`username "Auth" "reza"`)
		m.answered("SUCCESS: 'Auth' username entered, but not yet verified")
		sent(`password "Auth" "secret"`)
		m.send("remote ACCEPT")
		m.terminate()
		sent()
		m.answered("ERROR: no password is currently needed at this time")
		sent("signal SIGTERM")
		if strings.Join(logged, "|") != "state" {
			t.Fatalf("logged %q", logged)
		}
	})
}
