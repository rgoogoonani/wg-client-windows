package service

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

// LogLine is one log entry.
type LogLine struct {
	T   time.Time `json:"t"`
	Msg string    `json:"msg"`
}

// Logger keeps recent log lines in memory for the UI and appends them to a
// size limited log file.
type Logger struct {
	mu    sync.Mutex
	lines []LogLine
	max   int
	file  *os.File
	path  string
	size  int64
	onLog func(LogLine)
}

const maxLogFile = 2 << 20

// NewLogger creates a logger writing to dir/service.log (dir may be "").
func NewLogger(dir string) *Logger {
	l := &Logger{max: 3000}
	if dir != "" {
		_ = os.MkdirAll(dir, 0o700)
		l.path = filepath.Join(dir, "service.log")
		l.open()
	}
	return l
}

func (l *Logger) open() {
	f, err := os.OpenFile(l.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	st, _ := f.Stat()
	l.file = f
	if st != nil {
		l.size = st.Size()
	}
}

// Secrets that must never appear in logs or exported reports.
var secretRe = regexp.MustCompile(`(?i)(private_?key|preshared_?key|password|header_protection_key)\s*[=:]\s*\S+`)

// Redact removes keys and passwords from a log message.
func Redact(s string) string {
	return secretRe.ReplaceAllString(s, "$1=(hidden)")
}

// Logf records a formatted message.
func (l *Logger) Logf(format string, args ...any) {
	msg := Redact(strings.TrimRight(fmt.Sprintf(format, args...), "\n"))
	line := LogLine{T: time.Now(), Msg: msg}
	l.mu.Lock()
	l.lines = append(l.lines, line)
	if len(l.lines) > l.max {
		l.lines = append([]LogLine(nil), l.lines[len(l.lines)-l.max*2/3:]...)
	}
	if l.file != nil {
		n, _ := fmt.Fprintf(l.file, "%s %s\n", line.T.Format("2006-01-02 15:04:05.000"), msg)
		l.size += int64(n)
		if l.size > maxLogFile {
			l.file.Close()
			_ = os.Rename(l.path, l.path+".1")
			l.size = 0
			l.open()
		}
	}
	cb := l.onLog
	l.mu.Unlock()
	if cb != nil {
		cb(line)
	}
}

// Lines returns recent log lines.
func (l *Logger) Lines() []LogLine {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]LogLine(nil), l.lines...)
}

// Close closes the log file.
func (l *Logger) Close() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.file != nil {
		l.file.Close()
		l.file = nil
	}
}
