package service

import (
	"context"
	"sync"
	"time"
)

// job is background work of which only the newest runs: starting it again
// ends the previous run, whose late reports are then dropped.
type job struct {
	mu      sync.Mutex
	n       int
	kind    string // of the running job, "" when none
	cancel  context.CancelFunc
	stopped func(kind string)
}

// run is one run of a job.
type run struct {
	j   *job
	n   int
	ctx context.Context
}

// begin ends the previous run, if any, and starts a new one. stopped is
// called for a previous run that had not finished.
func (j *job) begin(kind string, timeout time.Duration, stopped func(kind string)) *run {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	j.mu.Lock()
	defer j.mu.Unlock()
	j.endLocked()
	j.n++
	j.kind, j.cancel, j.stopped = kind, cancel, stopped
	return &run{j: j, n: j.n, ctx: ctx}
}

// stop ends the running job, if any.
func (j *job) stop() {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.endLocked()
}

func (j *job) endLocked() {
	if j.cancel == nil {
		return
	}
	j.cancel()
	kind, stopped := j.kind, j.stopped
	j.kind, j.cancel, j.stopped = "", nil, nil
	j.n++
	if stopped != nil {
		stopped(kind)
	}
}

// busy reports whether a job is running.
func (j *job) busy() bool {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.cancel != nil
}

// report calls fn unless the run was replaced or stopped; it tells whether
// it did.
func (r *run) report(fn func()) bool {
	r.j.mu.Lock()
	defer r.j.mu.Unlock()
	if r.j.n != r.n {
		return false
	}
	fn()
	return true
}

// finish ends the run; last is its final report.
func (r *run) finish(last func()) {
	r.report(func() {
		r.j.cancel()
		r.j.kind, r.j.cancel, r.j.stopped = "", nil, nil
		r.j.n++
		if last != nil {
			last()
		}
	})
}
