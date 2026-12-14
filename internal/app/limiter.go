package app

import (
	"context"
	"sync"
	"time"

	"github.com/TheInquisitiveMind/serverdoctor/internal/model"
)

// Limiter bounds concurrent calls (a queue with a deadline) and the number
// of calls started per minute. Limits are per process: they are not global
// across several SSH sessions.
type Limiter struct {
	sem    chan struct{}
	perMin int
	now    func() time.Time

	mu     sync.Mutex
	starts []time.Time
}

// NewLimiter returns a limiter with maxConcurrent slots and perMinute starts.
func NewLimiter(maxConcurrent, perMinute int, now func() time.Time) *Limiter {
	if now == nil {
		now = time.Now
	}
	return &Limiter{sem: make(chan struct{}, maxConcurrent), perMin: perMinute, now: now}
}

// Acquire admits a call. It fails fast with BUSY when the per-minute budget
// is spent, and waits in the queue for a free slot until ctx is done.
func (l *Limiter) Acquire(ctx context.Context) (release func(), err error) {
	if !l.allowStart() {
		return nil, model.Errorf(model.CodeBusy, "rate limit reached (%d calls per minute); retry later", l.perMin)
	}
	select {
	case l.sem <- struct{}{}:
		return func() { <-l.sem }, nil
	case <-ctx.Done():
		return nil, model.Errorf(model.CodeBusy, "too many concurrent calls; retry later")
	}
}

// allowStart records a start in a sliding one minute window.
func (l *Limiter) allowStart() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	cutoff := now.Add(-time.Minute)
	keep := l.starts[:0]
	for _, t := range l.starts {
		if t.After(cutoff) {
			keep = append(keep, t)
		}
	}
	l.starts = keep
	if len(l.starts) >= l.perMin {
		return false
	}
	l.starts = append(l.starts, now)
	return true
}
