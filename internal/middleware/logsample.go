package middleware

import (
	"sync"
	"time"
)

// logSampler lets one log line through per interval and counts the ones it
// held back, so a burst of identical failures costs one line, not one each.
type logSampler struct {
	interval time.Duration

	mu         sync.Mutex
	last       time.Time
	suppressed int
}

// allow reports whether to log at now and, if so, how many lines were held
// back since the last one.
func (s *logSampler) allow(now time.Time) (bool, int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.last.IsZero() && now.Sub(s.last) < s.interval {
		s.suppressed++
		return false, 0
	}
	held := s.suppressed
	s.last, s.suppressed = now, 0
	return true, held
}
