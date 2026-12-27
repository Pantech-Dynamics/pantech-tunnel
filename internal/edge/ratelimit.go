package edge

import (
	"math"
	"sync"
	"time"
)

// bucket is a token bucket refilled lazily.
type bucket struct {
	tokens float64
	last   time.Time
}

// Limiter keeps one token bucket per key. Idle buckets are dropped by
// Sweep, and the number of keys is capped so a flood of visitor
// addresses cannot grow memory without bound: past the cap a new key is
// refused until the sweep frees room.
type Limiter struct {
	mu      sync.Mutex
	rate    float64
	burst   float64
	buckets map[string]*bucket
	maxKeys int
}

// NewLimiter allows rate requests a second with bursts of burst per key.
func NewLimiter(rate float64, burst, maxKeys int) *Limiter {
	return &Limiter{rate: rate, burst: float64(burst), buckets: map[string]*bucket{}, maxKeys: maxKeys}
}

// SetRate changes the rate and burst (settings reload).
func (l *Limiter) SetRate(rate float64, burst int) {
	l.mu.Lock()
	l.rate, l.burst = rate, float64(burst)
	l.mu.Unlock()
}

// Allow takes one token for key. When refused, retryAfter is how long
// until a token is available (at least one second).
func (l *Limiter) Allow(key string, now time.Time) (ok bool, retryAfter time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	b, found := l.buckets[key]
	if !found {
		if len(l.buckets) >= l.maxKeys {
			return false, time.Second
		}
		b = &bucket{tokens: l.burst, last: now}
		l.buckets[key] = b
	}
	if elapsed := now.Sub(b.last).Seconds(); elapsed > 0 {
		b.tokens = math.Min(l.burst, b.tokens+elapsed*l.rate)
		b.last = now
	}
	if b.tokens >= 1 {
		b.tokens--
		return true, 0
	}
	wait := time.Duration(math.Ceil((1-b.tokens)/l.rate)) * time.Second
	if wait < time.Second {
		wait = time.Second
	}
	return false, wait
}

// Sweep drops buckets that have refilled completely (idle keys).
func (l *Limiter) Sweep(now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for k, b := range l.buckets {
		if b.tokens+now.Sub(b.last).Seconds()*l.rate >= l.burst {
			delete(l.buckets, k)
		}
	}
}

// Len is the number of tracked keys.
func (l *Limiter) Len() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.buckets)
}

// Gauge counts requests in flight per key, up to a cap.
type Gauge struct {
	mu  sync.Mutex
	max int
	n   map[string]int
}

// NewGauge caps every key at max.
func NewGauge(max int) *Gauge { return &Gauge{max: max, n: map[string]int{}} }

// SetMax changes the cap (settings reload).
func (g *Gauge) SetMax(max int) {
	g.mu.Lock()
	g.max = max
	g.mu.Unlock()
}

// Acquire takes a slot for key, or reports false at the cap.
func (g *Gauge) Acquire(key string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.n[key] >= g.max {
		return false
	}
	g.n[key]++
	return true
}

// Release frees a slot.
func (g *Gauge) Release(key string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.n[key] <= 1 {
		delete(g.n, key)
		return
	}
	g.n[key]--
}
