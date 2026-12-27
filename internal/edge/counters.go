package edge

import (
	"sort"
	"sync"
	"time"

	"github.com/pantech-dynamics/pantech-tunnel/internal/apiwire"
)

type usageKey struct {
	tunnelID string
	hour     time.Time
}

type usageVal struct {
	in, out, requests int64
}

// Counters sums traffic per tunnel and UTC hour, at the moment the bytes
// pass, so a report never mixes hours.
type Counters struct {
	mu  sync.Mutex
	m   map[usageKey]*usageVal
	now func() time.Time
}

// NewCounters returns empty counters.
func NewCounters(now func() time.Time) *Counters {
	if now == nil {
		now = time.Now
	}
	return &Counters{m: map[usageKey]*usageVal{}, now: now}
}

func (c *Counters) add(tunnelID string, in, out, requests int64) {
	if tunnelID == "" || (in == 0 && out == 0 && requests == 0) {
		return
	}
	k := usageKey{tunnelID: tunnelID, hour: c.now().UTC().Truncate(time.Hour)}
	c.mu.Lock()
	v := c.m[k]
	if v == nil {
		v = &usageVal{}
		c.m[k] = v
	}
	v.in += in
	v.out += out
	v.requests += requests
	c.mu.Unlock()
}

// AddIn counts bytes received from visitors.
func (c *Counters) AddIn(tunnelID string, n int64) { c.add(tunnelID, n, 0, 0) }

// AddOut counts bytes sent to visitors.
func (c *Counters) AddOut(tunnelID string, n int64) { c.add(tunnelID, 0, n, 0) }

// AddRequest counts one request.
func (c *Counters) AddRequest(tunnelID string) { c.add(tunnelID, 0, 0, 1) }

// Take moves everything counted so far out of the counters, as usage
// entries, and the time it was taken at (the report's watermark).
func (c *Counters) Take() ([]apiwire.Usage, time.Time) {
	c.mu.Lock()
	m := c.m
	c.m = map[usageKey]*usageVal{}
	at := c.now().UTC()
	c.mu.Unlock()
	out := make([]apiwire.Usage, 0, len(m))
	for k, v := range m {
		out = append(out, apiwire.Usage{TunnelID: k.tunnelID, Hour: k.hour, BytesIn: v.in, BytesOut: v.out, Requests: v.requests})
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].Hour.Equal(out[j].Hour) {
			return out[i].Hour.Before(out[j].Hour)
		}
		return out[i].TunnelID < out[j].TunnelID
	})
	return out, at
}

// Pending is the number of (tunnel, hour) entries not yet taken.
func (c *Counters) Pending() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.m)
}
