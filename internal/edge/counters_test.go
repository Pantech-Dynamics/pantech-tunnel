package edge

import (
	"testing"
	"time"
)

func TestCountersSplitByHour(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 27, 10, 59, 59, 0, time.UTC)
	c := NewCounters(func() time.Time { return now })
	c.AddIn("tun_1", 100)
	c.AddRequest("tun_1")
	now = now.Add(2 * time.Second) // 11:00:01
	c.AddOut("tun_1", 50)
	c.AddIn("", 999) // no tunnel: never counted
	usage, through := c.Take()
	if len(usage) != 2 || !through.Equal(now) {
		t.Fatalf("usage %+v through %v", usage, through)
	}
	if usage[0].Hour.Hour() != 10 || usage[0].BytesIn != 100 || usage[0].Requests != 1 || usage[1].Hour.Hour() != 11 || usage[1].BytesOut != 50 {
		t.Fatalf("split %+v", usage)
	}
	if c.Pending() != 0 {
		t.Fatal("Take left counts behind")
	}
}
