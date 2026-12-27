package edge

import (
	"testing"
	"time"
)

func TestLimiter(t *testing.T) {
	t.Parallel()
	now := time.Unix(1_800_000_000, 0)
	l := NewLimiter(2, 3, 2)
	for i := range 3 {
		if ok, _ := l.Allow("a", now); !ok {
			t.Fatalf("burst request %d refused", i)
		}
	}
	ok, wait := l.Allow("a", now)
	if ok || wait < time.Second {
		t.Fatalf("over the burst: ok=%v wait=%v", ok, wait)
	}
	if ok, _ := l.Allow("a", now.Add(600*time.Millisecond)); !ok {
		t.Fatal("refill not applied")
	}
	if ok, _ := l.Allow("b", now); !ok {
		t.Fatal("second key refused")
	}
	// Key cap: a third key is refused until idle keys are swept.
	if ok, _ := l.Allow("c", now); ok {
		t.Fatal("key cap not enforced")
	}
	l.Sweep(now.Add(time.Hour))
	if l.Len() != 0 {
		t.Fatalf("sweep left %d keys", l.Len())
	}
	if ok, _ := l.Allow("c", now.Add(time.Hour)); !ok {
		t.Fatal("refused after sweep")
	}
}

func TestGauge(t *testing.T) {
	t.Parallel()
	g := NewGauge(2)
	if !g.Acquire("t") || !g.Acquire("t") || g.Acquire("t") {
		t.Fatal("cap not enforced")
	}
	g.Release("t")
	if !g.Acquire("t") {
		t.Fatal("release not applied")
	}
}
