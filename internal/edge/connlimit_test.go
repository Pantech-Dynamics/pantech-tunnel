package edge

import (
	"net"
	"testing"
	"time"
)

func TestPerIPListenerCapsOneAddress(t *testing.T) {
	t.Parallel()
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln := limitPerIP(raw, 2).(*perIPListener)
	defer ln.Close()
	accepted := make(chan net.Conn, 8)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted <- c
		}
	}()
	dial := func() net.Conn {
		c, err := net.Dial("tcp", raw.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	wait := func() net.Conn {
		select {
		case c := <-accepted:
			return c
		case <-time.After(2 * time.Second):
			return nil
		}
	}
	c1, c2 := dial(), dial()
	defer c1.Close()
	defer c2.Close()
	s1, s2 := wait(), wait()
	if s1 == nil || s2 == nil {
		t.Fatal("the first two connections were not accepted")
	}
	// The third from the same address is closed without being handed on.
	c3 := dial()
	defer c3.Close()
	_ = c3.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := c3.Read(make([]byte, 1)); err == nil {
		t.Fatal("the third connection stayed open")
	}
	if c := wait(); c != nil {
		t.Fatal("the third connection was accepted")
	}
	if n := ln.open("127.0.0.1"); n != 2 {
		t.Fatalf("open %d", n)
	}
	// Closing one frees its slot.
	_ = s1.Close()
	_ = s1.Close()
	if n := ln.open("127.0.0.1"); n != 1 {
		t.Fatalf("after close: open %d", n)
	}
	c4 := dial()
	defer c4.Close()
	if wait() == nil {
		t.Fatal("a freed slot was not reused")
	}
	_ = s2.Close()
}
