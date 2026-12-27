package edge

import (
	"testing"
	"time"

	"github.com/pantech-dynamics/pantech-tunnel/internal/apiwire"
)

type closeCounter struct{ n int }

func (c *closeCounter) Close() error { c.n++; return nil }

func TestRegistryLifecycle(t *testing.T) {
	t.Parallel()
	r := NewRegistry("pfargotunnel.com", nil)
	cc := &closeCounter{}
	h := r.AddHop("127.0.0.1:5000", "203.0.113.9:4444", cc)
	if addr, ok := r.ClientAddrOf("127.0.0.1:5000"); !ok || addr != "203.0.113.9:4444" {
		t.Fatal("hop lookup")
	}
	if r.OpenProxy("run1", "myapp", apiwire.AuthorizeProxyResponse{TunnelID: "tun_1", Hostnames: []string{"myapp.pfargotunnel.com"}}) {
		t.Fatal("a tunnel opened for a session that never logged in")
	}
	r.Login(LoginInfo{RunID: "run1", CredentialID: "tuc_1", ClientAddress: "203.0.113.9", Hop: "127.0.0.1:5000"})
	r.OpenProxy("run1", "myapp", apiwire.AuthorizeProxyResponse{TunnelID: "tun_1", Hostnames: []string{"myapp.pfargotunnel.com", "App.Example.com"}, Interstitial: true})
	rt, ok := r.Lookup("MYAPP.pfargotunnel.com")
	if !ok || rt.TunnelID != "tun_1" || !rt.Interstitial {
		t.Fatalf("primary route %+v", rt)
	}
	if rt, ok := r.Lookup("app.example.com"); !ok || rt.Interstitial {
		t.Fatalf("custom domain route %+v: never an interstitial", rt)
	}
	if s := r.Sessions(); len(s) != 1 || s[0].CredentialID != "tuc_1" || s[0].ClientAddress != "203.0.113.9" {
		t.Fatalf("sessions %+v", s)
	}
	// Disconnect: routes gone at once, connection closed.
	if !r.Disconnect("run1") || cc.n != 1 {
		t.Fatal("disconnect did not close the connection")
	}
	if _, ok := r.Lookup("myapp.pfargotunnel.com"); ok {
		t.Fatal("route survived a disconnect")
	}
	r.HopClosed(h)
	if _, ok := r.ClientAddrOf("127.0.0.1:5000"); ok {
		t.Fatal("hop survived its close")
	}
}

func TestRegistryReconnectIgnoresStaleClose(t *testing.T) {
	t.Parallel()
	now := time.Unix(1_800_000_000, 0)
	r := NewRegistry("pfargotunnel.com", func() time.Time { return now })
	old := r.AddHop("127.0.0.1:1", "203.0.113.9:1", nil)
	r.Login(LoginInfo{RunID: "run1", Hop: "127.0.0.1:1"})
	r.OpenProxy("run1", "myapp", apiwire.AuthorizeProxyResponse{TunnelID: "tun_1", Hostnames: []string{"myapp.pfargotunnel.com"}})
	// The client reconnects with the same session id on a new connection.
	r.AddHop("127.0.0.1:2", "203.0.113.9:2", nil)
	r.Login(LoginInfo{RunID: "run1", Hop: "127.0.0.1:2"})
	r.OpenProxy("run1", "myapp", apiwire.AuthorizeProxyResponse{TunnelID: "tun_1", Hostnames: []string{"myapp.pfargotunnel.com"}})
	// The replaced session's close arrives late, and its old connection ends.
	r.CloseProxy("run1", "myapp")
	r.HopClosed(old)
	if _, ok := r.Lookup("myapp.pfargotunnel.com"); !ok {
		t.Fatal("a stale close removed the new session's route")
	}
	// A real close afterwards does remove it.
	r.CloseProxy("run1", "myapp")
	if _, ok := r.Lookup("myapp.pfargotunnel.com"); ok {
		t.Fatal("the real close was ignored")
	}
}
