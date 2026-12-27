package edge

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/pantech-dynamics/pantech-tunnel/internal/apiwire"
)

func frontFixture(t *testing.T, cfg FrontConfig, interstitial bool) (*Front, *Counters, *httptest.Server) {
	t.Helper()
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Add("Set-Cookie", "__Host-pantech_tunnel_ok=1; Path=/; Secure")
		w.Header().Add("Set-Cookie", "session=abc; Path=/")
		fmt.Fprintf(w, "host=%s xff=%s url=%s", r.Host, r.Header.Get("X-Forwarded-For"), r.URL.String())
	}))
	t.Cleanup(upstream.Close)
	reg := NewRegistry("pfargotunnel.com", nil)
	reg.AddHop("h", "203.0.113.9:1", nil)
	reg.Login(LoginInfo{RunID: "run1", Hop: "h"})
	reg.OpenProxy("run1", "myapp", apiwire.AuthorizeProxyResponse{TunnelID: "tun_1", Hostnames: []string{"myapp.pfargotunnel.com", "app.example.com"}, Interstitial: interstitial})
	c := NewCounters(nil)
	f := NewFront(reg, c, "pfargotunnel.com", strings.TrimPrefix(upstream.URL, "http://"), cfg, quietLog())
	return f, c, upstream
}

func defaultFrontConfig() FrontConfig {
	return FrontConfig{RateLimit: RateLimit{RequestsPerSecond: 100, Burst: 200, PerVisitorRequestsPerSecond: 100, PerVisitorBurst: 200}, MaxConnectionsPerTunnel: 10}
}

func serve(f *Front, method, target, host string, h http.Header) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, target, nil)
	r.Host = host
	r.RemoteAddr = "198.51.100.7:40000"
	for k, v := range h {
		r.Header[k] = v
	}
	rec := httptest.NewRecorder()
	f.ServeHTTP(rec, r)
	return rec
}

func TestFrontNeverProxiesElsewhere(t *testing.T) {
	t.Parallel()
	f, _, _ := frontFixture(t, defaultFrontConfig(), false)
	// An absolute URL naming another host is still served only by host name.
	rec := serve(f, http.MethodGet, "http://169.254.169.254/latest/meta-data", "myapp.pfargotunnel.com", nil)
	body := rec.Body.String()
	if rec.Code != 200 || !strings.Contains(body, "host=myapp.pfargotunnel.com") || !strings.Contains(body, "url=/latest/meta-data") {
		t.Fatalf("%d %q", rec.Code, body)
	}
	for _, host := range []string{"169.254.169.254", "localhost", "127.0.0.1:7180", "evil.example", "nobody.pfargotunnel.com", "myapp.pfargotunnel.com.evil.example"} {
		if rec := serve(f, http.MethodGet, "/", host, nil); rec.Code != 404 {
			t.Errorf("host %q answered %d", host, rec.Code)
		}
	}
}

func TestFrontForwardingAndCookies(t *testing.T) {
	t.Parallel()
	f, c, _ := frontFixture(t, defaultFrontConfig(), false)
	rec := serve(f, http.MethodGet, "/x", "app.example.com", http.Header{"X-Forwarded-For": {"6.6.6.6"}})
	if !strings.Contains(rec.Body.String(), "xff=198.51.100.7") || strings.Contains(rec.Body.String(), "6.6.6.6") {
		t.Fatalf("xff: %q", rec.Body.String())
	}
	cookies := rec.Header().Values("Set-Cookie")
	if len(cookies) != 1 || !strings.HasPrefix(cookies[0], "session=") {
		t.Fatalf("the service could set the warning cookie: %v", cookies)
	}
	if rec.Header().Get("Strict-Transport-Security") != "" {
		t.Fatal("HSTS injected on a custom domain")
	}
	rec = serve(f, http.MethodGet, "/x", "myapp.pfargotunnel.com", nil)
	if rec.Header().Get("Strict-Transport-Security") == "" {
		t.Fatal("no HSTS on the tunnel's own host name")
	}
	usage, _ := c.Take()
	if len(usage) != 1 || usage[0].Requests != 2 || usage[0].BytesOut == 0 || usage[0].BytesIn == 0 {
		t.Fatalf("usage %+v", usage)
	}
}

func TestFrontRateLimits(t *testing.T) {
	t.Parallel()
	cfg := defaultFrontConfig()
	cfg.RateLimit.PerVisitorRequestsPerSecond, cfg.RateLimit.PerVisitorBurst = 1, 2
	f, _, _ := frontFixture(t, cfg, false)
	codes := []int{}
	for range 3 {
		codes = append(codes, serve(f, http.MethodGet, "/", "myapp.pfargotunnel.com", nil).Code)
	}
	if codes[0] != 200 || codes[1] != 200 || codes[2] != 429 {
		t.Fatalf("codes %v", codes)
	}
	rec := serve(f, http.MethodGet, "/", "myapp.pfargotunnel.com", nil)
	if rec.Header().Get("Retry-After") == "" {
		t.Fatal("429 without Retry-After")
	}
}

func TestFrontInterstitialRules(t *testing.T) {
	t.Parallel()
	f, _, _ := frontFixture(t, defaultFrontConfig(), true)
	nav := http.Header{"Accept": {"text/html"}, "Sec-Fetch-Mode": {"navigate"}}
	if rec := serve(f, http.MethodGet, "/", "myapp.pfargotunnel.com", nav); !strings.Contains(rec.Body.String(), "You are about to visit") {
		t.Fatal("no interstitial for a navigation")
	}
	if rec := serve(f, http.MethodGet, "/", "app.example.com", nav); strings.Contains(rec.Body.String(), "You are about to visit") {
		t.Fatal("interstitial on a custom domain")
	}
	if rec := serve(f, http.MethodGet, "/api", "myapp.pfargotunnel.com", http.Header{"Accept": {"application/json"}}); strings.Contains(rec.Body.String(), "You are about to visit") {
		t.Fatal("interstitial on an API call")
	}
	if rec := serve(f, http.MethodGet, "/img", "myapp.pfargotunnel.com", http.Header{"Accept": {"text/html"}, "Sec-Fetch-Mode": {"no-cors"}}); strings.Contains(rec.Body.String(), "You are about to visit") {
		t.Fatal("interstitial on a subresource")
	}
	if rec := serve(f, http.MethodPost, "/form", "myapp.pfargotunnel.com", nav); strings.Contains(rec.Body.String(), "You are about to visit") {
		t.Fatal("interstitial on a POST")
	}
	// The host name is escaped on the page.
	rec := httptest.NewRecorder()
	interstitialPage(rec, `<script>alert(1)</script>.pfargotunnel.com`, "/")
	if strings.Contains(rec.Body.String(), "<script>alert") {
		t.Fatal("host name not escaped")
	}
}

func TestSafeReturnPath(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{"/a?b=1": "/a?b=1", "": "/", "//evil.example": "/", "/\\evil.example": "/", "https://evil.example": "/", "/x\r\nSet-Cookie: a": "/"} {
		if got := safeReturnPath(in); got != want {
			t.Errorf("safeReturnPath(%q) = %q", in, got)
		}
	}
	_ = io.Discard
}

// A sibling tunnel can set a plain cookie for the whole domain from a
// script (document.cookie with Domain=pfargotunnel.com). Only the __Host-
// cookie, which browsers never accept with a Domain, skips the warning.
func TestFrontWarningCookieCannotBeTossedBySiblings(t *testing.T) {
	t.Parallel()
	f, _, _ := frontFixture(t, defaultFrontConfig(), true)
	nav := http.Header{"Accept": {"text/html"}, "Sec-Fetch-Mode": {"navigate"}}
	tossed := nav.Clone()
	tossed.Set("Cookie", "pantech_tunnel_ok=1")
	if rec := serve(f, http.MethodGet, "/", "myapp.pfargotunnel.com", tossed); !strings.Contains(rec.Body.String(), "You are about to visit") {
		t.Fatal("a domain-wide cookie skipped the warning")
	}
	own := nav.Clone()
	own.Set("Cookie", warningCookie+"=1")
	if rec := serve(f, http.MethodGet, "/", "myapp.pfargotunnel.com", own); strings.Contains(rec.Body.String(), "You are about to visit") {
		t.Fatal("the edge's own cookie did not skip the warning")
	}
	r := httptest.NewRequest(http.MethodPost, continuePath, strings.NewReader("to=%2Fx"))
	r.Host = "myapp.pfargotunnel.com"
	r.RemoteAddr = "198.51.100.7:40000"
	r.Header.Set("Origin", "https://myapp.pfargotunnel.com")
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	f.ServeHTTP(rec, r)
	set := rec.Header().Get("Set-Cookie")
	if !strings.HasPrefix(set, "__Host-pantech_tunnel_ok=1;") || !strings.Contains(set, "Path=/") || !strings.Contains(set, "Secure") ||
		!strings.Contains(set, "HttpOnly") || !strings.Contains(set, "SameSite=Lax") || strings.Contains(strings.ToLower(set), "domain=") {
		t.Fatalf("warning cookie %q", set)
	}
}

// The tunnel server receives the host name exactly as the registry matched it.
func TestFrontSendsTheNormalizedHost(t *testing.T) {
	t.Parallel()
	f, _, _ := frontFixture(t, defaultFrontConfig(), false)
	for _, host := range []string{"MyApp.PfargoTunnel.com", "myapp.pfargotunnel.com.", "myapp.pfargotunnel.com:443"} {
		rec := serve(f, http.MethodGet, "/", host, nil)
		if rec.Code != 200 || !strings.Contains(rec.Body.String(), "host=myapp.pfargotunnel.com ") {
			t.Errorf("host %q: %d %q", host, rec.Code, rec.Body.String())
		}
	}
}
