package edge

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/time/rate"

	"github.com/pantech-dynamics/pantech-tunnel/internal/protocol"
)

const (
	// continuePath is where the warning page's button posts.
	continuePath = "/.well-known/pantech-tunnel/continue"
	// warningCookie remembers, per host, that the visitor saw the warning.
	// The __Host- prefix makes browsers refuse it unless it is Secure, has
	// Path=/ and no Domain, so one tunnel cannot set it (from a script or a
	// header) for its sibling host names and skip their warnings.
	warningCookie    = "__Host-pantech_tunnel_ok"
	warningCookieAge = 7 * 24 * time.Hour
	maxVisitorKeys   = 200000
	maxTunnelKeys    = 100000
)

// FrontConfig is the live, reloadable part of the front's settings.
type FrontConfig struct {
	RateLimit               RateLimit
	MaxConnectionsPerTunnel int
	// MaxBandwidthPerTunnel is bytes per second each way per tunnel; 0 is
	// unlimited.
	MaxBandwidthPerTunnel int64
}

// Front serves visitors: it routes each request by host name to a tunnel
// the API authorized, and nowhere else. It always forwards to the embedded
// tunnel server's loopback listener, whatever the request names, so it can
// never be used as an open proxy.
type Front struct {
	reg      *Registry
	counters *Counters
	domain   string
	log      *slog.Logger
	now      func() time.Time

	perTunnel  *Limiter
	perVisitor *Limiter
	inFlight   *Gauge
	bandwidth  atomic.Int64
	bwLimiters *byteLimiters

	proxy *httputil.ReverseProxy

	requests atomic.Int64
	refused  atomic.Int64
}

// NewFront returns the visitor-facing handler. vhostAddr is the embedded
// tunnel server's loopback HTTP listener.
func NewFront(reg *Registry, counters *Counters, domain, vhostAddr string, cfg FrontConfig, log *slog.Logger) *Front {
	f := &Front{
		reg: reg, counters: counters, domain: strings.ToLower(domain), log: log, now: time.Now,
		perTunnel:  NewLimiter(cfg.RateLimit.RequestsPerSecond, cfg.RateLimit.Burst, maxTunnelKeys),
		perVisitor: NewLimiter(cfg.RateLimit.PerVisitorRequestsPerSecond, cfg.RateLimit.PerVisitorBurst, maxVisitorKeys),
		inFlight:   NewGauge(cfg.MaxConnectionsPerTunnel),
		bwLimiters: newByteLimiters(),
	}
	f.bandwidth.Store(cfg.MaxBandwidthPerTunnel)
	target := &url.URL{Scheme: "http", Host: vhostAddr}
	dialer := &net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}
	transport := &http.Transport{
		// Whatever the request's URL, connect only to the loopback tunnel server.
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, "tcp", vhostAddr)
		},
		Proxy:                  nil,
		MaxIdleConns:           1024,
		MaxIdleConnsPerHost:    1024,
		IdleConnTimeout:        90 * time.Second,
		ResponseHeaderTimeout:  90 * time.Second,
		MaxResponseHeaderBytes: 64 << 10,
		DisableCompression:     true,
	}
	f.proxy = &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(target)
			// Route by the host name the registry matched (lowercase, no
			// port or trailing dot), so the tunnel server sees exactly it.
			pr.Out.Host = hostOnly(pr.In.Host)
			// The visitor's address replaces anything the visitor sent.
			pr.SetXForwarded()
			pr.Out.Header.Del(protocol.SkipWarningHeader)
			stripCookie(pr.Out, warningCookie)
		},
		Transport:     transport,
		FlushInterval: -1,
		ModifyResponse: func(resp *http.Response) error {
			dropSetCookie(resp.Header, warningCookie)
			// HSTS on the tunnels' own host names only (never on a custom
			// domain), unless the service set its own.
			if f.isOwnHost(hostOnly(resp.Request.Host)) && resp.Header.Get("Strict-Transport-Security") == "" {
				resp.Header.Set("Strict-Transport-Security", "max-age=31536000")
			}
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			if r.Context().Err() == nil {
				f.log.Debug("tunnel upstream error", "host", r.Host, "error", err)
			}
			unreachablePage(w)
		},
	}
	return f
}

// Apply changes the live limits (settings reload).
func (f *Front) Apply(cfg FrontConfig) {
	f.perTunnel.SetRate(cfg.RateLimit.RequestsPerSecond, cfg.RateLimit.Burst)
	f.perVisitor.SetRate(cfg.RateLimit.PerVisitorRequestsPerSecond, cfg.RateLimit.PerVisitorBurst)
	f.inFlight.SetMax(cfg.MaxConnectionsPerTunnel)
	f.bandwidth.Store(cfg.MaxBandwidthPerTunnel)
}

// Sweep drops idle rate limit state.
func (f *Front) Sweep() {
	now := f.now()
	f.perTunnel.Sweep(now)
	f.perVisitor.Sweep(now)
	f.bwLimiters.sweep(now)
}

func (f *Front) isOwnHost(host string) bool {
	return host == f.domain || strings.HasSuffix(host, "."+f.domain)
}

func (f *Front) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	host := hostOnly(r.Host)
	route, ok := f.reg.Lookup(host)
	if !ok {
		offlinePage(w, host)
		return
	}
	now := f.now()
	visitor := hostOnly(r.RemoteAddr)
	if ok, wait := f.perTunnel.Allow(route.TunnelID, now); !ok {
		f.refused.Add(1)
		tooManyPage(w, int(wait/time.Second))
		return
	}
	if ok, wait := f.perVisitor.Allow(route.TunnelID+"|"+visitor, now); !ok {
		f.refused.Add(1)
		tooManyPage(w, int(wait/time.Second))
		return
	}
	if route.Interstitial {
		if r.URL.Path == continuePath && r.Method == http.MethodPost {
			f.acceptWarning(w, r, host)
			return
		}
		if needsWarning(r) {
			interstitialPage(w, host, safeReturnPath(r.URL.RequestURI()))
			return
		}
	}
	if !f.inFlight.Acquire(route.TunnelID) {
		f.refused.Add(1)
		busyPage(w)
		return
	}
	defer f.inFlight.Release(route.TunnelID)
	f.requests.Add(1)
	f.counters.AddRequest(route.TunnelID)
	f.counters.AddIn(route.TunnelID, requestHeaderBytes(r))
	bw := f.bwLimiters.get(route.TunnelID, f.bandwidth.Load(), now)
	if r.Body != nil && r.Body != http.NoBody {
		r.Body = &countingBody{ReadCloser: r.Body, tunnelID: route.TunnelID, c: f.counters, bw: bw}
	}
	cw := &countingWriter{ResponseWriter: w, tunnelID: route.TunnelID, c: f.counters, bw: bw}
	f.proxy.ServeHTTP(cw, r)
}

// needsWarning is true for a browser navigation that has not seen the
// warning for this host. API calls, webhooks and assets pass.
func needsWarning(r *http.Request) bool {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return false
	}
	if r.Header.Get(protocol.SkipWarningHeader) != "" {
		return false
	}
	if !strings.Contains(r.Header.Get("Accept"), "text/html") {
		return false
	}
	if mode := r.Header.Get("Sec-Fetch-Mode"); mode != "" && mode != "navigate" {
		return false
	}
	if c, err := r.Cookie(warningCookie); err == nil && c.Value == "1" {
		return false
	}
	return true
}

// acceptWarning sets the cookie and sends the visitor on. Only a post from
// the tunnel's own page is accepted, so another site cannot skip the
// warning for its visitors.
func (f *Front) acceptWarning(w http.ResponseWriter, r *http.Request, host string) {
	if r.Header.Get("Origin") != "https://"+host {
		writePage(w, http.StatusForbidden, page{Title: "Open the link again", Paragraphs: nil})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 8<<10)
	if err := r.ParseForm(); err != nil {
		writePage(w, http.StatusBadRequest, page{Title: "Open the link again"})
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name: warningCookie, Value: "1", Path: "/", MaxAge: int(warningCookieAge / time.Second),
		Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode,
	})
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, safeReturnPath(r.PostForm.Get("to")), http.StatusSeeOther)
}

// safeReturnPath keeps only a local path: never another site.
func safeReturnPath(p string) string {
	if p == "" || !strings.HasPrefix(p, "/") || strings.HasPrefix(p, "//") || strings.HasPrefix(p, "/\\") || strings.ContainsAny(p, "\r\n") || len(p) > 2048 {
		return "/"
	}
	return p
}

// hostOnly lowercases a host[:port] and drops the port.
func hostOnly(hostport string) string {
	h := hostport
	if host, _, err := net.SplitHostPort(hostport); err == nil {
		h = host
	}
	return strings.TrimSuffix(strings.ToLower(strings.Trim(h, "[]")), ".")
}

func requestHeaderBytes(r *http.Request) int64 {
	n := int64(len(r.Method) + len(r.URL.RequestURI()) + len(r.Host) + 16)
	for k, vs := range r.Header {
		for _, v := range vs {
			n += int64(len(k) + len(v) + 4)
		}
	}
	return n
}

func stripCookie(r *http.Request, name string) {
	cookies := r.Cookies()
	if len(cookies) == 0 {
		return
	}
	r.Header.Del("Cookie")
	for _, c := range cookies {
		if c.Name != name {
			r.AddCookie(c)
		}
	}
}

func dropSetCookie(h http.Header, name string) {
	vals := h.Values("Set-Cookie")
	if len(vals) == 0 {
		return
	}
	h.Del("Set-Cookie")
	for _, v := range vals {
		if c, err := http.ParseSetCookie(v); err == nil && c.Name == name {
			continue
		}
		h.Add("Set-Cookie", v)
	}
}

// byteLimiters throttles each tunnel's bytes per second when a cap is set.
type byteLimiters struct {
	mu sync.Mutex
	m  map[string]*byteLimiterEntry
}

type byteLimiterEntry struct {
	l        *rate.Limiter
	limit    int64
	lastUsed time.Time
}

func newByteLimiters() *byteLimiters {
	return &byteLimiters{m: map[string]*byteLimiterEntry{}}
}

func (b *byteLimiters) get(tunnelID string, perSecond int64, now time.Time) *rate.Limiter {
	if perSecond <= 0 {
		return nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	e := b.m[tunnelID]
	if e == nil || e.limit != perSecond {
		e = &byteLimiterEntry{l: rate.NewLimiter(rate.Limit(perSecond), int(perSecond)), limit: perSecond}
		b.m[tunnelID] = e
	}
	e.lastUsed = now
	return e.l
}

func (b *byteLimiters) sweep(now time.Time) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for k, e := range b.m {
		if now.Sub(e.lastUsed) > 10*time.Minute {
			delete(b.m, k)
		}
	}
}

func waitBytes(ctx context.Context, l *rate.Limiter, n int) {
	if l == nil || n <= 0 {
		return
	}
	for n > 0 {
		chunk := min(n, l.Burst())
		if err := l.WaitN(ctx, chunk); err != nil {
			return
		}
		n -= chunk
	}
}

// countingBody counts request bytes from the visitor.
type countingBody struct {
	io.ReadCloser
	tunnelID string
	c        *Counters
	bw       *rate.Limiter
}

func (b *countingBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if n > 0 {
		b.c.AddIn(b.tunnelID, int64(n))
		waitBytes(context.Background(), b.bw, n)
	}
	return n, err
}
