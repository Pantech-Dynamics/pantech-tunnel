// Package edge is the Pantech Tunnel edge: it accepts clients' TLS
// sessions into an embedded tunnel server, authorizes every login and
// tunnel with the Pantech API, and serves visitors over HTTPS with the
// certificates the API gives it.
package edge

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	v1 "github.com/fatedier/frp/pkg/config/v1"
	"github.com/fatedier/frp/pkg/config/v1/validation"
	plugin "github.com/fatedier/frp/pkg/plugin/server"
	frpserver "github.com/fatedier/frp/server"

	"github.com/pantech-dynamics/pantech-tunnel/internal/frplog"
	"github.com/pantech-dynamics/pantech-tunnel/internal/protocol"
)

const (
	drainTimeout      = 30 * time.Second
	readyReportMaxAge = 2 * time.Minute
	// maxVisitorConns bounds concurrent visitor connections per listener.
	maxVisitorConns = 50000
)

// Options builds an Edge.
type Options struct {
	Settings Settings
	Token    string
	Log      *slog.Logger
	// ControlPlane overrides the API client (tests).
	ControlPlane ControlPlane
	// APITransport is the HTTP transport to the API; nil verifies the
	// API's certificate with the system roots.
	APITransport http.RoundTripper
}

// Edge is one running edge.
type Edge struct {
	log      *slog.Logger
	cp       ControlPlane
	reg      *Registry
	counters *Counters
	certs    *CertStore
	front    *Front
	reporter *Reporter

	settingsMu sync.RWMutex
	settings   Settings

	frps        *frpserver.Service
	frpsRunning atomic.Bool
	started     time.Time

	certFetches atomic.Int64
	certFails   atomic.Int64
	refetch     chan struct{}

	// Addresses actually bound (useful with ":0" in tests).
	HTTPSAddr, HTTPAddr, TunnelAddr, AdminAddr string
}

// New prepares an edge; nothing listens until Run.
func New(opts Options) (*Edge, error) {
	s := opts.Settings
	if err := s.Validate(); err != nil {
		return nil, err
	}
	if opts.Log == nil {
		opts.Log = slog.New(slog.NewJSONHandler(os.Stderr, nil))
	}
	cp := opts.ControlPlane
	if cp == nil {
		if opts.Token == "" {
			return nil, errors.New("no edge token")
		}
		cp = NewControlPlane(s.APIBase(), s.EdgeID, opts.Token, opts.APITransport)
	}
	if err := os.MkdirAll(s.StateDir, 0o700); err != nil {
		return nil, fmt.Errorf("state_dir: %w", err)
	}
	reg := NewRegistry(s.Domain, nil)
	counters := NewCounters(nil)
	e := &Edge{
		log: opts.Log, cp: cp, reg: reg, counters: counters, certs: NewCertStore(), settings: s,
		refetch: make(chan struct{}, 1),
	}
	e.front = NewFront(reg, counters, s.Domain, s.InternalVhostAddr, frontConfig(s), opts.Log)
	rep, err := NewReporter(cp, reg, counters, s.StateDir, opts.Log)
	if err != nil {
		return nil, err
	}
	e.reporter = rep
	return e, nil
}

func frontConfig(s Settings) FrontConfig {
	return FrontConfig{RateLimit: s.RateLimit, MaxConnectionsPerTunnel: s.MaxConnectionsPerTunnel, MaxBandwidthPerTunnel: s.MaxBandwidthBytesPerSecond}
}

func (e *Edge) current() Settings {
	e.settingsMu.RLock()
	defer e.settingsMu.RUnlock()
	return e.settings
}

// Reload applies new settings. Limits and intervals change at once;
// addresses, the domain, the edge id and the API need a restart, and a
// change to them is refused. Certificates are fetched again.
func (e *Edge) Reload(s Settings) error {
	if err := s.Validate(); err != nil {
		return err
	}
	old := e.current()
	if s.EdgeID != old.EdgeID || s.APIURL != old.APIURL || s.Domain != old.Domain || s.HTTPSAddr != old.HTTPSAddr ||
		s.HTTPAddr != old.HTTPAddr || s.TunnelAddr != old.TunnelAddr || s.AdminAddr != old.AdminAddr ||
		s.StateDir != old.StateDir || s.InternalTunnelAddr != old.InternalTunnelAddr || s.InternalVhostAddr != old.InternalVhostAddr ||
		s.TokenFile != old.TokenFile {
		return errors.New("only rate_limit, max_connections_per_tunnel, max_bandwidth_bytes_per_second, report_seconds and certificates_seconds change on reload; restart for the rest")
	}
	e.settingsMu.Lock()
	e.settings = s
	e.settingsMu.Unlock()
	e.front.Apply(frontConfig(s))
	select {
	case e.refetch <- struct{}{}:
	default:
	}
	e.log.Info("settings reloaded")
	return nil
}

// Ready reports whether the edge serves: the tunnel server runs, a
// certificate is loaded, and a report was answered recently.
func (e *Edge) Ready() (bool, string) {
	if !e.frpsRunning.Load() {
		return false, "tunnel server not running"
	}
	if e.certs.Count() == 0 {
		return false, "no certificate loaded"
	}
	if last := e.reporter.Stats().LastOK; last.IsZero() || time.Since(last) > readyReportMaxAge {
		return false, "no report answered in the last 2 minutes"
	}
	return true, "ok"
}

// Registry exposes the live state (tests and metrics).
func (e *Edge) Registry() *Registry { return e.reg }

// Run starts every listener and loop, and serves until ctx ends; then it
// drains visitors for up to 30 s, sends a last report and stops.
func (e *Edge) Run(ctx context.Context) error {
	s := e.current()
	e.started = time.Now()
	e.loadCertificatesAtStart(ctx)

	pluginHandler, err := NewPluginHandler(e.reg, e.cp, e.log)
	if err != nil {
		return err
	}
	pluginLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return fmt.Errorf("plugin listener: %w", err)
	}
	pluginSrv := &http.Server{
		Handler: pluginHandler, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second,
		WriteTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 16 << 10,
		ErrorLog: slog.NewLogLogger(e.log.Handler(), slog.LevelDebug),
	}
	go func() { _ = pluginSrv.Serve(pluginLn) }()
	defer pluginSrv.Close()

	cfg, err := frpsConfig(s, pluginLn.Addr().String(), pluginHandler.Path())
	if err != nil {
		return err
	}
	frplog.Configure(os.Stderr)
	frps, err := frpserver.NewService(cfg)
	if err != nil {
		return fmt.Errorf("starting the tunnel server: %w", err)
	}
	e.frps = frps
	frpsCtx, stopFrps := context.WithCancel(context.Background())
	frpsDone := make(chan struct{})
	go func() {
		e.frpsRunning.Store(true)
		frps.Run(frpsCtx)
		e.frpsRunning.Store(false)
		close(frpsDone)
	}()
	defer func() { stopFrps(); <-frpsDone }()

	tlsCfg := &tls.Config{
		MinVersion:     tls.VersionTLS12,
		GetCertificate: e.certs.GetCertificate,
		NextProtos:     []string{"h2", "http/1.1"},
	}
	httpsLn, err := net.Listen("tcp", s.HTTPSAddr)
	if err != nil {
		return fmt.Errorf("https_addr: %w", err)
	}
	e.HTTPSAddr = httpsLn.Addr().String()
	httpsSrv := &http.Server{
		Handler: e.front, TLSConfig: tlsCfg, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 120 * time.Second,
		MaxHeaderBytes: 64 << 10, ErrorLog: slog.NewLogLogger(e.log.Handler(), slog.LevelDebug),
	}
	go func() {
		_ = httpsSrv.Serve(tls.NewListener(limitListener(limitPerIP(httpsLn, maxVisitorConnsPerIP), maxVisitorConns), tlsCfg))
	}()

	httpLn, err := net.Listen("tcp", s.HTTPAddr)
	if err != nil {
		return fmt.Errorf("http_addr: %w", err)
	}
	e.HTTPAddr = httpLn.Addr().String()
	httpSrv := &http.Server{
		Handler: http.HandlerFunc(e.redirect), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 15 * time.Second,
		WriteTimeout: 15 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 16 << 10,
		ErrorLog: slog.NewLogLogger(e.log.Handler(), slog.LevelDebug),
	}
	go func() { _ = httpSrv.Serve(limitListener(limitPerIP(httpLn, maxVisitorConnsPerIP), maxVisitorConns)) }()

	tunnelLn, err := net.Listen("tcp", s.TunnelAddr)
	if err != nil {
		return fmt.Errorf("tunnel_addr: %w", err)
	}
	e.TunnelAddr = tunnelLn.Addr().String()
	hops := NewHopListener(limitPerIP(tunnelLn, maxClientConnsPerIP), e.certs, s.InternalTunnelAddr, e.reg, e.log)
	go func() {
		if err := hops.Serve(); err != nil {
			e.log.Error("tunnel listener stopped", "error", err)
		}
	}()

	adminLn, err := net.Listen("tcp", s.AdminAddr)
	if err != nil {
		return fmt.Errorf("admin_addr: %w", err)
	}
	e.AdminAddr = adminLn.Addr().String()
	adminSrv := &http.Server{
		Handler: e.adminHandler(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second,
		WriteTimeout: 10 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 16 << 10,
	}
	go func() { _ = adminSrv.Serve(adminLn) }()

	loopCtx, stopLoops := context.WithCancel(context.Background())
	var loops sync.WaitGroup
	loops.Add(3)
	go func() {
		defer loops.Done()
		e.reporter.Run(loopCtx, func() time.Duration { return e.current().reportInterval() })
	}()
	go func() { defer loops.Done(); e.certificateLoop(loopCtx) }()
	go func() {
		defer loops.Done()
		t := time.NewTicker(time.Minute)
		defer t.Stop()
		for {
			select {
			case <-loopCtx.Done():
				return
			case <-t.C:
				e.front.Sweep()
			}
		}
	}()
	e.log.Info("edge serving", "edge_id", s.EdgeID, "https", e.HTTPSAddr, "http", e.HTTPAddr, "tunnel", e.TunnelAddr, "admin", e.AdminAddr)

	<-ctx.Done()
	e.log.Info("edge stopping: draining visitors", "timeout", drainTimeout.String())
	_ = httpLn.Close()
	drainCtx, cancel := context.WithTimeout(context.Background(), drainTimeout)
	_ = httpsSrv.Shutdown(drainCtx)
	_ = httpSrv.Shutdown(drainCtx)
	cancel()
	stopLoops()
	loops.Wait()
	finalCtx, cancelFinal := context.WithTimeout(context.Background(), 5*time.Second)
	_ = e.reporter.Once(finalCtx)
	cancelFinal()
	_ = hops.Close()
	_ = adminSrv.Close()
	e.log.Info("edge stopped")
	return nil
}

func frpsConfig(s Settings, pluginAddr, pluginPath string) (*v1.ServerConfig, error) {
	tHost, tPort, err := splitPort(s.InternalTunnelAddr)
	if err != nil {
		return nil, fmt.Errorf("internal_tunnel_addr: %w", err)
	}
	vHost, vPort, err := splitPort(s.InternalVhostAddr)
	if err != nil {
		return nil, fmt.Errorf("internal_vhost_addr: %w", err)
	}
	if tHost != vHost {
		return nil, errors.New("internal_tunnel_addr and internal_vhost_addr must be on the same loopback address")
	}
	detailed := true
	cfg := &v1.ServerConfig{
		Auth:          v1.AuthServerConfig{Method: v1.AuthMethodToken, Token: protocol.FRPToken},
		BindAddr:      tHost,
		BindPort:      tPort,
		ProxyBindAddr: vHost,
		VhostHTTPPort: vPort,
		// The public port is TLS-only and terminates TLS in the edge's own
		// listener (HopListener), which relays to this loopback port. TLS is
		// therefore forced for every client; this listener never faces the
		// network.
		Transport:              v1.ServerTransportConfig{TLS: v1.TLSServerConfig{Force: false}},
		DetailedErrorsToClient: &detailed,
		MaxPortsPerClient:      1,
		HTTPPlugins: []v1.HTTPPluginOptions{{
			Name: "pantech",
			Addr: pluginAddr,
			Path: pluginPath,
			Ops:  []string{plugin.OpLogin, plugin.OpNewProxy, plugin.OpCloseProxy, plugin.OpPing, plugin.OpNewWorkConn, plugin.OpNewUserConn},
		}},
	}
	if err := cfg.Complete(); err != nil {
		return nil, err
	}
	if _, err := validation.NewConfigValidator(nil).ValidateServerConfig(cfg); err != nil {
		return nil, err
	}
	return cfg, nil
}

func splitPort(addr string) (string, int, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return "", 0, err
	}
	p, err := strconv.Atoi(port)
	if err != nil || p < 1 || p > 65535 {
		return "", 0, errors.New("expected a port number")
	}
	return host, p, nil
}

// redirect sends plain HTTP to HTTPS, for the tunnels' own host names and
// routed custom domains only.
func (e *Edge) redirect(w http.ResponseWriter, r *http.Request) {
	host := hostOnly(r.Host)
	if _, ok := e.reg.Lookup(host); !ok && !e.front.isOwnHost(host) {
		offlinePage(w, host)
		return
	}
	target := "https://" + host + safeReturnPath(r.URL.RequestURI())
	http.Redirect(w, r, target, http.StatusPermanentRedirect)
}

func (e *Edge) loadCertificatesAtStart(ctx context.Context) {
	s := e.current()
	if doc, err := LoadCertState(s.StateDir); err == nil {
		if n, rejected, err := e.certs.Load(doc, time.Now()); err == nil {
			e.log.Info("certificates loaded from the last run", "count", n, "rejected", len(rejected))
		}
	}
	fetchCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	e.fetchCertificates(fetchCtx)
}

func (e *Edge) certificateLoop(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-e.refetch:
		case <-time.After(e.current().certificatesInterval()):
		}
		e.fetchCertificates(ctx)
	}
}

func (e *Edge) fetchCertificates(ctx context.Context) {
	e.certFetches.Add(1)
	doc, changed, err := e.cp.Certificates(ctx, e.certs.ETag())
	if err != nil {
		e.certFails.Add(1)
		e.log.Warn("certificates not fetched; keeping the ones in use", "error", err)
		return
	}
	if !changed {
		return
	}
	n, rejected, err := e.certs.Load(doc, time.Now())
	for _, r := range rejected {
		e.log.Error("certificate refused", "reason", r.Error())
	}
	if err != nil {
		e.certFails.Add(1)
		e.log.Error("certificate document refused; keeping the certificates in use", "error", err)
		return
	}
	if err := SaveCertState(e.current().StateDir, doc); err != nil {
		e.log.Warn("could not keep the certificates on disk", "error", err)
	}
	e.log.Info("certificates loaded", "count", n, "etag", doc.ETag)
}

// limitListener caps concurrent connections accepted from ln.
func limitListener(ln net.Listener, n int) net.Listener {
	return &limitedListener{Listener: ln, sem: make(chan struct{}, n)}
}

type limitedListener struct {
	net.Listener
	sem chan struct{}
}

func (l *limitedListener) Accept() (net.Conn, error) {
	l.sem <- struct{}{}
	c, err := l.Listener.Accept()
	if err != nil {
		<-l.sem
		return nil, err
	}
	return &limitedConn{Conn: c, release: func() { <-l.sem }}, nil
}

type limitedConn struct {
	net.Conn
	once    sync.Once
	release func()
}

func (c *limitedConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(c.release)
	return err
}
