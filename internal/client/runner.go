package client

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	frpclient "github.com/fatedier/frp/client"
	"github.com/fatedier/frp/client/proxy"
	"github.com/fatedier/frp/pkg/config/source"
	v1 "github.com/fatedier/frp/pkg/config/v1"

	"github.com/pantech-dynamics/pantech-tunnel/internal/apiwire"
	"github.com/pantech-dynamics/pantech-tunnel/internal/frplog"
	"github.com/pantech-dynamics/pantech-tunnel/internal/protocol"
)

// Host header modes.
const (
	HostHeaderRewrite  = "rewrite"
	HostHeaderPreserve = "preserve"
)

// RunConfig is one `pantech-tunnel http`.
type RunConfig struct {
	Credential string
	Edges      []apiwire.Edge
	Tunnel     apiwire.Tunnel
	LocalHost  string
	LocalPort  int
	HostHeader string
	// EdgeCAFile adds a trusted root for the edges' certificates (a
	// private deployment or tests). The system roots are always used and
	// the certificate is always verified.
	EdgeCAFile string
	Out        io.Writer
	// FRPLog receives the transport's own warnings (nil discards them).
	FRPLog io.Writer
}

// ErrRefused is returned when every edge refused the client.
type ErrRefused struct{ Reason string }

func (e *ErrRefused) Error() string { return e.Reason }

// Run connects the tunnel to every edge and serves until ctx ends. Each
// edge reconnects on its own after a network failure. It returns
// *ErrRefused when every edge refused the first login (a revoked
// credential, tunnels switched off): retrying would not help.
func Run(ctx context.Context, cfg RunConfig) error {
	if len(cfg.Edges) == 0 {
		return errors.New("the Pantech API gave no edge to connect to")
	}
	frplog.Configure(cfg.FRPLog)
	local := net.JoinHostPort(cfg.LocalHost, strconv.Itoa(cfg.LocalPort))
	fmt.Fprintf(cfg.Out, "Forwarding  %s  ->  http://%s\n", cfg.Tunnel.URL, displayLocal(cfg.LocalHost, cfg.LocalPort))
	for _, d := range cfg.Tunnel.CustomDomains {
		if d.Serving {
			fmt.Fprintf(cfg.Out, "Forwarding  https://%s  ->  http://%s\n", d.Hostname, displayLocal(cfg.LocalHost, cfg.LocalPort))
		}
	}
	_ = local

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	results := make(chan edgeFirst, len(cfg.Edges))
	var wg sync.WaitGroup
	status := newStatusPrinter(cfg.Out)
	for _, e := range cfg.Edges {
		wg.Add(1)
		go func() {
			defer wg.Done()
			runEdge(ctx, cfg, e, status, results)
		}()
	}
	go func() { wg.Wait(); close(results) }()

	refused := 0
	var reason string
	for r := range results {
		if r.refused {
			refused++
			reason = r.reason
			if refused == len(cfg.Edges) {
				cancel()
				for range results {
				}
				return &ErrRefused{Reason: reason}
			}
		}
	}
	return nil
}

type edgeFirst struct {
	refused bool
	reason  string
}

// runEdge keeps one edge's session up. The first login decides whether
// the edge refuses this client; after that the transport reconnects by
// itself, and a network failure before the first login is retried with
// backoff.
func runEdge(ctx context.Context, cfg RunConfig, e apiwire.Edge, status *statusPrinter, first chan<- edgeFirst) {
	host, portStr, err := net.SplitHostPort(e.Address)
	port, perr := strconv.Atoi(portStr)
	if err != nil || perr != nil {
		status.set(e.Address, "invalid edge address from the API")
		first <- edgeFirst{}
		return
	}
	reported := false
	backoff := time.Second
	for ctx.Err() == nil {
		svc, err := newService(cfg, host, port)
		if err != nil {
			status.set(host, "cannot start: "+err.Error())
			if !reported {
				first <- edgeFirst{}
			}
			return
		}
		loggedIn := make(chan struct{})
		watchCtx, stopWatch := context.WithCancel(ctx)
		go watchProxy(watchCtx, svc, cfg.Tunnel.Name, host, status, loggedIn)
		runErr := svc.Run(ctx)
		stopWatch()
		if ctx.Err() != nil {
			svc.Close()
			if !reported {
				first <- edgeFirst{}
			}
			return
		}
		svc.Close()
		reason := loginFailure(runErr)
		if isNetworkError(reason) {
			status.set(host, "cannot reach the edge, retrying: "+shortNetError(reason))
			if !reported {
				reported = true
				first <- edgeFirst{}
			}
		} else {
			status.set(host, "refused: "+reason)
			if !reported {
				reported = true
				first <- edgeFirst{refused: true, reason: reason}
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}
		backoff = min(backoff*2, 30*time.Second)
	}
}

func newService(cfg RunConfig, host string, port int) (*frpclient.Service, error) {
	enable := true
	loginFailExit := true
	common := &v1.ClientCommonConfig{
		ServerAddr:    host,
		ServerPort:    port,
		LoginFailExit: &loginFailExit,
		Auth:          v1.AuthClientConfig{Method: v1.AuthMethodToken, Token: protocol.FRPToken},
		Metadatas:     map[string]string{protocol.MetaCredential: cfg.Credential},
		Transport: v1.ClientTransportConfig{
			TLS: v1.TLSClientConfig{
				Enable: &enable,
				// Always verify the edge's certificate against the system
				// roots (plus EdgeCAFile when given), for the edge's name.
				TLSConfig: v1.TLSConfig{UseSystemCa: true, TrustedCaFile: cfg.EdgeCAFile, ServerName: host},
			},
		},
	}
	if err := common.Complete(); err != nil {
		return nil, err
	}
	rewrite := ""
	if cfg.HostHeader != HostHeaderPreserve {
		rewrite = displayLocal(cfg.LocalHost, cfg.LocalPort)
	}
	p := &v1.HTTPProxyConfig{
		ProxyBaseConfig: v1.ProxyBaseConfig{
			Name: cfg.Tunnel.Name, Type: protocol.ProxyTypeHTTP,
			ProxyBackend: v1.ProxyBackend{LocalIP: cfg.LocalHost, LocalPort: cfg.LocalPort},
		},
		DomainConfig:      v1.DomainConfig{CustomDomains: []string{cfg.Tunnel.Hostname}},
		HostHeaderRewrite: rewrite,
	}
	p.Complete()
	cs := source.NewConfigSource()
	if err := cs.ReplaceAll([]v1.ProxyConfigurer{p}, nil); err != nil {
		return nil, err
	}
	return frpclient.NewService(frpclient.ServiceOptions{Common: common, ConfigSourceAggregator: source.NewAggregator(cs)})
}

// watchProxy reports the tunnel's state on one edge as it changes.
func watchProxy(ctx context.Context, svc *frpclient.Service, name, edge string, status *statusPrinter, loggedIn chan struct{}) {
	t := time.NewTicker(300 * time.Millisecond)
	defer t.Stop()
	exporter := svc.StatusExporter()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		st, ok := exporter.GetProxyStatus(name)
		switch {
		case !ok:
			status.set(edge, "connecting")
		case st.Phase == proxy.ProxyPhaseRunning:
			status.set(edge, "online")
		case st.Phase == proxy.ProxyPhaseStartErr || st.Phase == proxy.ProxyPhaseCheckFailed:
			msg := st.Err
			if msg == "" {
				msg = "the edge refused the tunnel"
			}
			status.set(edge, "refused: "+msg)
		default:
			status.set(edge, "connecting")
		}
	}
}

// loginFailure extracts the reason from the transport's login error.
func loginFailure(err error) string {
	if err == nil {
		return "the edge closed the session"
	}
	msg := err.Error()
	msg = strings.TrimPrefix(msg, "login to the server failed: ")
	if i := strings.Index(msg, ". With loginFailExit enabled"); i >= 0 {
		msg = msg[:i]
	}
	return strings.TrimSpace(msg)
}

func isNetworkError(reason string) bool {
	for _, s := range []string{"dial tcp", "connection refused", "i/o timeout", "EOF", "connection reset", "no such host",
		"network is unreachable", "broken pipe", "tls:", "x509:", "certificate", "timeout", "closed network connection", "the edge closed the session"} {
		if strings.Contains(reason, s) {
			return true
		}
	}
	return false
}

func shortNetError(reason string) string {
	if strings.Contains(reason, "x509:") || strings.Contains(reason, "certificate") {
		return "the edge's certificate could not be verified"
	}
	if i := strings.LastIndex(reason, ": "); i >= 0 {
		return reason[i+2:]
	}
	return reason
}

func displayLocal(host string, port int) string {
	if host == "127.0.0.1" {
		host = "localhost"
	}
	return net.JoinHostPort(host, strconv.Itoa(port))
}

// statusPrinter prints each edge's state when it changes.
type statusPrinter struct {
	mu   sync.Mutex
	out  io.Writer
	last map[string]string
}

func newStatusPrinter(out io.Writer) *statusPrinter {
	return &statusPrinter{out: out, last: map[string]string{}}
}

func (s *statusPrinter) set(edge, state string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.last[edge] == state {
		return
	}
	s.last[edge] = state
	fmt.Fprintf(s.out, "%s  %-28s %s\n", time.Now().Format("15:04:05"), edge, state)
}
