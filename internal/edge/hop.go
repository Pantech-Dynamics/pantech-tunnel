package edge

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log/slog"
	"net"
	"sync"
	"time"
)

const (
	// frpTLSHeadByte is the byte some clients send before a TLS handshake;
	// it is dropped before the handshake.
	frpTLSHeadByte      = 0x17
	hopHandshakeTimeout = 15 * time.Second
	// maxHops bounds concurrent client connections, so a flood of
	// handshakes cannot exhaust the edge.
	maxHops = 20000
)

// HopListener is the clients' port (tunnel_addr). It accepts only TLS
// (TLS 1.2+, the edge certificate), and relays each connection, decrypted,
// to the embedded tunnel server on loopback, which is never reachable from
// outside. Owning the connection is what lets the edge end a session at
// once, and tell the API the client's real address.
type HopListener struct {
	ln       net.Listener
	tlsCfg   *tls.Config
	internal string
	reg      *Registry
	log      *slog.Logger
	sem      chan struct{}
	wg       sync.WaitGroup
	mu       sync.Mutex
	conns    map[net.Conn]struct{}
	closed   bool
}

// NewHopListener wraps ln.
func NewHopListener(ln net.Listener, certs *CertStore, internalAddr string, reg *Registry, log *slog.Logger) *HopListener {
	return &HopListener{
		ln: ln,
		tlsCfg: &tls.Config{
			MinVersion:     tls.VersionTLS12,
			GetCertificate: certs.GetCertificate,
		},
		internal: internalAddr, reg: reg, log: log, sem: make(chan struct{}, maxHops), conns: map[net.Conn]struct{}{},
	}
}

// Serve accepts until Close.
func (h *HopListener) Serve() error {
	for {
		c, err := h.ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				time.Sleep(50 * time.Millisecond)
				continue
			}
			return err
		}
		select {
		case h.sem <- struct{}{}:
		default:
			_ = c.Close()
			continue
		}
		if !h.track(c, true) {
			_ = c.Close()
			<-h.sem
			continue
		}
		h.wg.Add(1)
		go func() {
			defer h.wg.Done()
			defer func() { <-h.sem }()
			defer h.track(c, false)
			h.handle(c)
		}()
	}
}

func (h *HopListener) track(c net.Conn, add bool) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if add {
		if h.closed {
			return false
		}
		h.conns[c] = struct{}{}
	} else {
		delete(h.conns, c)
	}
	return true
}

// Close stops accepting and cuts every relayed connection.
func (h *HopListener) Close() error {
	err := h.ln.Close()
	h.mu.Lock()
	h.closed = true
	for c := range h.conns {
		_ = c.Close()
	}
	h.mu.Unlock()
	h.wg.Wait()
	return err
}

// peekedConn replays bytes already read by a bufio.Reader.
type peekedConn struct {
	net.Conn
	r *bufio.Reader
}

func (p *peekedConn) Read(b []byte) (int, error) { return p.r.Read(b) }

func (h *HopListener) handle(raw net.Conn) {
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(hopHandshakeTimeout))
	br := bufio.NewReaderSize(raw, 4096)
	first, err := br.Peek(1)
	if err != nil {
		return
	}
	if first[0] == frpTLSHeadByte {
		_, _ = br.Discard(1)
	}
	tconn := tls.Server(&peekedConn{Conn: raw, r: br}, h.tlsCfg)
	if err := tconn.HandshakeContext(context.Background()); err != nil {
		// A client without TLS, an unknown name or a bad handshake.
		return
	}
	_ = raw.SetDeadline(time.Time{})
	var d net.Dialer
	d.Timeout = 5 * time.Second
	upstream, err := d.Dial("tcp", h.internal)
	if err != nil {
		h.log.Error("tunnel server unreachable on loopback", "error", err)
		return
	}
	defer upstream.Close()
	both := closeBoth{a: tconn, b: upstream}
	hp := h.reg.AddHop(upstream.LocalAddr().String(), raw.RemoteAddr().String(), both)
	defer h.reg.HopClosed(hp)
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(upstream, tconn); both.Close(); done <- struct{}{} }()
	go func() { _, _ = io.Copy(tconn, upstream); both.Close(); done <- struct{}{} }()
	<-done
	<-done
}

type closeBoth struct{ a, b io.Closer }

func (c closeBoth) Close() error {
	_ = c.a.Close()
	return c.b.Close()
}
