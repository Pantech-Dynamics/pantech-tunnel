package edge

import (
	"net"
	"sync"
)

const (
	// maxVisitorConnsPerIP bounds one address's concurrent visitor
	// connections, so a single host cannot hold the whole visitor budget
	// (maxVisitorConns). Browsers open a handful; this leaves room for
	// many visitors behind one shared address.
	maxVisitorConnsPerIP = 512
	// maxClientConnsPerIP bounds one address's concurrent client
	// connections, so a single host cannot hold the whole client budget
	// (maxHops). A client keeps one multiplexed connection.
	maxClientConnsPerIP = 128
)

// perIPListener closes connections from an address that already has max
// open, before any TLS work is done for them.
type perIPListener struct {
	net.Listener
	max int

	mu    sync.Mutex
	count map[string]int
}

func limitPerIP(ln net.Listener, max int) net.Listener {
	return &perIPListener{Listener: ln, max: max, count: map[string]int{}}
}

func (l *perIPListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		ip := remoteIP(c)
		if !l.acquire(ip) {
			_ = c.Close()
			continue
		}
		return &perIPConn{Conn: c, release: func() { l.release(ip) }}, nil
	}
}

func (l *perIPListener) acquire(ip string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.count[ip] >= l.max {
		return false
	}
	l.count[ip]++
	return true
}

func (l *perIPListener) release(ip string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.count[ip] <= 1 {
		delete(l.count, ip)
		return
	}
	l.count[ip]--
}

// open reports how many connections ip holds (tests).
func (l *perIPListener) open(ip string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.count[ip]
}

type perIPConn struct {
	net.Conn
	once    sync.Once
	release func()
}

func (c *perIPConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(c.release)
	return err
}

// remoteIP is the connection's peer address without its port.
func remoteIP(c net.Conn) string {
	addr := c.RemoteAddr()
	if addr == nil {
		return ""
	}
	if tcp, ok := addr.(*net.TCPAddr); ok {
		return tcp.IP.String()
	}
	host, _, err := net.SplitHostPort(addr.String())
	if err != nil {
		return addr.String()
	}
	return host
}
