package edge

import (
	"bufio"
	"context"
	"errors"
	"net"
	"net/http"

	"golang.org/x/time/rate"
)

// countingWriter counts response bytes to the visitor, headers included,
// and, for a WebSocket (or any upgrade), every byte on the hijacked
// connection in both directions.
type countingWriter struct {
	http.ResponseWriter
	tunnelID    string
	c           *Counters
	bw          *rate.Limiter
	wroteHeader bool
}

func (w *countingWriter) WriteHeader(status int) {
	if !w.wroteHeader {
		w.wroteHeader = true
		n := int64(16)
		for k, vs := range w.Header() {
			for _, v := range vs {
				n += int64(len(k) + len(v) + 4)
			}
		}
		w.c.AddOut(w.tunnelID, n)
	}
	w.ResponseWriter.WriteHeader(status)
}

func (w *countingWriter) Write(p []byte) (int, error) {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	waitBytes(context.Background(), w.bw, len(p))
	n, err := w.ResponseWriter.Write(p)
	w.c.AddOut(w.tunnelID, int64(n))
	return n, err
}

func (w *countingWriter) Flush() {
	_ = http.NewResponseController(w.ResponseWriter).Flush()
}

// Hijack hands the upgraded connection over, still counted.
func (w *countingWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	conn, brw, err := http.NewResponseController(w.ResponseWriter).Hijack()
	if err != nil {
		return nil, nil, err
	}
	if !w.wroteHeader {
		w.wroteHeader = true
	}
	cc := &countingConn{Conn: conn, tunnelID: w.tunnelID, c: w.c, bw: w.bw}
	// Bytes the server already buffered from the visitor are counted as
	// they are read through the new reader.
	return cc, bufio.NewReadWriter(bufio.NewReader(&prefixReader{buf: brw.Reader, conn: cc}), bufio.NewWriter(cc)), nil
}

func (w *countingWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// prefixReader drains what the server had buffered, then reads the
// connection.
type prefixReader struct {
	buf  *bufio.Reader
	conn *countingConn
}

func (p *prefixReader) Read(b []byte) (int, error) {
	if p.buf != nil && p.buf.Buffered() > 0 {
		n, err := p.buf.Read(b)
		p.conn.c.AddIn(p.conn.tunnelID, int64(n))
		if errors.Is(err, bufio.ErrBufferFull) {
			err = nil
		}
		return n, err
	}
	return p.conn.Read(b)
}

type countingConn struct {
	net.Conn
	tunnelID string
	c        *Counters
	bw       *rate.Limiter
}

func (c *countingConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if n > 0 {
		c.c.AddIn(c.tunnelID, int64(n))
		waitBytes(context.Background(), c.bw, n)
	}
	return n, err
}

func (c *countingConn) Write(b []byte) (int, error) {
	waitBytes(context.Background(), c.bw, len(b))
	n, err := c.Conn.Write(b)
	if n > 0 {
		c.c.AddOut(c.tunnelID, int64(n))
	}
	return n, err
}
