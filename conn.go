package proxy

import (
	"net"
	"sync"
	"sync/atomic"
)

// preConn is a net.Conn whose reads are first served from head and then from
// the wrapped conn. The proxy peeks the client's first flight off the socket
// while deciding; whoever wins that decision — the TLS server, the plain
// HTTP server, the tunnel — must read those same bytes back, or it waits for
// a ClientHello or request line the client already sent. Writes, addresses
// and lifecycle pass through unchanged. The optional counters account the
// bytes that moved through the guest leg.
type preConn struct {
	net.Conn
	head []byte
	rn   *int64
	wn   *int64
}

func (p *preConn) Read(b []byte) (int, error) {
	if len(p.head) == 0 {
		n, err := p.Conn.Read(b)
		if p.rn != nil && n > 0 {
			atomic.AddInt64(p.rn, int64(n))
		}
		return n, err
	}
	n := copy(b, p.head)
	p.head = p.head[n:]
	if p.rn != nil {
		atomic.AddInt64(p.rn, int64(n))
	}
	return n, nil
}

func (p *preConn) Write(b []byte) (int, error) {
	n, err := p.Conn.Write(b)
	if p.wn != nil && n > 0 {
		atomic.AddInt64(p.wn, int64(n))
	}
	return n, err
}

// sessionConn reports the session's end to its onceListener: a fatal read or
// write, or the Close that http.Server makes when the guest stops speaking.
type sessionConn struct {
	net.Conn
	done chan struct{}
	once sync.Once
}

func (s *sessionConn) signal() {
	s.once.Do(func() { close(s.done) })
}

func (s *sessionConn) Read(b []byte) (int, error) {
	n, err := s.Conn.Read(b)
	if n == 0 && err != nil {
		s.signal()
	}
	return n, err
}

func (s *sessionConn) Write(b []byte) (int, error) {
	n, err := s.Conn.Write(b)
	if err != nil {
		s.signal()
	}
	return n, err
}

func (s *sessionConn) Close() error {
	s.signal()
	return s.Conn.Close()
}

// onceListener hands out the one conn it wraps, then blocks until the
// session is over and reports the listener closed.
//
// http.Server serves each accepted conn in its own goroutine and returns
// from Serve as soon as Accept fails: a listener that failed immediately
// made Serve's deferred Close close the very conn the serve goroutine was
// still using — the guest's session died right after the handshake. A
// second Accept that waits for the session keeps Serve alive for the
// session's whole life; Close is a no-op for the same reason. The session
// conn is closed by the server or the guest, and the raw conn is closed by
// the caller when the serve returns.
type onceListener struct {
	conn net.Conn
	done chan struct{}
	gone bool
}

func (l *onceListener) Accept() (net.Conn, error) {
	if !l.gone {
		l.gone = true
		return l.conn, nil
	}
	<-l.done
	return nil, net.ErrClosed
}

func (l *onceListener) Close() error   { return nil }
func (l *onceListener) Addr() net.Addr { return l.conn.LocalAddr() }
