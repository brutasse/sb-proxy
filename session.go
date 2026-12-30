package proxy

import (
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"strings"
	"time"
)

// session is one connection's whole life: where it came from, where it was
// meant for, what it said, what the policy said to that, and the record it
// leaves. One goroutine owns it from the accept to the close.
type session struct {
	s          *Server
	conn       net.Conn
	client     string // the sandbox's address, ip:port
	clientIP   string
	clientPort *int64

	dst     string // the original destination, ip:port
	dstHost string
	dstPort int

	kind       connKind
	head       []byte // the peeked first flight, replayed to whoever serves
	scheme     string // "http" on the plain leg, "https" behind the handshake
	sni        string
	alpn       string
	tlsVersion string

	askedName string // the last name asked of the policy
	requests  int

	snap             *vaultSnap
	body             io.Reader // the request being served
	subRes           *subResult
	upstreamVerified bool
}

// handle is the per-connection entry point: recover the destination, ask the
// address question, read what arrived, and do the thing that thing says.
// The recover is last, because a panic anywhere in here must end this
// connection rather than the accept loop, and a connection that ended this
// way is a connection that says so in the record rather than in a crash
// report.
func (s *Server) handle(se *session) {
	c := se.conn
	defer func() {
		if err := recover(); err != nil {
			se.s.log("the session for %s ended in a panic: %v", c.RemoteAddr(), err)
			se.recordError(fmt.Sprintf("the proxy's own handling failed: %v", err))
		}
		_ = c.Close()
	}()
	if err := se.start(); err != nil {
		se.recordError(err.Error())
	}
}

// start is the decision part of the session: destination, address question,
// first flight, name question, dispatch. Every refusal here closes before
// the client has said more than its first bytes, which is how the old
// writer's mark-then-kill became a close: there is no hook left to wait for.
func (se *session) start() error {
	remote, ok := se.conn.RemoteAddr().(*net.TCPAddr)
	if !ok {
		return fmt.Errorf("the connection has no address to attribute to")
	}
	se.client = remote.String()
	se.clientIP = remote.IP.String()
	port := int64(remote.Port)
	se.clientPort = &port

	host, portNo := se.originalDestination()
	se.dstHost, se.dstPort = host, portNo
	se.dst = net.JoinHostPort(host, fmt.Sprint(portNo))

	// The address question, asked of every connection before it says
	// anything else, the way the policy asks it.
	if v := se.s.decide(se.client, "", se.dstHost, se.dstPort); !v.Allowed {
		se.recordRefusedPolicy(v.Why)
		return nil
	}

	peek, err := peekFlight(se.conn)
	if err != nil {
		return fmt.Errorf("reading the first bytes: %w", err)
	}
	if len(peek) == 0 {
		// A connection that says nothing and goes away: the old writer
		// reported it as an error, and the report's reader is built on the
		// shape, so the words are the old writer's.
		se.recordError("client disconnected before any data was received")
		return nil
	}
	se.head = peek
	se.kind = classify(peek)

	switch se.kind {
	case kindTLS:
		se.sni = sniFromClientHello(peek)
		if se.sni != "" {
			if v := se.s.decide(se.client, se.sni, se.dstHost, se.dstPort); !v.Allowed {
				se.recordRefusedPolicy(v.Why)
				return nil
			}
			se.askedName = se.sni
		}
		se.serveTLS()
	case kindHTTP:
		host := hostHeader(peek)
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		if host != "" {
			if v := se.s.decide(se.client, host, se.dstHost, se.dstPort); !v.Allowed {
				se.recordRefusedPolicy(v.Why)
				return nil
			}
			se.askedName = host
		}
		se.servePlain()
	case kindConnect:
		host, targetPort := connectTarget(peek)
		if targetPort == 0 {
			targetPort = se.dstPort
		}
		if host != "" {
			if v := se.s.decide(se.client, host, se.dstHost, se.dstPort); !v.Allowed {
				se.recordRefusedPolicy(v.Why)
				return nil
			}
			se.askedName = host
		}
		se.serveConnect(host, targetPort)
	default:
		// Not a protocol this proxy reads: the bytes move, blind, to the
		// destination they were headed for. Nothing here says more than the
		// address did, so there is nothing to say in a record either.
		se.tunnel()
	}
	return nil
}

// originalDestination is where the connection was meant to go, from the
// kernel when the kernel says so — the redirect's rewrite, kept on the
// accepted socket and recovered where the socket was accepted — and from the
// socket itself otherwise, which is the shape of a test that connects
// without the redirect in place, and of a TPROXY delivery, whose
// destination the kernel put on the socket's own address.
func (se *session) originalDestination() (string, int) {
	if carrier, ok := se.conn.(interface{ OrigDst() (net.IP, int, bool) }); ok {
		if ip, port, ok := carrier.OrigDst(); ok {
			return ip.String(), port
		}
	}
	local, ok := se.conn.LocalAddr().(*net.TCPAddr)
	if !ok {
		return "", 0
	}
	return local.IP.String(), local.Port
}

// serveTLS terminates the guest's session with a leaf for the name it gave,
// and serves HTTP/1.1 on the result. A leaf is minted for the SNI when the
// guest gave one and for the destination's address when it did not: a guest
// that verifies an IP target verifies it against an IP, and a leaf for the
// name it never said would not stand for it.
func (se *session) serveTLS() {
	var cert tls.Certificate
	var err error
	if se.sni != "" {
		cert, err = se.s.ca.MintLeaf(se.sni)
	} else {
		cert, err = se.s.ca.MintIPLeaf(net.ParseIP(se.dstHost))
	}
	if err != nil {
		se.recordError(fmt.Sprintf("signing the leaf: %v", err))
		return
	}
	tc := tls.Server(&preConn{Conn: se.conn, head: se.head}, &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"http/1.1"},
		// The guest stack offers its own curves first, and Go picks the
		// first one it is offered: on the pairs where the two disagree on
		// the point encoding, the handshake dies. X25519 is the one both
		// sides agree on, and it is the only one offered.
		CurvePreferences: []tls.CurveID{tls.X25519},
	})
	if err := tc.Handshake(); err != nil {
		se.handshakeFailed(tc, err)
		return
	}
	state := tc.ConnectionState()
	se.alpn = state.NegotiatedProtocol
	se.tlsVersion = tlsVersionName(state.Version)
	se.snap = se.vaultSnapshot()
	se.firstRequestDeadline()
	se.serve("https", tc)
}

// servePlain serves HTTP/1.1 on the peeked-and-replayed connection.
func (se *session) servePlain() {
	se.snap = se.vaultSnapshot()
	se.firstRequestDeadline()
	se.serve("http", &preConn{Conn: se.conn, head: se.head})
}

// vaultSnapshot freezes the vault for this connection's whole life, or
// nils the field when the consumer has no vault for this client, which is
// the no-substitution session and the shape the daemon's own test bed runs
// in.
func (se *session) vaultSnapshot() *vaultSnap {
	if se.s.cfg.Vault == nil {
		return nil
	}
	vault := se.s.cfg.Vault(se.client)
	if vault == nil {
		return nil
	}
	return vault.Snapshot()
}

// firstRequestDeadline is the old sweep, moved to where the session owns its
// own clock: the first request on the connection is due within the deadline,
// and the deadline's firing is what the session's close reports as
// unfinished. A session the guest never speaks to is a session the guest
// gave up on, and the report says the attempt rather than nothing.
func (se *session) firstRequestDeadline() {
	_ = se.conn.SetReadDeadline(time.Now().Add(se.s.cfg.Unfinished))
}

// firstRequest stops the clock the deadline was waiting.
func (se *session) firstRequest() {
	_ = se.conn.SetReadDeadline(time.Time{})
}

// handshakeFailed is the record for a TLS session that died at the handshake
// or never started one, in the words the old writer gave the same deaths. A
// client that rejected the certificate is one death, and it is the one the
// old writer could only recognise by absence: it sent the alert, and this
// one reads it. A client that hung up is the other, and it is the one the
// old writer's sweep reported.
func (se *session) handshakeFailed(tc *tls.Conn, err error) {
	text := err.Error()
	switch {
	case strings.Contains(text, "remote error: tls:"):
		se.recordRefusedCertificate()
	case err == io.EOF || strings.Contains(text, "EOF") ||
		strings.Contains(text, "connection reset") || err == net.ErrClosed:
		se.recordUnfinished()
	default:
		se.recordError(fmt.Sprintf("the tls handshake failed: %v", err))
	}
}

// kill ends the session now: the refusal is answered by the close, which is
// the only thing the other side receives, and the session's serve loop sees
// the closed connection and goes home.
func (se *session) kill() {
	_ = se.conn.Close()
}

// tunnel moves the bytes to the destination and back, nothing more: the
// connection's first flight is replayed to the upstream, because it is the
// data, and the rest of the session is a pipe. A tunnel that could not reach
// its destination is an error record; one that moves is a session the report
// does not name, because the report is made of requests and this was not
// one.
func (se *session) tunnel() {
	timeout := se.s.cfg.DialTimeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	dialer := &net.Dialer{Timeout: timeout}
	up, err := dialer.Dial("tcp", se.dst)
	if err != nil {
		se.recordError(fmt.Sprintf("reaching the upstream: %v", err))
		return
	}
	defer up.Close()
	if len(se.head) > 0 {
		if _, err := up.Write(se.head); err != nil {
			se.recordError(fmt.Sprintf("replaying the first flight: %v", err))
			return
		}
	}
	toUp := make(chan struct{})
	go func() {
		defer close(toUp)
		_, _ = io.Copy(up, se.conn)
		if c, ok := up.(interface{ CloseWrite() error }); ok {
			_ = c.CloseWrite()
		}
	}()
	_, _ = io.Copy(se.conn, up)
	_ = se.conn.Close()
	<-toUp
}

// peekFlight reads the connection's first flight, up to peekCap, without
// deciding it away: a TLS decision waits for the record's end, a plain one
// for the head's, because the name question asks about the head. Everything
// read is kept, the whole buffer and not a cut of it, because the bytes past
// the decision point are the start of a body the client has already sent,
// and whoever wins the connection reads them back rather than waiting for
// them to arrive.
func peekFlight(c io.Reader) ([]byte, error) {
	buf := make([]byte, 0, peekCap)
	chunk := make([]byte, peekCap)
	for len(buf) < peekCap {
		n, err := c.Read(chunk)
		if n > 0 {
			buf = append(buf, chunk[:n]...)
		}
		if decisionDone(buf) {
			break
		}
		if err != nil {
			if err == io.EOF {
				break
			}
			if n == 0 {
				return buf, err
			}
			break
		}
	}
	return buf, nil
}

// decisionDone says the buffer holds as much as the decision needs: the
// whole TLS record when the flight is one, the whole head when it is a
// request, and one line when it is neither, which is the least that
// classifies it.
func decisionDone(buf []byte) bool {
	if len(buf) == 0 {
		return false
	}
	if len(buf) >= 3 && buf[0] == 0x16 {
		if len(buf) < 5 {
			return false
		}
		want := 5 + int(buf[3])<<8 | int(buf[4])
		return len(buf) >= want
	}
	if _, ok := headEnd(buf); ok {
		return true
	}
	return indexOfCRLFCut(buf) >= 0
}

// tlsVersionName is the version the record names it, in the shape the old
// writer named it.
func tlsVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS13:
		return "TLSv1.3"
	case tls.VersionTLS12:
		return "TLSv1.2"
	case tls.VersionTLS11:
		return "TLSv1.1"
	case tls.VersionTLS10:
		return "TLSv1"
	}
	return fmt.Sprintf("tls-%#x", v)
}

// record helpers: one shape per outcome, the fields the shape carries, and
// the client on every one, because the client is what every other fact in
// the record is about.

func (se *session) baseRecord(outcome Outcome) Record {
	return Record{
		At:               nowSeconds(),
		Outcome:          outcome,
		ClientIP:         se.clientIP,
		ClientPort:       se.clientPort,
		UpstreamVerified: se.upstreamVerified,
	}
}

func (se *session) recordRefusedPolicy(why string) {
	rec := se.baseRecord(OutcomeRefusedPolicy)
	rec.SNI = se.sni
	rec.Server = se.dst
	rec.Why = why
	se.s.record(rec)
}

func (se *session) recordRefusedCertificate() {
	rec := se.baseRecord(OutcomeRefusedCertificate)
	rec.SNI = se.sni
	se.s.record(rec)
}

func (se *session) recordError(text string) {
	rec := se.baseRecord(OutcomeError)
	rec.SNI = se.sni
	rec.Error = text
	se.s.record(rec)
}

func (se *session) recordUnfinished() {
	rec := se.baseRecord(OutcomeTLSUnfinished)
	rec.SNI = se.sni
	rec.Why = se.s.cfg.UnfinishedWhy
	se.s.record(rec)
}

// nowSeconds is the record's time, in the shape the reader expects: unix
// seconds, float, with the nanoseconds the old writer's clock kept.
func nowSeconds() float64 {
	return float64(time.Now().UnixNano()) / 1e9
}
