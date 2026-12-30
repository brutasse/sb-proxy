package proxy

import (
	"crypto/x509"
	"errors"
	"fmt"
	"log"
	"net"
	"sync"
	"time"
)

// Mode is how the kernel hands connections to this listener, and with it,
// where the listener reads its destination from.
type Mode int

const (
	// Redirect: the kernel rewrites the destination to this listener —
	// nftables' `redirect to` — and the original destination is read back
	// off the accepted socket.
	Redirect Mode = iota
	// TProxy: the kernel delivers with the original destination preserved
	// on the socket's local address, for the consumer that binds the
	// listener somewhere the traffic's destination is not.
	TProxy
)

// Config is what the consumer tells the proxy, and what the proxy is when
// it is not told. The defaults are the lengths the records have always
// waited and the sizes they have always hashed, so a consumer that sets
// nothing gets the records it already reads.
type Config struct {
	Mode   Mode
	Listen string

	// Decide is the policy's answer to the proxy's questions, asked before
	// a connection is let to speak. A nil Decide answers every question
	// open, which is the shape the library's own tests run in and the shape
	// a consumer without a policy asks for: a proxy that guesses open on its
	// own is one its consumer did not mean to.
	Decide Decide
	// Record is where the records go. A nil Record records nothing, which
	// is the shape a test that only wants the traffic moved asks for.
	Record RecordFunc
	// CA is the authority the proxy signs with: loaded from the directory
	// a previous build wrote, or generated into one that is not there yet.
	CA *CA
	// Vault gives a client its credentials, or nils them when the client
	// has none. The client address is the only attribution the proxy
	// carries, so the vault it varies over is the only one it can run: a
	// vault that varies by anything the proxy cannot see is not a vault
	// this proxy can hold rotation-consistent.
	Vault func(client string) *Vault

	// InsecureSkipVerify takes the upstream leg's certificate check off,
	// the way tls.Config takes it off: the leg still stands behind a
	// handshake, and the record states the cost as
	// upstream_verified: false, which is the record saying which of the
	// session's two connections it looked at.
	InsecureSkipVerify bool
	// Roots is the upstream trust when the check stands, the system pool
	// when it is nil.
	Roots *x509.CertPool
	// DropAltSvc takes the alt-svc header off the responses it moves,
	// because the advertised alternative is a destination nothing is
	// watching.
	DropAltSvc bool

	// HashCap is how much of a body the record's hash covers. Zero takes
	// the default.
	HashCap int
	// Unfinished is how long a session waits for its first request before
	// the report calls it unfinished. Zero takes the default.
	Unfinished time.Duration
	// UnfinishedWhy is the record's word for it, the consumer's when the
	// consumer has one, the default's when it does not.
	UnfinishedWhy string
	// DialTimeout bounds the dial to the real destination. Zero takes the
	// default, which is long enough not to mistime a slow but allowed dial
	// and short enough that a dead destination does not hold a sandbox
	// forever.
	DialTimeout time.Duration
}

func (cfg *Config) fillDefaults() error {
	if cfg.Listen == "" {
		return errors.New("the listener has no address to bind")
	}
	if cfg.CA == nil {
		return errors.New("the proxy has no authority to sign with")
	}
	if cfg.HashCap <= 0 {
		cfg.HashCap = 4096
	}
	if cfg.Unfinished <= 0 {
		cfg.Unfinished = 5 * time.Second
	}
	if cfg.UnfinishedWhy == "" {
		cfg.UnfinishedWhy = fmt.Sprintf("the TLS handshake completed as far as the proxy and no request had arrived within %d "+
			"seconds; a client that rejected the certificate the proxy signed behaves this way, and so does one that hung up",
			int(cfg.Unfinished.Seconds()))
	}
	if cfg.DialTimeout <= 0 {
		cfg.DialTimeout = 30 * time.Second
	}
	return nil
}

// Server is the proxy in one process: the listener, the accept loop, and
// the sessions being served. It does not know what its consumer is for, and
// it does not outlive being told to stop.
type Server struct {
	cfg    Config
	ca     *CA
	listen net.Listener

	mu       sync.Mutex
	sessions map[*session]struct{}
	closed   bool
}

// New checks the config and returns the proxy, not yet listening.
func New(cfg Config) (*Server, error) {
	if err := cfg.fillDefaults(); err != nil {
		return nil, err
	}
	return &Server{cfg: cfg, ca: cfg.CA, sessions: map[*session]struct{}{}}, nil
}

// Start binds the listener and takes the connections it is handed. The
// listener's place in the kernel is the consumer's: the redirect or the
// TPROXY rule that hands its traffic over exists before Start is called and
// is taken away after Close returns, because a redirect with nothing
// listening on it is a refused pool, and a pool that is refused is a pool
// that is not working.
func (s *Server) Start() error {
	listen, err := s.listener()
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.listen = listen
	s.mu.Unlock()
	go s.accept(listen)
	return nil
}

func (s *Server) listener() (net.Listener, error) {
	return tcpListener(s.cfg.Listen, s.cfg.Mode == TProxy)
}

// Addr is the listener's address, which is where the consumer's redirect
// points when the mode is Redirect.
func (s *Server) Addr() net.Addr {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.listen == nil {
		return nil
	}
	return s.listen.Addr()
}

func (s *Server) accept(listen net.Listener) {
	// The listener is the parameter, not the field: Close may clear the
	// field while this loop is in Accept, and the parameter is the one
	// Start published before this goroutine was born.
	for {
		c, err := listen.Accept()
		if err != nil {
			return
		}
		se := &session{s: s, conn: c}
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			_ = c.Close()
			return
		}
		s.sessions[se] = struct{}{}
		s.mu.Unlock()
		go s.runSession(se)
	}
}

func (s *Server) runSession(se *session) {
	defer func() {
		s.mu.Lock()
		delete(s.sessions, se)
		s.mu.Unlock()
	}()
	s.handle(se)
}

// Close stops the listener and ends the sessions it is serving: the
// connections close, the serving loops see the close and go home, and Close
// returns when nothing is left, or when the wait has gone long enough that
// the sessions are the consumer's problem to notice. A consumer that takes
// its redirect away after Close returns is a consumer whose pool has nothing
// pointing at a dead listener, which is the order the redirect was made for.
func (s *Server) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	listen := s.listen
	s.listen = nil
	s.mu.Unlock()
	if listen != nil {
		if err := listen.Close(); err != nil {
			return err
		}
	}
	deadline := time.After(3 * time.Second)
	tick := time.NewTicker(20 * time.Millisecond)
	defer tick.Stop()
	for {
		s.mu.Lock()
		left := len(s.sessions)
		if left == 0 {
			s.mu.Unlock()
			return nil
		}
		for se := range s.sessions {
			_ = se.conn.Close()
		}
		s.mu.Unlock()
		select {
		case <-deadline:
			return nil
		case <-tick.C:
		}
	}
}

// decide is the proxy's question, the way the policy hears it. A nil Decide
// is the no-policy shape: every question answered open, and the open answer
// is the consumer's, because the consumer is the one that said no policy.
func (s *Server) decide(client, name, address string, port int) Verdict {
	if s.cfg.Decide == nil {
		return Verdict{Allowed: true}
	}
	return s.cfg.Decide(Dep{Client: client, Name: name, Address: address, Port: port})
}

// record is the record's way out: to the consumer's sink when the consumer
// wants one, nowhere when it does not.
func (s *Server) record(rec Record) {
	if s.cfg.Record != nil {
		s.cfg.Record(rec)
	}
}

// log is the last word the proxy gets to have: a panic in a session, which
// is the proxy's own failure and not the guest's, and which the record
// beside it explains in the guest's terms.
func (s *Server) log(format string, args ...any) {
	log.Printf("sb-proxy: "+format, args...)
}
