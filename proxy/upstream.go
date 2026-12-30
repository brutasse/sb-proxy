package proxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"
	"unicode"
)

// dialUpstream opens the leg to the real destination for one request: a
// plain dial where the session stood in the clear, a TLS dial where it
// stood behind a handshake, verified against the upstream trust by the
// contract, and unverified only where the consumer skipped the check —
// which the record states as upstream_verified: false.
// The server name is what the client said it meant: its SNI, which is also
// the name the leaf was minted for, and a client that verified the leaf
// against that name is a client that will accept the upstream being asked
// for the same one. The client certificate, when the vault holds one for
// the name the leg asks, stands with it: the pair is a fact of the
// transport, and the record names it where it names the rest.
func (se *session) dialUpstream(target string) (net.Conn, string, error) {
	timeout := se.s.cfg.DialTimeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	if se.scheme == "https" {
		cfg := &tls.Config{MinVersion: tls.VersionTLS12}
		if se.s.cfg.InsecureSkipVerify {
			// The cost of skipping is stated in the record as
			// upstream_verified: false, which is the record saying which
			// of the session's two connections it looked at.
			cfg.InsecureSkipVerify = true
		} else {
			cfg.RootCAs = se.s.cfg.Roots
		}
		if se.sni != "" {
			cfg.ServerName = se.sni
		}
		// The client certificate, when the vault holds one for the name the
		// leg asks: the credential is scoped by the name, the way the
		// consumer's rules were, and the name is the SNI — or the
		// destination, where the client sent none.
		name := se.sni
		if name == "" {
			name = se.dstHost
		}
		certName := ""
		if name != "" {
			if n, cert, ok := se.snap.certFor(name); ok {
				cfg.Certificates = []tls.Certificate{cert}
				certName = n
			}
		}
		dialer := &net.Dialer{Timeout: timeout}
		conn, err := tls.DialWithDialer(dialer, "tcp", target, cfg)
		if err != nil {
			return nil, "", err
		}
		se.upstreamVerified = !se.s.cfg.InsecureSkipVerify
		return conn, certName, nil
	}
	dialer := &net.Dialer{Timeout: timeout}
	conn, err := dialer.DialContext(context.Background(), "tcp", target)
	if err != nil {
		return nil, "", err
	}
	return conn, "", nil
}

// upstreamResponse is a response the upstream sent, held apart from the
// connection that carried it until the record is written.
type upstreamResponse struct {
	Status   int
	Reason   string
	Header   httpHeader
	Body     io.ReadCloser
	Declared int64
	Chunked  bool
}

type httpHeader map[string][]string

// readUpstreamResponse reads one response from the upstream leg. What it
// does not do is guess: a response with no framing the reader knows is
// refused, because a guess about the body's end is a guess about when the
// record may be written.
func readUpstreamResponse(r *bufio.Reader) (*upstreamResponse, error) {
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return nil, fmt.Errorf("reading the status line: %w", err)
		}
		line = strings.TrimRight(line, "\r\n")
		fields := strings.Fields(line)
		if len(fields) < 2 || !strings.HasPrefix(fields[0], "HTTP/") {
			return nil, fmt.Errorf("the upstream's first line is not a status line: %q", line)
		}
		status, err := strconv.Atoi(fields[1])
		if err != nil || status < 100 || status > 999 {
			return nil, fmt.Errorf("the upstream's status line says %q, which is not a status", fields[1])
		}
		// Informational responses are not the response: the request is not
		// done until a final status arrives, and the body, when it comes,
		// comes with it.
		if status < 200 {
			if status == 101 {
				// The upstream switched protocols out from under the request.
				// This proxy speaks one protocol; the session ends here.
				return nil, fmt.Errorf("the upstream answered with protocol %q, which this proxy does not carry", strings.Join(fields[2:], " "))
			}
			continue
		}
		resp := &upstreamResponse{Status: status}
		if len(fields) > 2 {
			resp.Reason = strings.Join(fields[2:], " ")
		}
		resp.Header = make(httpHeader)
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return nil, fmt.Errorf("reading the response headers: %w", err)
			}
			line = strings.TrimRight(line, "\r\n")
			if line == "" {
				break
			}
			name, value, ok := strings.Cut(line, ":")
			if !ok {
				return nil, fmt.Errorf("a response header has no value: %q", line)
			}
			resp.Header.add(canonicalName(name), strings.TrimLeft(value, " "))
		}
		resp.Body, err = newResponseBody(r, resp)
		if err != nil {
			return nil, err
		}
		return resp, nil
	}
}

func (h httpHeader) add(name, value string) {
	h[name] = append(h[name], value)
}

// canonicalName is the case Go's own server would give a header name, which
// is the case the client will see on the way back.
func canonicalName(name string) string {
	upper := true
	out := []rune{}
	for _, c := range strings.TrimSpace(name) {
		if c == '-' {
			upper = true
			out = append(out, c)
			continue
		}
		if upper {
			out = append(out, unicode.ToUpper(c))
			upper = false
		} else {
			out = append(out, c)
		}
	}
	return string(out)
}

// newResponseBody frames the body the way the response says it is framed:
// by a declared length, by chunks, or by the end of the connection. A
// response that declares a body it will not carry (a 204, a 304, the answer
// to a HEAD) has none, whatever its headers say.
func newResponseBody(r *bufio.Reader, resp *upstreamResponse) (io.ReadCloser, error) {
	if resp.Status == 204 || resp.Status == 304 {
		resp.Declared = 0
		return io.NopCloser(strings.NewReader("")), nil
	}
	if values := resp.Header["Transfer-Encoding"]; len(values) > 0 {
		if strings.EqualFold(values[len(values)-1], "chunked") {
			resp.Chunked = true
			return io.NopCloser(&chunkedReader{r: r}), nil
		}
		return nil, fmt.Errorf("the upstream framed its body as %q, which this proxy does not carry", values[0])
	}
	if values := resp.Header["Content-Length"]; len(values) > 0 {
		declared, err := strconv.ParseInt(strings.TrimSpace(values[len(values)-1]), 10, 64)
		if err != nil || declared < 0 {
			return nil, fmt.Errorf("the upstream declared a body of %q bytes, which is not a count", values[0])
		}
		resp.Declared = declared
		if declared == 0 {
			return io.NopCloser(strings.NewReader("")), nil
		}
		return io.NopCloser(io.LimitReader(r, declared)), nil
	}
	// Neither framing: the body ends where the connection does.
	resp.Declared = 0
	return io.NopCloser(r), nil
}

// chunkedReader reads a chunked body, one size line and one chunk at a time,
// and ends on the zero chunk with the trailer's line consumed or not: the
// connection that follows is the proxy's to close, and trailers carry no
// body the record cares about.
type chunkedReader struct {
	r         *bufio.Reader
	remaining int64
	done      bool
	err       error
}

func (c *chunkedReader) Read(p []byte) (int, error) {
	if c.done {
		return 0, io.EOF
	}
	if c.err != nil {
		return 0, c.err
	}
	if c.remaining <= 0 {
		line, err := c.r.ReadString('\n')
		if err != nil {
			c.done = true
			c.err = fmt.Errorf("reading the chunk size: %w", err)
			return 0, c.err
		}
		line = strings.TrimRight(line, "\r\n")
		if i := strings.IndexByte(line, ';'); i >= 0 {
			line = line[:i]
		}
		size, err := parseChunkSize(line)
		if err != nil {
			c.done = true
			c.err = err
			return 0, err
		}
		if size == 0 {
			c.done = true
			return 0, io.EOF
		}
		c.remaining = size
	}
	n, err := c.r.Read(p[:min(len(p), int(c.remaining))])
	c.remaining -= int64(n)
	if c.remaining == 0 {
		// The chunk's closing CRLF is part of the framing, not the body.
		if _, werr := c.r.ReadString('\n'); werr != nil {
			c.done = true
			c.err = fmt.Errorf("the chunk ended without its closing line: %w", werr)
			return n, c.err
		}
	}
	if err == io.EOF && n == 0 {
		c.done = true
		c.err = io.ErrUnexpectedEOF
		return 0, c.err
	}
	return n, nil
}

func parseChunkSize(line string) (int64, error) {
	line = strings.TrimSpace(line)
	if line == "" {
		return 0, fmt.Errorf("the chunk size line is empty")
	}
	size := int64(0)
	for _, c := range line {
		v := 0
		switch {
		case c >= '0' && c <= '9':
			v = int(c - '0')
		case c >= 'a' && c <= 'f':
			v = int(c-'a') + 10
		case c >= 'A' && c <= 'F':
			v = int(c-'A') + 10
		default:
			return 0, fmt.Errorf("the chunk size %q is not a count", line)
		}
		size = size*16 + int64(v)
	}
	return size, nil
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
