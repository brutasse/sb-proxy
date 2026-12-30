package proxy

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"hash"
	"io"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
)

// requestName is the destination a request names for itself, the way the
// verdict reads it: the host of an absolute-URI request, the Host header of
// an origin-form one, and the port stripped from either, because a name with
// a port in it is a name no host rule can match. Empty when the request
// names nothing, which is the honest state of an HTTP/1.0 request to a
// destination the policy already answered for.
func requestName(r *http.Request) string {
	host := r.Host
	if r.URL.IsAbs() {
		host = r.URL.Host
	}
	if host == "" {
		return ""
	}
	if h, _, err := net.SplitHostPort(host); err == nil {
		return h
	}
	return host
}

// requestTarget is the host:port the request goes to on the upstream leg:
// what it names for itself when it names an absolute URI, the destination
// the session stands in front of otherwise. A name without a port takes
// the port the scheme gives it, which is the port a client that speaks the
// scheme's default put there — and, for the traffic the kernel redirects,
// the port the kernel put there.
func (se *session) requestTarget(r *http.Request) string {
	if r.URL.IsAbs() && r.URL.Host != "" {
		port := r.URL.Port()
		if port == "" {
			if d := schemeDefaultPort(r.URL.Scheme); d > 0 {
				port = strconv.Itoa(d)
			}
		}
		if port != "" {
			return net.JoinHostPort(r.URL.Hostname(), port)
		}
	}
	return se.dst
}

// serve runs the HTTP/1.1 session on one leg — the plain leg over the
// peeked-and-replayed conn, the MITM leg over the handshake's — until the
// guest lets go, and records the session that never said anything.
func (se *session) serve(scheme string, inner net.Conn) {
	se.scheme = scheme
	sc := &sessionConn{Conn: inner, done: make(chan struct{})}
	l := &onceListener{conn: sc, done: sc.done}
	srv := &http.Server{
		Handler:           se.requestHandler(),
		ReadHeaderTimeout: 30 * time.Second,
	}
	_ = srv.Serve(l)
	_ = inner.Close()
	if se.requests == 0 {
		se.recordUnfinished()
	}
}

// requestHandler answers one request on the session: the name question, when
// the request names something new, the substitution, the forward to the
// upstream, and the record that stands at the response's completion.
func (se *session) requestHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// The first request is the thing the unfinished deadline was
		// waiting for: the clock stops where it was waiting.
		se.firstRequest()
		se.body = r.Body
		se.subRes = newSubResult()
		name := requestName(r)
		if name != "" && name != se.askedName {
			se.askedName = name
			if v := se.s.decide(se.client, name, se.dstHost, se.dstPort); !v.Allowed {
				se.recordRefusedPolicy(v.Why)
				se.kill()
				return
			}
		}
		se.requests++
		se.forward(w, r)
	})
}

// forward moves one request to the upstream and writes the record the
// response stands behind. A refusal of the upstream is an error record and a
// close, in the addon's words: the close is the answer, and a synthesized
// 502 would be this proxy speaking where it has no policy to speak from.
func (se *session) forward(w http.ResponseWriter, r *http.Request) {
	name := requestName(r)
	se.injectHeaders(r.Header, name, se.subRes)
	hasBody := r.ContentLength > 0 || r.ContentLength < 0
	chunked := hasBody && r.ContentLength < 0
	var body io.Reader
	if br := se.newBodyReader(name); br != nil {
		body = br
		// The substitution may have changed the body's length, and a
		// declared length that moved is a framing the origin would read
		// wrong: chunked is the only framing that does not promise one.
		if len(br.active) > 0 {
			chunked = true
		}
	} else if hasBody {
		body = &rawBodyReader{src: r.Body, h: sha256.New(), cap: se.s.cfg.HashCap}
	}

	target := se.requestTarget(r)
	up, certName, err := se.dialUpstream(target)
	if err != nil {
		se.failForward(fmt.Errorf("reaching the upstream: %w", err))
		return
	}
	defer up.Close()

	if err := se.writeUpstreamRequest(up, r, body, chunked, hasBody); err != nil {
		se.failForward(err)
		return
	}

	resp, err := readUpstreamResponse(bufio.NewReaderSize(up, 32<<10))
	if err != nil {
		se.failForward(fmt.Errorf("reading the upstream's answer: %w", err))
		return
	}
	defer resp.Body.Close()

	copied, _ := se.writeClientResponse(w, r, resp)
	se.recordIntercepted(r, up, resp, body, copied, certName)
}

// writeUpstreamRequest writes the request to the upstream as it arrived,
// save for the substitution and the body's framing when the substitution
// could have changed its length.
func (se *session) writeUpstreamRequest(up net.Conn, r *http.Request, body io.Reader, chunked, hasBody bool) error {
	w := bufio.NewWriterSize(up, 32<<10)
	// The request line: the target the guest sent, in the form the guest
	// sent it — the old writer's origins received what the sandbox sent,
	// and an origin that tells the absolute form from the path apart is
	// one a rewrite would break, so the absolute URI stands.
	target := r.URL.RequestURI()
	if r.URL.IsAbs() {
		target = r.URL.Scheme + "://" + r.URL.Host + target
	}
	if target == "" {
		target = "/"
	}
	fmt.Fprintf(w, "%s %s HTTP/1.1\r\n", r.Method, target)

	host := r.Host
	if host == "" {
		host = se.dst
	}
	fmt.Fprintf(w, "Host: %s\r\n", host)
	for name, values := range r.Header {
		if name == "Content-Length" || name == "Transfer-Encoding" {
			// Re-armed below when there is a body: the body's framing is
			// the proxy's to state, because it may have re-armed it.
			continue
		}
		for _, value := range values {
			fmt.Fprintf(w, "%s: %s\r\n", name, value)
		}
	}
	if hasBody {
		if chunked {
			w.WriteString("Transfer-Encoding: chunked\r\n")
		} else if r.ContentLength > 0 {
			fmt.Fprintf(w, "Content-Length: %d\r\n", r.ContentLength)
		}
	}
	w.WriteString("\r\n")
	if err := w.Flush(); err != nil {
		return fmt.Errorf("writing the request head: %w", err)
	}
	if !hasBody {
		return nil
	}
	if chunked {
		cw := &chunkedWriter{w: w, src: body, buf: make([]byte, 32<<10)}
		if err := cw.run(); err != nil {
			return fmt.Errorf("sending the body: %w", err)
		}
		return nil
	}
	if _, err := io.Copy(w, body); err != nil {
		return fmt.Errorf("sending the body: %w", err)
	}
	return w.Flush()
}

// writeClientResponse moves the upstream's response to the guest. Hop-by-hop
// headers come off the way in and stay off the way back: they described the
// leg that carried them, and the guest's leg is a different leg. An alt-svc
// header is dropped by contract, because the advertised alternative is a
// destination nothing is watching. The count is the bytes that actually
// moved to the guest, which is what the record's floor is measured against.
func (se *session) writeClientResponse(w http.ResponseWriter, r *http.Request, resp *upstreamResponse) (int64, error) {
	out := http.Header{}
	closeConn := false
	for name, values := range resp.Header {
		switch name {
		case "Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization", "TE", "Transfer-Encoding", "Upgrade":
			continue
		}
		if se.s.cfg.DropAltSvc && name == "Alt-Svc" {
			continue
		}
		out[name] = values
	}
	for _, value := range resp.Header["Connection"] {
		if strings.EqualFold(value, "close") {
			closeConn = true
		}
	}
	for name, values := range out {
		for _, value := range values {
			w.Header().Add(name, value)
		}
	}
	if closeConn {
		w.Header().Set("Connection", "close")
	}
	w.WriteHeader(resp.Status)
	if r.Method == "HEAD" {
		return 0, nil
	}
	return io.Copy(w, resp.Body)
}

// failForward records the request that could not be moved and ends the
// session: the client's connection is the only thing left to answer with,
// and the answer is its absence.
func (se *session) failForward(err error) {
	se.recordError(err.Error())
	se.kill()
}

// recordURL is the URL as asked, in the shape the old writer's pretty_url
// gives it: the absolute URI the guest sent when it sent one, and otherwise
// the leg's scheme with the name the request stood in front of — the Host
// header, or the destination when the request named none — the port kept
// when it is not the scheme's default, and the path with its query.
func (se *session) recordURL(r *http.Request) string {
	if r.URL.IsAbs() {
		return r.URL.String()
	}
	host, port := r.Host, 0
	if host == "" {
		host, port = se.dstHost, se.dstPort
	}
	if h, p, err := net.SplitHostPort(host); err == nil {
		host, port = h, portNumber(p)
	}
	authority := host
	if port != 0 && schemeDefaultPort(se.scheme) != port {
		authority = host + ":" + strconv.Itoa(port)
	}
	return se.scheme + "://" + authority + r.URL.RequestURI()
}

func portNumber(text string) int {
	n, err := strconv.Atoi(text)
	if err != nil {
		return 0
	}
	return n
}

func schemeDefaultPort(scheme string) int {
	switch scheme {
	case "http":
		return 80
	case "https":
		return 443
	}
	return 0
}

// recordIntercepted is the record for a request that went out and an answer
// that came back, written at the answer's completion — for a stream, at the
// stream's end, the way the stream's record arrived under the old writer.
// certName is the client certificate the upstream leg stood behind, when
// the vault held one for the host it asked, and it stands in the record's
// injected list with the placeholders the request carried.
func (se *session) recordIntercepted(r *http.Request, up net.Conn, resp *upstreamResponse, body io.Reader, copied int64, certName string) {
	maskedURL, maskedParams := MaskedURL(se.recordURL(r))

	var reqBody *Body
	if reader, ok := body.(bodyFactsProvider); ok {
		declared := int64(-1)
		if r.ContentLength > 0 {
			declared = r.ContentLength
		}
		total, hashed, sha, truncated := reader.facts(declared).finish()
		if total != nil {
			reqBody = &Body{
				Bytes: total, Hashed: &hashed, SHA256: sha, Truncated: truncated,
				Type: strPtrOrNil(headerValueOf(r.Header, "Content-Type")),
			}
		}
	}

	var respBytes *int64
	respTruncated := false
	if r.Method != "HEAD" {
		// The response's size is what the response declared, what it
		// carried when it declared nothing, and the floor is the declared
		// size itself when nothing of it was read, which is what
		// truncated says: sent, and not read.
		if resp.Declared > 0 {
			respBytes = &resp.Declared
			respTruncated = copied == 0
		} else if copied > 0 {
			v := copied
			respBytes = &v
		}
	}
	respType := headerValueOf(resp.Header, "Content-Type")

	injected := se.subRes.names(se.subRes.injected)
	if certName != "" {
		injected = append(injected, certName)
		sort.Strings(injected)
	}

	se.s.record(Record{
		At:                nowSeconds(),
		Outcome:           OutcomeIntercepted,
		ClientIP:          se.clientIP,
		ClientPort:        se.clientPort,
		Server:            up.RemoteAddr().String(),
		SNI:               se.sni,
		ALPN:              se.alpn,
		TLSVersion:        se.tlsVersion,
		Method:            r.Method,
		URL:               maskedURL,
		Status:            int64Ptr(int64(resp.Status)),
		RequestBody:       reqBody,
		ResponseBytes:     respBytes,
		ResponseTruncated: respTruncated,
		ResponseType:      strPtrOrNil(respType),
		CredentialHeaders: CredentialHeaderNames(r.Header),
		MaskedParams:      maskedParams,
		SentHeaders:       SentHeaders(r.Header, r.Host),
		Injected:          injected,
		PassThrough:       se.subRes.names(se.subRes.passed),
		UpstreamVerified:  se.upstreamVerified,
	})
}

// bodyFactsProvider is a request body that can say what it carried: how
// much was read, how much the hash covers, and the hash itself.
type bodyFactsProvider interface {
	facts(declared int64) bodyFacts
}

// bodyFacts is the record's answer to "what did the body carry", ready to
// shape: the size as the client sent it, the count the hash covers, and
// whether more was sent than was hashed.
type bodyFacts struct {
	declared int64 // the declared content-length, or a non-positive value when there was none
	read     int64
	hashed   int64
	sha      string
}

func (f bodyFacts) finish() (total *int64, hashed int64, sha *string, truncated *bool) {
	var totalValue int64
	if f.declared > 0 {
		totalValue = f.declared
	} else if f.read > 0 {
		totalValue = f.read
	} else {
		return nil, 0, nil, nil
	}
	// The old writer set truncated for every body it hashed — false as well as
	// true — and the reader's eyes are set to the shape, so the false stands.
	truncatedValue := f.hashed < totalValue
	truncated = &truncatedValue
	if f.hashed > 0 {
		v := f.hashed
		sha = &f.sha
		hashed = v
	}
	return &totalValue, hashed, sha, truncated
}

func (r *bodyReader) facts(declared int64) bodyFacts {
	return bodyFacts{declared: declared, read: r.total, hashed: r.hashed, sha: r.hash()}
}

// rawBodyReader is a body with nothing to look for in it: counted and
// hashed on the way through, no more.
type rawBodyReader struct {
	src    io.Reader
	h      hash.Hash
	cap    int
	hashed int64
	total  int64
}

func (r *rawBodyReader) Read(p []byte) (int, error) {
	n, err := r.src.Read(p)
	r.total += int64(n)
	if r.hashed < int64(r.cap) {
		take := p[:n]
		if want := int64(r.cap) - r.hashed; int64(len(take)) > want {
			take = take[:want]
		}
		_, _ = r.h.Write(take)
		r.hashed += int64(len(take))
	}
	return n, err
}

func (r *rawBodyReader) facts(declared int64) bodyFacts {
	return bodyFacts{declared: declared, read: r.total, hashed: r.hashed, sha: hex.EncodeToString(r.h.Sum(nil))}
}

func headerValueOf(h map[string][]string, name string) string {
	if values, ok := h[name]; ok && len(values) > 0 {
		return values[0]
	}
	return ""
}

func int64Ptr(v int64) *int64 { return &v }

func strPtrOrNil(text string) *string {
	if text == "" {
		return nil
	}
	return &text
}
