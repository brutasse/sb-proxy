package proxy

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

// recordingSink is the test's record sink, with a wait that does not race
// the session goroutines: the record arrives when the fact settles, and the
// test waits for the fact rather than for a sleep that might be too short.
type recordingSink struct {
	mu  sync.Mutex
	out []Record
}

func (s *recordingSink) add(rec Record) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.out = append(s.out, rec)
}

func (s *recordingSink) waitFor(t *testing.T, outcome Outcome) Record {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		s.mu.Lock()
		for _, rec := range s.out {
			if rec.Outcome == outcome {
				defer s.mu.Unlock()
				return rec
			}
		}
		s.mu.Unlock()
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("no %v record arrived; the records are:\n%s", outcome, s.dump())
	return Record{}
}

func (s *recordingSink) count(outcome Outcome) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, rec := range s.out {
		if rec.Outcome == outcome {
			n++
		}
	}
	return n
}

func (s *recordingSink) dump() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var b strings.Builder
	for _, rec := range s.out {
		b.WriteString(rec.Line() + "\n")
	}
	return b.String()
}

type testProxy struct {
	srv      *Server
	sink     *recordingSink
	upstream *httptest.Server
	ca       *CA
}

// bootProxy stands a proxy on 127.0.0.1:0 with a fresh CA, a recording
// sink, and an upstream to forward to. Without the kernel's redirect in
// place, the destination a direct connection recovers is the listener's
// own address, which is the shape a plain absolute-URI request and a
// CONNECT are built on, and the shape the TLS tests' refusals and
// unfinished handshakes are built on, because none of them needs an
// upstream at all.
func bootProxy(t *testing.T, decide Decide, vault func(client string) *Vault) *testProxy {
	t.Helper()
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "text/plain")
		fmt.Fprintf(w, "upstream %s", r.URL.Path)
	}))
	t.Cleanup(upstream.Close)
	ca, err := CAEnsure(t.TempDir(), CAParams{CommonName: "test CA", Organization: "test"})
	if err != nil {
		t.Fatal(err)
	}
	sink := &recordingSink{}
	srv, err := New(Config{
		Mode:   Redirect,
		Listen: "127.0.0.1:0",
		Decide: decide,
		Record: sink.add,
		CA:     ca,
		Vault:  vault,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	return &testProxy{srv: srv, sink: sink, upstream: upstream, ca: ca}
}

func (p *testProxy) addr() string {
	return p.srv.Addr().String()
}

func (p *testProxy) client() *http.Client {
	u, _ := url.Parse("http://" + p.addr())
	return &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(u)}}
}

func (p *testProxy) upstreamURL() string {
	return strings.TrimPrefix(p.upstream.URL, "http://")
}

// TestAnAbsoluteURIGoesToTheOriginAsSent pins the request line the origin
// receives when the guest names an absolute URI: what the sandbox sent is
// what the origin receives, so the absolute form stands, and the origin
// that tells the two forms apart reads the one the guest chose.
func TestAnAbsoluteURIGoesToTheOriginAsSent(t *testing.T) {
	line := make(chan string, 1)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		var head []byte
		buf := make([]byte, 1)
		for {
			n, err := c.Read(buf)
			if n == 0 || err != nil {
				break
			}
			head = append(head, buf[0])
			if len(head) >= 2 && head[len(head)-2] == '\r' && head[len(head)-1] == '\n' {
				break
			}
		}
		line <- string(head)
		_, _ = c.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"))
		_ = c.Close()
	}()
	ca, err := CAEnsure(t.TempDir(), CAParams{CommonName: "test CA", Organization: "test"})
	if err != nil {
		t.Fatal(err)
	}
	sink := &recordingSink{}
	srv, err := New(Config{Mode: Redirect, Listen: "127.0.0.1:0", Record: sink.add, CA: ca})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	upstreamHost := ln.Addr().String()
	proxyURL, _ := url.Parse("http://" + srv.Addr().String())
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}, Timeout: 5 * time.Second}
	resp, err := client.Get("http://" + upstreamHost + "/abs")
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != 200 {
		t.Fatalf("the answer through the proxy is %d", resp.StatusCode)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()

	select {
	case got := <-line:
		want := "GET http://" + upstreamHost + "/abs HTTP/1.1"
		if !strings.HasPrefix(got, want) {
			t.Errorf("the origin received %q; the guest asked in absolute form, so the absolute form stands", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the origin never saw the request line")
	}
}

// tlsUpstream stands a TLS upstream signed by its own authority and returns
// where it stands and the authority's certificate, which a verifying leg
// takes in its Roots.
func tlsUpstream(t *testing.T, name string) (addr string, cert []byte) {
	ca, err := CAEnsure(t.TempDir(), CAParams{CommonName: "upstream CA", Organization: "test"})
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := ca.MintLeaf(name)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	tlsLn := tls.NewListener(ln, &tls.Config{Certificates: []tls.Certificate{leaf}})
	go func() {
		_ = http.Serve(tlsLn, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte("the upstream says so"))
		}))
	}()
	return ln.Addr().String(), ca.CertPEM()
}

// tlsThrough sends one request over a TLS leg the client trusts from the
// proxy's authority, in the shape the kernel's redirect produces minus the
// kernel: the destination the request names is the upstream, the
// destination the session stands in is the listener.
func tlsThrough(t *testing.T, ca *CA, listen, target string) string {
	t.Helper()
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca.CertPEM()) {
		t.Fatal("the authority is not PEM")
	}
	conn, err := tls.Dial("tcp", listen, &tls.Config{ServerName: "upstream.example", RootCAs: roots})
	if err != nil {
		t.Fatalf("the client that trusts the authority would not complete the handshake: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	req := fmt.Sprintf("GET https://%s/x HTTP/1.1\r\nHost: upstream.example\r\nConnection: close\r\n\r\n", target)
	if _, err := conn.Write([]byte(req)); err != nil {
		t.Fatal(err)
	}
	answer, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("the leg did not come back: %v", err)
	}
	return string(answer)
}

func TestTheUpstreamLegVerifiesItsCertificate(t *testing.T) {
	target, cert := tlsUpstream(t, "upstream.example")
	proxyCA, err := CAEnsure(t.TempDir(), CAParams{CommonName: "proxy CA", Organization: "test"})
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(cert) {
		t.Fatal("the upstream authority is not PEM")
	}
	sink := &recordingSink{}
	srv, err := New(Config{Mode: Redirect, Listen: "127.0.0.1:0", Record: sink.add, CA: proxyCA, Roots: roots})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	if got := tlsThrough(t, proxyCA, srv.Addr().String(), target); !strings.Contains(got, "the upstream says so") {
		t.Fatalf("the upstream's answer did not come back:\n%s", got)
	}
	rec := sink.waitFor(t, OutcomeIntercepted)
	if !rec.UpstreamVerified {
		t.Error("the record does not state the verification the leg made")
	}
}

func TestASkippedVerificationStandsInTheRecord(t *testing.T) {
	target, _ := tlsUpstream(t, "upstream.example")
	proxyCA, err := CAEnsure(t.TempDir(), CAParams{CommonName: "proxy CA", Organization: "test"})
	if err != nil {
		t.Fatal(err)
	}
	sink := &recordingSink{}
	srv, err := New(Config{Mode: Redirect, Listen: "127.0.0.1:0", Record: sink.add, CA: proxyCA, InsecureSkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	if got := tlsThrough(t, proxyCA, srv.Addr().String(), target); !strings.Contains(got, "the upstream says so") {
		t.Fatalf("the upstream's answer did not come back:\n%s", got)
	}
	rec := sink.waitFor(t, OutcomeIntercepted)
	if rec.UpstreamVerified {
		t.Error("the skip is not stated in the record")
	}
}

func TestAnUntrustedUpstreamRefusesTheLeg(t *testing.T) {
	target, _ := tlsUpstream(t, "upstream.example")
	proxyCA, err := CAEnsure(t.TempDir(), CAParams{CommonName: "proxy CA", Organization: "test"})
	if err != nil {
		t.Fatal(err)
	}
	// The empty pool trusts nothing, which is the upstream the contract
	// refuses: a broken chain is refused, not forwarded and reported.
	roots := x509.NewCertPool()
	sink := &recordingSink{}
	srv, err := New(Config{Mode: Redirect, Listen: "127.0.0.1:0", Record: sink.add, CA: proxyCA, Roots: roots})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	_ = tlsThrough(t, proxyCA, srv.Addr().String(), target)
	rec := sink.waitFor(t, OutcomeError)
	if !strings.Contains(rec.Error, "unknown authority") {
		t.Errorf("the error is %q, which does not name the untrusted upstream", rec.Error)
	}
}

// demandingUpstream stands a TLS upstream that requires a client
// certificate, with the certificate the vault may hold: the upstream signs
// with its own authority, which a verifying proxy takes in its Roots, and
// the client certificate signs with another. The presented channel carries
// the subject of whatever certificate the leg did stand behind.
func demandingUpstream(t *testing.T) (addr string, rootsPEM []byte, clientPEM, clientKey string, presented chan string) {
	t.Helper()
	upstreamCA, err := CAEnsure(t.TempDir(), CAParams{CommonName: "upstream CA", Organization: "test"})
	if err != nil {
		t.Fatal(err)
	}
	serverLeaf, err := upstreamCA.MintLeaf("upstream.example")
	if err != nil {
		t.Fatal(err)
	}
	clientCA, err := CAEnsure(t.TempDir(), CAParams{CommonName: "client CA", Organization: "test"})
	if err != nil {
		t.Fatal(err)
	}
	clientLeaf, err := clientCA.MintLeaf("client.example")
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	tlsLn := tls.NewListener(ln, &tls.Config{
		Certificates: []tls.Certificate{serverLeaf},
		ClientAuth:   tls.RequireAnyClientCert,
	})
	presented = make(chan string, 1)
	go func() {
		for {
			c, err := tlsLn.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				br := bufio.NewReader(c)
				_, _ = br.ReadString('\n')
				for {
					line, err := br.ReadString('\n')
					if err != nil {
						return
					}
					if line == "\r\n" {
						break
					}
				}
				// The handshake stands by the time the request could be read.
				state := c.(*tls.Conn).ConnectionState()
				name := ""
				if len(state.PeerCertificates) > 0 {
					name = state.PeerCertificates[0].Subject.CommonName
				}
				select {
				case presented <- name:
				default:
				}
				_, _ = c.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 16\r\n\r\nthe client stood"))
			}(c)
		}
	}()
	clientCertPEM, clientKeyPEM := leafPEM(t, clientLeaf)
	return ln.Addr().String(), upstreamCA.CertPEM(), clientCertPEM, clientKeyPEM, presented
}

func TestAnMTLSLegStandsBehindTheVaultsCertificate(t *testing.T) {
	addr, rootsPEM, clientPEM, clientKey, presented := demandingUpstream(t)
	proxyCA, err := CAEnsure(t.TempDir(), CAParams{CommonName: "proxy CA", Organization: "test"})
	if err != nil {
		t.Fatal(err)
	}
	vault := NewVault()
	if err := vault.AddClientCert("client-cert", clientPEM, clientKey, HostScope{Hosts: []string{"upstream.example"}}); err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(rootsPEM) {
		t.Fatal("the upstream authority is not PEM")
	}
	sink := &recordingSink{}
	srv, err := New(Config{
		Mode: Redirect, Listen: "127.0.0.1:0", Record: sink.add, CA: proxyCA, Roots: roots,
		Vault: func(client string) *Vault { return vault },
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	if got := tlsThrough(t, proxyCA, srv.Addr().String(), addr); !strings.Contains(got, "the client stood") {
		t.Fatalf("the upstream's answer did not come back:\n%s", got)
	}
	select {
	case name := <-presented:
		if name != "client.example" {
			t.Errorf("the upstream saw client certificate %q, want the vault's", name)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the upstream never saw the client's certificate")
	}
	rec := sink.waitFor(t, OutcomeIntercepted)
	if len(rec.Injected) != 1 || rec.Injected[0] != "client-cert" {
		t.Errorf("the record's injected list is %v, want the certificate's name", rec.Injected)
	}
}

func TestAnOutOfScopeCertificateStaysOutOfTheLeg(t *testing.T) {
	addr, rootsPEM, clientPEM, clientKey, _ := demandingUpstream(t)
	proxyCA, err := CAEnsure(t.TempDir(), CAParams{CommonName: "proxy CA", Organization: "test"})
	if err != nil {
		t.Fatal(err)
	}
	vault := NewVault()
	if err := vault.AddClientCert("client-cert", clientPEM, clientKey, HostScope{Hosts: []string{"other.example"}}); err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(rootsPEM) {
		t.Fatal("the upstream authority is not PEM")
	}
	sink := &recordingSink{}
	srv, err := New(Config{
		Mode: Redirect, Listen: "127.0.0.1:0", Record: sink.add, CA: proxyCA, Roots: roots,
		Vault: func(client string) *Vault { return vault },
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	// The leg asks upstream.example, the certificate covers other.example:
	// nothing is presented, and the upstream that demands one refuses the
	// leg, which the record states.
	_ = tlsThrough(t, proxyCA, srv.Addr().String(), addr)
	rec := sink.waitFor(t, OutcomeError)
	if !strings.Contains(rec.Error, "certificate required") {
		t.Errorf("the error is %q, which does not name the upstream's demand", rec.Error)
	}
	if len(rec.Injected) != 0 {
		t.Errorf("the certificate is named though the leg did not stand behind it: %v", rec.Injected)
	}
}

func TestPlainHTTPIntercepted(t *testing.T) {
	p := bootProxy(t, nil, nil)
	client := p.client()

	upstreamSaw := map[string]string{}
	p.upstream.Close()
	p.upstream = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamSaw["host"] = r.Host
		upstreamSaw["path"] = r.URL.Path
		io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "text/plain")
		fmt.Fprint(w, "hello")
	}))
	t.Cleanup(p.upstream.Close)

	resp, err := client.Get("http://" + p.upstreamURL() + "/hello")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if string(body) != "hello" {
		t.Fatalf("the guest got %q from the upstream's answer", body)
	}
	if upstreamSaw["host"] != p.upstreamURL() || upstreamSaw["path"] != "/hello" {
		t.Errorf("the upstream saw %v", upstreamSaw)
	}

	rec := p.sink.waitFor(t, OutcomeIntercepted)
	if rec.Method != "GET" || rec.URL != "http://"+p.upstreamURL()+"/hello" {
		t.Errorf("method/url = %s %s", rec.Method, rec.URL)
	}
	if rec.Status == nil || *rec.Status != 200 {
		t.Errorf("status = %v", rec.Status)
	}
	if rec.SNI != "" || rec.ALPN != "" || rec.TLSVersion != "" {
		t.Errorf("a plain session carries tls facts: %q %q %q", rec.SNI, rec.ALPN, rec.TLSVersion)
	}
	if rec.Server != p.upstreamURL() {
		t.Errorf("server = %q, want the upstream as dialed", rec.Server)
	}
	if rec.RequestBody != nil {
		t.Errorf("a get has a request body: %v", rec.RequestBody)
	}
	if rec.ResponseBytes == nil || *rec.ResponseBytes != 5 {
		t.Errorf("response bytes = %v", rec.ResponseBytes)
	}
	if rec.UpstreamVerified {
		t.Errorf("verification is off by contract")
	}
	if rec.CredentialHeaders == nil || len(rec.CredentialHeaders) != 0 {
		t.Errorf("an empty credential list is not absent: %v", rec.CredentialHeaders)
	}
	line := rec.Line()
	for _, fragment := range []string{`"sni":null`, `"alpn":null`, `"tls_version":null`, `"credential_headers":[]`, `"masked_params":[]`} {
		if !strings.Contains(line, fragment) {
			t.Errorf("plain line lacks %s:\n%s", fragment, line)
		}
	}
}

func TestPlainHTTPBodyPassesThrough(t *testing.T) {
	p := bootProxy(t, nil, nil)
	body := `{"action": "clone", "repo": "brutasse/sb-proxy"}`
	var got []byte
	p.upstream.Close()
	p.upstream = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got, _ = io.ReadAll(r.Body)
		w.WriteHeader(200)
		fmt.Fprint(w, "ok")
	}))
	t.Cleanup(p.upstream.Close)

	resp, err := p.client().Post("http://"+p.upstreamURL()+"/api", "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()

	if string(got) != body {
		t.Fatalf("the upstream received %q, which is not what the guest sent", got)
	}
	rec := p.sink.waitFor(t, OutcomeIntercepted)
	if rec.RequestBody == nil {
		t.Fatalf("the request body is not in the record")
	}
	if rec.RequestBody.Bytes == nil || *rec.RequestBody.Bytes != int64(len(body)) {
		t.Errorf("body bytes = %v, want %d", rec.RequestBody.Bytes, len(body))
	}
	sum := sha256.Sum256([]byte(body))
	if rec.RequestBody.SHA256 == nil || *rec.RequestBody.SHA256 != hex.EncodeToString(sum[:]) {
		t.Errorf("body sha = %v", rec.RequestBody.SHA256)
	}
	if rec.RequestBody.Truncated == nil || *rec.RequestBody.Truncated {
		t.Errorf("a small body is truncated: %v", rec.RequestBody.Truncated)
	}
	if rec.RequestBody.Type == nil || *rec.RequestBody.Type != "application/json" {
		t.Errorf("body type = %v", rec.RequestBody.Type)
	}
}

func TestLargePostBodyCap(t *testing.T) {
	p := bootProxy(t, nil, nil)
	size := int64(3145728)
	body := make([]byte, size)
	for i := range body {
		body[i] = byte(i % 251)
	}
	var got int64
	p.upstream.Close()
	p.upstream = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(200)
	}))
	t.Cleanup(p.upstream.Close)

	resp, err := p.client().Post("http://"+p.upstreamURL()+"/upload", "application/octet-stream", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()

	if got != size {
		t.Fatalf("the upstream got %d bytes, want %d", got, size)
	}
	rec := p.sink.waitFor(t, OutcomeIntercepted)
	b := rec.RequestBody
	if b == nil || b.Bytes == nil || *b.Bytes != size {
		t.Fatalf("body = %v", b)
	}
	if b.Hashed == nil || *b.Hashed != 4096 {
		t.Errorf("hashed = %v, want the cap", b.Hashed)
	}
	sum := sha256.Sum256(body[:4096])
	if b.SHA256 == nil || *b.SHA256 != hex.EncodeToString(sum[:]) {
		t.Errorf("the hash does not cover the first 4096 wire bytes")
	}
	if b.Truncated == nil || !*b.Truncated {
		t.Errorf("the large body is not truncated")
	}
}

func TestRefusedAtAddress(t *testing.T) {
	p := bootProxy(t, func(d Dep) Verdict {
		return Verdict{Allowed: false, Why: "the test policy says no"}
	}, nil)
	resp, err := p.client().Get("http://" + p.upstreamURL() + "/")
	if err == nil {
		_ = resp.Body.Close()
		t.Fatalf("a refused destination got a response")
	}
	rec := p.sink.waitFor(t, OutcomeRefusedPolicy)
	if rec.Why != "the test policy says no" {
		t.Errorf("why = %q", rec.Why)
	}
	if rec.Server != p.addr() {
		t.Errorf("server = %q, want the destination the connection stood in", rec.Server)
	}
	if rec.SNI != "" {
		t.Errorf("the address refusal named a host: %q", rec.SNI)
	}
	if p.sink.count(OutcomeIntercepted) != 0 {
		t.Errorf("a refused connection was intercepted")
	}
}

func TestRefusedAtNameOverTLS(t *testing.T) {
	p := bootProxy(t, func(d Dep) Verdict {
		if d.Name == "denied.example" {
			return Verdict{Allowed: false, Why: "the name is refused"}
		}
		return Verdict{Allowed: true}
	}, nil)
	roots := poolFor(t, p.ca)
	// A guest that stands in front of the refused name by its SNI: the
	// refusal closes before the handshake, and the client's dial fails in
	// the middle of one, not in the middle of a request.
	conn, err := tls.Dial("tcp", p.addr(), &tls.Config{ServerName: "denied.example", RootCAs: roots})
	if err == nil {
		_ = conn.Close()
		t.Fatalf("a refused name got a handshake")
	}
	rec := p.sink.waitFor(t, OutcomeRefusedPolicy)
	if rec.SNI != "denied.example" {
		t.Errorf("sni = %q", rec.SNI)
	}
	if rec.Why != "the name is refused" {
		t.Errorf("why = %q", rec.Why)
	}
	if p.sink.count(OutcomeIntercepted) != 0 {
		t.Errorf("a refused name was intercepted")
	}
}

func TestRefusedAtNameOverPlain(t *testing.T) {
	p := bootProxy(t, func(d Dep) Verdict {
		if d.Name == "denied.example" {
			return Verdict{Allowed: false, Why: "the name is refused"}
		}
		return Verdict{Allowed: true}
	}, nil)
	resp, err := p.client().Get("http://denied.example/")
	if err == nil {
		_ = resp.Body.Close()
		t.Fatalf("a refused name got a response")
	}
	rec := p.sink.waitFor(t, OutcomeRefusedPolicy)
	// The name came from the request, not from a handshake: the record has
	// the why and the destination, and no sni, because there was no tls.
	if rec.SNI != "" {
		t.Errorf("a plain refusal named a host: %q", rec.SNI)
	}
	if rec.Why != "the name is refused" {
		t.Errorf("why = %q", rec.Why)
	}
}

func TestTLSUnfinished(t *testing.T) {
	ca, err := CAEnsure(t.TempDir(), CAParams{CommonName: "test CA"})
	if err != nil {
		t.Fatal(err)
	}
	sink := &recordingSink{}
	srv, err := New(Config{
		Mode: Redirect, Listen: "127.0.0.1:0", CA: ca, Record: sink.add,
		Unfinished: 300 * time.Millisecond, UnfinishedWhy: "the test says the session is over",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	roots := poolFor(t, ca)
	conn, err := tls.Dial("tcp", srv.Addr().String(), &tls.Config{ServerName: "example.com", RootCAs: roots})
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()
	// The handshake completed on the proxy's side and no request came: the
	// session ends unfinished, with the consumer's word for it.
	rec := sink.waitFor(t, OutcomeTLSUnfinished)
	if rec.SNI != "example.com" {
		t.Errorf("sni = %q", rec.SNI)
	}
	if rec.Why != "the test says the session is over" {
		t.Errorf("why = %q", rec.Why)
	}
}

func TestRefusedCertificate(t *testing.T) {
	p := bootProxy(t, nil, nil)
	// A client that does not trust the authority rejects the leaf: it is
	// the pinned client, and the record says refused_certificate, which the
	// old writer could only recognise by the sweep.
	conn, err := tls.Dial("tcp", p.addr(), &tls.Config{ServerName: "example.com"})
	if err == nil {
		_ = conn.Close()
		t.Fatalf("an untrusted leaf was accepted")
	}
	rec := p.sink.waitFor(t, OutcomeRefusedCertificate)
	if rec.SNI != "example.com" {
		t.Errorf("sni = %q", rec.SNI)
	}
	if p.sink.count(OutcomeTLSUnfinished) != 0 {
		t.Errorf("a refused certificate was called unfinished")
	}
}

func TestTLSClosedMidHandshake(t *testing.T) {
	p := bootProxy(t, nil, nil)
	// A client that speaks half a ClientHello and hangs up: the handshake
	// fails on the proxy's side with the client's absence, and the record
	// is the unfinished one, the way the old writer's sweep gave it.
	conn, err := net.Dial("tcp", p.addr())
	if err != nil {
		t.Fatal(err)
	}
	hello := buildClientHello("example.com")
	_, _ = conn.Write(hello[:10])
	_ = conn.Close()
	rec := p.sink.waitFor(t, OutcomeTLSUnfinished)
	if rec.SNI != "" {
		t.Errorf("a half hello named a host: %q", rec.SNI)
	}
}

func TestConnectTunnel(t *testing.T) {
	p := bootProxy(t, nil, nil)
	var upstreamSaw string
	p.upstream.Close()
	p.upstream = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamSaw = r.Host + r.URL.Path
		w.WriteHeader(200)
		fmt.Fprint(w, "through")
	}))
	t.Cleanup(p.upstream.Close)

	conn, err := net.Dial("tcp", p.addr())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_, err = conn.Write([]byte("CONNECT " + p.upstreamURL() + " HTTP/1.1\r\nHost: " + p.upstreamURL() + "\r\n\r\n"))
	if err != nil {
		t.Fatal(err)
	}
	line := readLine(t, conn)
	if !strings.HasPrefix(line, "HTTP/1.1 200") {
		t.Fatalf("the tunnel was not offered: %q", line)
	}
	_, err = conn.Write([]byte("GET /tunneled HTTP/1.1\r\nHost: " + p.upstreamURL() + "\r\nConnection: close\r\n\r\n"))
	if err != nil {
		t.Fatal(err)
	}
	answer := readUntilClose(t, conn)
	if !strings.Contains(answer, "200") || !strings.Contains(answer, "through") {
		t.Fatalf("the tunnel did not carry the request: %q", answer)
	}
	if upstreamSaw != p.upstreamURL()+"/tunneled" {
		t.Errorf("the upstream saw %q", upstreamSaw)
	}
	rec := p.sink.waitFor(t, OutcomeIntercepted)
	if rec.Method != "CONNECT" {
		t.Errorf("method = %q", rec.Method)
	}
	if rec.Status == nil || *rec.Status != 200 {
		t.Errorf("status = %v", rec.Status)
	}
	if rec.URL != "http://"+p.upstreamURL() {
		t.Errorf("url = %q", rec.URL)
	}
}

func TestVaultHeaderInjection(t *testing.T) {
	vault := NewVault()
	ph, err := vault.Add("TOKEN", "the-real-value", HostScope{Unrestricted: true}, Locations{Header: true})
	if err != nil {
		t.Fatal(err)
	}
	var auth string
	p := bootProxy(t, nil, func(client string) *Vault { return vault })
	p.upstream.Close()
	p.upstream = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth = r.Header.Get("Authorization")
		w.WriteHeader(200)
	}))
	t.Cleanup(p.upstream.Close)

	req, _ := http.NewRequest("GET", "http://"+p.upstreamURL()+"/secure", nil)
	req.Header.Set("Authorization", "Bearer "+ph)
	resp, err := p.client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()

	if auth != "Bearer the-real-value" {
		t.Fatalf("the upstream saw %q; the placeholder must become the value", auth)
	}
	rec := p.sink.waitFor(t, OutcomeIntercepted)
	if len(rec.Injected) != 1 || rec.Injected[0] != "TOKEN" {
		t.Errorf("injected = %v", rec.Injected)
	}
	if len(rec.PassThrough) != 0 {
		t.Errorf("pass-through = %v", rec.PassThrough)
	}
	if rec.CredentialHeaders == nil || !contains(rec.CredentialHeaders, "Authorization") {
		t.Errorf("credential headers = %v", rec.CredentialHeaders)
	}
}

func TestVaultBodyInjection(t *testing.T) {
	vault := NewVault()
	ph, err := vault.Add("BODY_TOKEN", "the-body-value", HostScope{Unrestricted: true}, Locations{Body: true})
	if err != nil {
		t.Fatal(err)
	}
	var got []byte
	p := bootProxy(t, nil, func(client string) *Vault { return vault })
	p.upstream.Close()
	p.upstream = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got, _ = io.ReadAll(r.Body)
		w.WriteHeader(200)
	}))
	t.Cleanup(p.upstream.Close)

	body := "grant_type=authorization_code&code=" + ph
	resp, err := p.client().Post("http://"+p.upstreamURL()+"/token", "application/x-www-form-urlencoded", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()

	if string(got) != "grant_type=authorization_code&code=the-body-value" {
		t.Fatalf("the upstream received %q", got)
	}
	rec := p.sink.waitFor(t, OutcomeIntercepted)
	if len(rec.Injected) != 1 || rec.Injected[0] != "BODY_TOKEN" {
		t.Errorf("injected = %v", rec.Injected)
	}
	// The hash covers the wire bytes — the placeholder, not the value —
	// because the record describes the sandbox's traffic.
	sum := sha256.Sum256([]byte(body))
	if rec.RequestBody == nil || rec.RequestBody.SHA256 == nil || *rec.RequestBody.SHA256 != hex.EncodeToString(sum[:]) {
		t.Errorf("the body hash is not of what the guest sent: %v", rec.RequestBody)
	}
}

func TestVaultPassThrough(t *testing.T) {
	vault := NewVault()
	ph, err := vault.Add("OTHER_HOST", "value-never-sent-here", HostScope{Hosts: []string{"elsewhere.example"}}, Locations{Header: true, Body: true})
	if err != nil {
		t.Fatal(err)
	}
	var auth string
	var got []byte
	p := bootProxy(t, nil, func(client string) *Vault { return vault })
	p.upstream.Close()
	p.upstream = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth = r.Header.Get("X-Elsewhere")
		got, _ = io.ReadAll(r.Body)
		w.WriteHeader(200)
	}))
	t.Cleanup(p.upstream.Close)

	req, _ := http.NewRequest("POST", "http://"+p.upstreamURL()+"/here", strings.NewReader("key="+ph))
	req.Header.Set("X-Elsewhere", ph)
	resp, err := p.client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()

	// The credential is not licensed for this host: the placeholder goes
	// out literally, and the record names it, in both the places it went.
	if auth != ph || string(got) != "key="+ph {
		t.Fatalf("the placeholder was substituted out of scope: %q, %q", auth, got)
	}
	rec := p.sink.waitFor(t, OutcomeIntercepted)
	if len(rec.PassThrough) != 1 || rec.PassThrough[0] != "OTHER_HOST" {
		t.Errorf("pass-through = %v", rec.PassThrough)
	}
	if len(rec.Injected) != 0 {
		t.Errorf("injected = %v", rec.Injected)
	}
}

func TestVaultRotationIsPerConnection(t *testing.T) {
	vault := NewVault()
	ph, err := vault.Add("TOKEN", "first-value", HostScope{Unrestricted: true}, Locations{Header: true})
	if err != nil {
		t.Fatal(err)
	}
	seen := make(chan string, 4)
	p := bootProxy(t, nil, func(client string) *Vault { return vault })
	// The upstream closes every connection, which forces a new session —
	// and a new snapshot — per request.
	p.upstream.Close()
	p.upstream = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen <- r.Header.Get("Authorization")
		w.Header().Set("Connection", "close")
		w.WriteHeader(200)
	}))
	t.Cleanup(p.upstream.Close)

	do := func() {
		req, _ := http.NewRequest("GET", "http://"+p.upstreamURL()+"/rotated", nil)
		req.Header.Set("Authorization", "Bearer "+ph)
		resp, err := p.client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
	}
	do()
	if v := <-seen; v != "Bearer first-value" {
		t.Fatalf("the first connection saw %q", v)
	}
	if err := vault.Set("TOKEN", "second-value"); err != nil {
		t.Fatal(err)
	}
	do()
	if v := <-seen; v != "Bearer second-value" {
		t.Fatalf("the new connection saw %q; rotation applies to the connections that start after", v)
	}
}

func TestPeekFlight(t *testing.T) {
	// The peek keeps everything it read, not a cut of it: the decision is
	// made on the head, but the bytes past it are a body the client already
	// sent, and the server that wins the connection reads them back.
	cases := []struct {
		name    string
		data    string
		wantLen int
	}{
		{"a whole client hello", string(buildClientHello("example.com")), len(buildClientHello("example.com"))},
		{"an http head and a body start", "GET / HTTP/1.1\r\nHost: x\r\n\r\nbody", len("GET / HTTP/1.1\r\nHost: x\r\n\r\nbody")},
		{"a request line only", "GET / HTTP/1.1\r\nHost: x\r\n", len("GET / HTTP/1.1\r\nHost: x\r\n")},
		{"nothing", "", 0},
	}
	for _, c := range cases {
		got, err := peekFlight(strings.NewReader(c.data))
		if err != nil {
			t.Errorf("%s: peek = %v", c.name, err)
			continue
		}
		if len(got) != c.wantLen {
			t.Errorf("%s: peeked %d bytes, want %d: %q", c.name, len(got), c.wantLen, got)
		}
	}
	// A body that outgrows the peek window: the window fills, the decision
	// stands on what it holds, and the rest stays on the wire for the
	// server that wins.
	long := "GET /big HTTP/1.1\r\nHost: x\r\n\r\n" + strings.Repeat("z", 40<<10)
	got, err := peekFlight(strings.NewReader(long))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != peekCap {
		t.Errorf("a big body peeked %d bytes, want the window", len(got))
	}
}

func poolFor(t *testing.T, ca *CA) *x509.CertPool {
	t.Helper()
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca.CertPEM()) {
		t.Fatal("the test could not trust the test's own CA")
	}
	return pool
}

func proxyURL(addr string) func(*http.Request) (*url.URL, error) {
	u, _ := url.Parse("http://" + addr)
	return http.ProxyURL(u)
}

func contains(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
}

func readLine(t *testing.T, c net.Conn) string {
	t.Helper()
	buf := make([]byte, 1)
	var out strings.Builder
	for {
		n, err := c.Read(buf)
		if n > 0 {
			out.WriteByte(buf[0])
			if buf[0] == '\n' {
				return strings.TrimRight(out.String(), "\r\n")
			}
		}
		if err != nil {
			t.Fatalf("the connection ended while reading a line: %v", err)
		}
	}
}

func readUntilClose(t *testing.T, c net.Conn) string {
	t.Helper()
	var out strings.Builder
	buf := make([]byte, 4096)
	for {
		n, err := c.Read(buf)
		if n > 0 {
			out.Write(buf[:n])
		}
		if err != nil {
			return out.String()
		}
	}
}
