package proxy

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCAEnsureGeneratesAndLoads(t *testing.T) {
	dir := t.TempDir()
	ca, err := CAEnsure(dir, CAParams{CommonName: "test sandbox CA", Organization: "test"})
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"mitmproxy-ca.pem", "mitmproxy-ca-cert.pem"} {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Errorf("%s was not written: %v", name, err)
		}
	}
	// The store is a layout, not a memory: a second load from the same
	// directory signs the same name, and a second ensure does not write a
	// second authority over the first.
	again, err := CAEnsure(dir, CAParams{CommonName: "a different name"})
	if err != nil {
		t.Fatal(err)
	}
	if again.Fingerprint() != ca.Fingerprint() {
		t.Errorf("the second ensure minted a second authority")
	}
	loaded, err := CALoad(dir)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Fingerprint() != ca.Fingerprint() {
		t.Errorf("the loaded authority is not the written one")
	}
	// The fingerprint is the shape a person compares against openssl:
	// 32 bytes, colon-separated, upper hex.
	fp := ca.Fingerprint()
	if len(fp) != 32*2+31 || !strings.EqualFold(fp, strings.ToUpper(fp)) {
		t.Errorf("fingerprint shape = %q", fp)
	}
	parts := strings.Split(fp, ":")
	for _, p := range parts {
		if len(p) != 2 {
			t.Errorf("fingerprint part = %q", p)
		}
	}
	// The certificate-only file holds the certificate and nothing else.
	body, err := os.ReadFile(filepath.Join(dir, "mitmproxy-ca-cert.pem"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(body), "PRIVATE") {
		t.Errorf("the certificate-only file holds a key")
	}
}

func TestCALoadRefusals(t *testing.T) {
	// No file: the refusal is a not-exist, and CAEnsure over it generates.
	dir := t.TempDir()
	if _, err := CALoad(dir); err == nil {
		t.Errorf("loading from an empty directory was accepted")
	}
	// A certificate without its key signs nothing.
	ca, err := CAEnsure(dir, CAParams{CommonName: "test CA"})
	if err != nil {
		t.Fatal(err)
	}
	certOnly := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.der})
	if err := os.WriteFile(filepath.Join(dir, "mitmproxy-ca.pem"), certOnly, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := CALoad(dir); err == nil {
		t.Errorf("a certificate without its key was accepted")
	}
	// A key that does not match the certificate does not stand behind it.
	otherDir := t.TempDir()
	_, _ = CAEnsure(otherDir, CAParams{CommonName: "another CA"})
	caFile, _ := os.ReadFile(filepath.Join(dir, "mitmproxy-ca.pem"))
	keyFile, _ := os.ReadFile(filepath.Join(otherDir, "mitmproxy-ca.pem"))
	keyOnly := keyFile[strings.Index(string(keyFile), "-----BEGIN"):]
	if err := os.WriteFile(filepath.Join(dir, "mitmproxy-ca.pem"), append(append([]byte{}, caFile...), keyOnly...), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := CALoad(dir); err == nil {
		t.Errorf("a mismatched key was accepted")
	}
}

func TestCALeafSignsAndVerifies(t *testing.T) {
	ca, err := CAEnsure(t.TempDir(), CAParams{CommonName: "test CA", Organization: "test"})
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := ca.MintLeaf("example.com")
	if err != nil {
		t.Fatal(err)
	}
	// The leaf is a P-256 server certificate for the name, signed by the
	// authority, and it verifies when the client trusts the authority —
	// which is the interop proof in the direction this library loads.
	tlsServer := tls.Config{Certificates: []tls.Certificate{leaf}}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca.CertPEM()) {
		t.Fatalf("the certificate is not PEM")
	}
	client := &tls.Config{ServerName: "example.com", RootCAs: roots}

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	serverDone := make(chan error, 1)
	go func() {
		c, err := l.Accept()
		if err != nil {
			serverDone <- err
			return
		}
		tc := tls.Server(c, &tlsServer)
		serverDone <- tc.Handshake()
		_ = c.Close()
	}()
	conn, err := tls.Dial("tcp", l.Addr().String(), client)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := <-serverDone; err != nil {
		t.Fatalf("the handshake failed between our own client and leaf: %v", err)
	}
	state := conn.ConnectionState()
	if state.NegotiatedProtocol != "" || len(state.PeerCertificates) != 1 {
		t.Errorf("the session negotiated something unexpected")
	}
	verified := state.VerifiedChains
	if len(verified) == 0 || len(verified[0]) != 2 {
		t.Errorf("the chain is not the leaf and its authority")
	}
	if state.PeerCertificates[0].Subject.CommonName != "example.com" {
		t.Errorf("the leaf names %q", state.PeerCertificates[0].Subject.CommonName)
	}

	// A client that does not trust the authority rejects it: that is the
	// client that ends up a refused_certificate record.
	rejector := &tls.Config{ServerName: "example.com"}
	l2, _ := net.Listen("tcp", "127.0.0.1:0")
	defer l2.Close()
	go func() {
		c, err := l2.Accept()
		if err != nil {
			return
		}
		_ = tls.Server(c, &tlsServer).Handshake()
		_ = c.Close()
	}()
	bad, err := tls.Dial("tcp", l2.Addr().String(), rejector)
	if err == nil {
		_ = bad.Close()
		t.Errorf("an untrusted leaf was accepted")
	}
}

func TestCALeafCache(t *testing.T) {
	ca, err := CAEnsure(t.TempDir(), CAParams{CommonName: "test CA"})
	if err != nil {
		t.Fatal(err)
	}
	a, err := ca.MintLeaf("example.com")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := ca.MintLeaf("example.com")
	if string(a.Certificate[0]) != string(b.Certificate[0]) {
		t.Errorf("the cache served a different leaf for the same name")
	}
	c, _ := ca.MintLeaf("other.com")
	if string(a.Certificate[0]) == string(c.Certificate[0]) {
		t.Errorf("the cache served one leaf for two names")
	}
	ip, _ := ca.MintIPLeaf(net.ParseIP("192.0.2.12"))
	if len(ip.Certificate) != 1 {
		t.Errorf("the ip leaf has no certificate")
	}
}
