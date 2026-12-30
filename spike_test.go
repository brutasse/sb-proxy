package proxy

// The kernel spike: the redirect path this library reads, exercised for
// real, in a namespace that is not the host's. It runs when invoked under
// unshare with SBPROXY_SPIKE=1, and is skipped everywhere else, because an
// nft table left in the host's netns is a redirect to a port nothing holds.

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func spikeEnabled(t *testing.T) {
	t.Helper()
	if os.Getenv("SBPROXY_SPIKE") != "1" {
		t.Skip("the kernel spike runs under: unshare -rn env SBPROXY_SPIKE=1 go test -run TestSpike")
	}
	if os.Geteuid() != 0 {
		t.Skip("the kernel spike needs the namespace's root")
	}
}

// TestSpikeRedirectKernel stands the redirect in a fresh netns, with the
// client on the far end of a veth pair exactly as the sandbox stands behind
// the pool's bridge, and proves the listener recovers the destination the
// kernel rewrote: the record's server is the address the client aimed at,
// not the listener's. The proxy's own egress never crosses the ingress, so
// the prerouting rule spares it without an address to exclude.
func TestSpikeRedirectKernel(t *testing.T) {
	spikeEnabled(t)
	mustRun(t, "ip", "link", "set", "lo", "up")
	mustRun(t, "ip", "link", "add", "veth0", "type", "veth", "peer", "name", "veth1")
	mustRun(t, "ip", "link", "set", "veth1", "up")
	mustRun(t, "ip", "addr", "add", "10.99.0.2/24", "dev", "veth1")
	mustRun(t, "nft", "add", "table", "ip", "sbspikex")
	mustRun(t, "nft", "add", "chain", "ip", "sbspikex", "in", "{", "type", "nat", "hook", "prerouting", "priority", "dstnat;", "}")
	mustRun(t, "nft", "add", "rule", "ip", "sbspikex", "in", "iifname", "veth1", "tcp", "dport", "9999", "redirect", "to", ":", "8443")
	t.Cleanup(func() {
		_ = exec.Command("nft", "delete", "table", "ip", "sbspikex").Run()
	})

	sink := &recordingSink{}
	ca, err := CAEnsure(t.TempDir(), CAParams{CommonName: "spike CA"})
	if err != nil {
		t.Fatal(err)
	}
	// The redirect in the prerouting hook rewrites the destination to the
	// address of the ingress: the listener stands on the veth's near end.
	srv, err := New(Config{
		Mode: Redirect, Listen: "10.99.0.2:8443", CA: ca, Record: sink.add,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	// The upstream stands where the client aims.
	up, err := net.Listen("tcp", "10.99.0.2:9999")
	if err != nil {
		t.Fatal(err)
	}
	upstream := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("kernel said so"))
	})}
	go upstream.Serve(up)
	t.Cleanup(func() { _ = upstream.Close() })

	// The client stands in its own namespace, on the veth's far end, the
	// way a sandbox stands behind the pool's bridge. It makes the namespace
	// itself, because a child inherits the test's.
	clientOut := &bytes.Buffer{}
	client := exec.Command("unshare", "-n", "python3", "-c", clientScript)
	client.Stdout = clientOut
	client.Stderr = clientOut
	if err := client.Start(); err != nil {
		t.Fatal(err)
	}
	clientDone := make(chan error, 1)
	go func() { clientDone <- client.Wait() }()
	t.Cleanup(func() { _ = client.Process.Kill() })
	// The move must land in the client's namespace, not this one: until
	// the client has made its netns, the move is a no-op that still
	// reports success, and the client waits for an interface that never
	// crosses over.
	moved := false
	for i := 0; i < 100; i++ {
		clientNS, err1 := os.Readlink(nsNetPath(client.Process.Pid))
		selfNS, err2 := os.Readlink("/proc/self/ns/net")
		if err1 == nil && err2 == nil && clientNS != selfNS {
			if _, err := exec.Command("ip", "link", "set", "veth0", "netns", fmt.Sprint(client.Process.Pid)).CombinedOutput(); err == nil {
				moved = true
				break
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !moved {
		t.Fatalf("the veth's far end never crossed into the client's namespace")
	}
	select {
	case err := <-clientDone:
		if err != nil {
			t.Fatalf("the client did not come back clean:\n%s", clientOut.String())
		}
	case <-time.After(30 * time.Second):
		_ = client.Process.Kill()
		t.Fatalf("the redirect did not carry the request within 30 seconds\nclient:\n%s\nrecords:\n%s", clientOut.String(), sink.dump())
	}
	// The output is read here, after the process exited, because the
	// writer and a reader must not share the buffer at once.
	if !strings.Contains(clientOut.String(), "KERNEL SAID SO") {
		t.Fatalf("the redirect did not carry the request:\nclient:\n%s\nrecords:\n%s", clientOut.String(), sink.dump())
	}

	rec := sink.waitFor(t, OutcomeIntercepted)
	if rec.Server != "10.99.0.2:9999" {
		t.Errorf("the record stands at %q, want the address the kernel rewrote", rec.Server)
	}
}

// clientScript is the client on the veth's far end: it waits for its
// interface to cross over, stands it up, and sends one request through the
// redirect.
const clientScript = `
import socket, subprocess, sys, time
def sh(*args):
    subprocess.run(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
for _ in range(100):
    r = subprocess.run(["ip", "link", "show", "veth0"], capture_output=True)
    if r.returncode == 0:
        print("stage: veth0 visible", flush=True)
        break
    time.sleep(0.1)
else:
    print("stage: veth0 never appeared", flush=True)
sh("ip", "addr", "add", "10.99.0.1/24", "dev", "veth0")
sh("ip", "link", "set", "veth0", "up")
time.sleep(0.3)
print("stage: interface up", flush=True)
c = socket.socket()
c.connect(("10.99.0.2", 9999))
print("stage: connected", flush=True)
c.sendall(b"GET / HTTP/1.1\r\nHost: kernel.example\r\nConnection: close\r\n\r\n")
data = b""
while True:
    b = c.recv(4096)
    if not b:
        break
    data += b
print("stage: got answer", flush=True)
print(data.decode().upper())
sys.exit(0)
`

// TestSpikeCAInteropMitmproxyToUs generates an authority with mitmproxy's
// own writer, loads it with CALoad, and signs with it: a leaf for a name,
// and a client that trusts the loaded authority verifies the leaf. The key
// mitmproxy 12 writes is PKCS#1, one of the shapes the loader takes.
func TestSpikeCAInteropMitmproxyToUs(t *testing.T) {
	spikeEnabled(t)
	mustRun(t, "ip", "link", "set", "lo", "up")
	dir := t.TempDir()
	mitm := mitmdumpPath(t)
	cmd := exec.Command(mitm, "--set", "confdir="+dir, "--set", "listen_host=127.0.0.1", "--set", "listen_port=18091", "-q")
	done := make(chan error, 1)
	go func() { done <- cmd.Run() }()
	waitForFile(t, dir+"/mitmproxy-ca.pem")
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		<-done
	})

	ca, err := CALoad(dir)
	if err != nil {
		t.Fatalf("the authority mitmproxy wrote does not load: %v", err)
	}
	leaf, err := ca.MintLeaf("interop.example")
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca.CertPEM()) {
		t.Fatal("the loaded certificate is not PEM")
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_ = tls.Server(c, &tls.Config{Certificates: []tls.Certificate{leaf}}).Handshake()
	}()
	client, err := tls.Dial("tcp", l.Addr().String(), &tls.Config{ServerName: "interop.example", RootCAs: roots})
	if err != nil {
		t.Fatalf("a client that trusts the loaded authority rejected its leaf: %v", err)
	}
	defer client.Close()
}

// TestSpikeCAInteropUsToMitmproxy generates an authority with CAEnsure,
// hands the directory to mitmdump, and proves mitmdump signed with it: a
// client that goes through mitmdump to a TLS upstream and trusts only the
// authority this library wrote verifies the handshake.
func TestSpikeCAInteropUsToMitmproxy(t *testing.T) {
	spikeEnabled(t)
	mustRun(t, "ip", "link", "set", "lo", "up")
	dir := t.TempDir()
	ca, err := CAEnsure(dir, CAParams{CommonName: "spike sandbox CA", Organization: "spike"})
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca.CertPEM()) {
		t.Fatal("the generated certificate is not PEM")
	}

	// The upstream mitmdump stands in front of: a TLS server the client
	// would not trust on its own.
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("behind mitmdump"))
	}))
	t.Cleanup(upstream.Close)

	mitm := mitmdumpPath(t)
	cmd := exec.Command(mitm, "--set", "confdir="+dir, "--set", "listen_host=127.0.0.1", "--set", "listen_port=18092", "--set", "ssl_insecure=true", "-q")
	done := make(chan error, 1)
	go func() { done <- cmd.Run() }()
	waitForListen(t, "127.0.0.1:18092")
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		<-done
	})

	proxyURL, err := proxyURLFor("127.0.0.1:18092")
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: &http.Transport{
		Proxy:           proxyURL,
		TLSClientConfig: &tls.Config{RootCAs: roots},
	}}
	resp, err := client.Get(upstream.URL)
	if err != nil {
		t.Fatalf("the client did not reach the upstream through mitmdump: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if string(body) != "behind mitmdump" {
		t.Fatalf("the upstream's answer came back as %q", body)
	}
	// The verification is the test: the transport would have refused the
	// handshake had mitmdump signed its leaf with anything but this
	// library's authority.
}

func nsNetPath(pid int) string { return "/proc/" + fmt.Sprint(pid) + "/ns/net" }

func mitmdumpPath(t *testing.T) string {
	t.Helper()
	path, err := exec.LookPath("mitmdump")
	if err != nil {
		t.Skip("mitmdump is not on the host: " + err.Error())
	}
	return path
}

func proxyURLFor(addr string) (func(*http.Request) (*url.URL, error), error) {
	u, err := url.Parse("http://" + addr)
	if err != nil {
		return nil, err
	}
	return http.ProxyURL(u), nil
}

func mustRun(t *testing.T, name string, args ...string) {
	t.Helper()
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		t.Fatalf("%s %v: %v\n%s", name, args, err, out)
	}
}

func waitForFile(t *testing.T, path string) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(path); err == nil {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("the authority's file never appeared at %s", path)
}

func waitForListen(t *testing.T, addr string) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		conn, err := net.Dial("tcp", addr)
		if err == nil {
			_ = conn.Close()
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("the proxy never stood at %s", addr)
}
