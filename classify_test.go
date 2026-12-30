package proxy

import "testing"

func TestClassify(t *testing.T) {
	cases := []struct {
		name string
		b    []byte
		want connKind
	}{
		{"empty", nil, kindRaw},
		{"tls13 record", []byte{0x16, 0x03, 0x01, 0x00, 0x20}, kindTLS},
		{"tls12 record", []byte{0x16, 0x03, 0x03, 0x00, 0x20}, kindTLS},
		{"sslv2-looking", []byte{0x16, 0x02, 0x00, 0x00, 0x00}, kindRaw},
		{"get line", []byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"), kindHTTP},
		{"unterminated get line", []byte("GET /path HTTP/1.1"), kindHTTP},
		{"absolute uri", []byte("POST http://example.com/api HTTP/1.1\r\n\r\n"), kindHTTP},
		{"connect", []byte("CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n"), kindConnect},
		{"http10 line", []byte("GET / HTTP/1.0\r\n\r\n"), kindHTTP},
		{"raw bytes", []byte{0x00, 0x01, 0x02, 0x03}, kindRaw},
		{"plain text", []byte("hello world, nothing to see"), kindRaw},
		{"unknown method", []byte("FOO / HTTP/1.1\r\n\r\n"), kindRaw},
		{"two field line", []byte("GET /\r\n\r\n"), kindRaw},
	}
	for _, c := range cases {
		if got := classify(c.b); got != c.want {
			t.Errorf("%s: classify = %v, want %v", c.name, got, c.want)
		}
	}
}

func TestFirstLineAndHeadEnd(t *testing.T) {
	line, consumed := firstLine([]byte("GET /a HTTP/1.1\r\nHost: b\r\n"))
	if line != "GET /a HTTP/1.1" || consumed != len("GET /a HTTP/1.1\r\n") {
		t.Errorf("firstLine = %q, %d", line, consumed)
	}
	line, _ = firstLine([]byte("GET /a HTTP/1.1"))
	if line != "GET /a HTTP/1.1" {
		t.Errorf("unterminated firstLine = %q", line)
	}
	if end, ok := headEnd([]byte("GET /a HTTP/1.1\r\nHost: b\r\n\r\nX: y\r\n")); !ok || end != len("GET /a HTTP/1.1\r\nHost: b\r\n\r\n") {
		t.Errorf("headEnd = %d, %v", end, ok)
	}
	if _, ok := headEnd([]byte("GET /a HTTP/1.1\r\nHost: b\r\n")); ok {
		t.Errorf("headEnd reported a head that is not ended")
	}
}

func TestHostHeader(t *testing.T) {
	if got := hostHeader([]byte("GET / HTTP/1.1\r\nHost: example.com:8443\r\n\r\n")); got != "example.com:8443" {
		t.Errorf("hostHeader = %q", got)
	}
	if got := hostHeader([]byte("GET / HTTP/1.1\r\nhost: example.com\r\n\r\n")); got != "example.com" {
		t.Errorf("lowercase hostHeader = %q", got)
	}
	if got := hostHeader([]byte("GET / HTTP/1.1\r\nX-Forwarded: 1\r\n\r\n")); got != "" {
		t.Errorf("absent hostHeader = %q", got)
	}
}

func TestConnectTarget(t *testing.T) {
	host, port := connectTarget([]byte("CONNECT example.com:8443 HTTP/1.1\r\n"))
	if host != "example.com" || port != 8443 {
		t.Errorf("connectTarget = %s, %d", host, port)
	}
	host, port = connectTarget([]byte("CONNECT [::1]:443 HTTP/1.1\r\n"))
	if host != "::1" || port != 443 {
		t.Errorf("ipv6 connectTarget = %s, %d", host, port)
	}
	host, port = connectTarget([]byte("CONNECT example.com HTTP/1.1\r\n"))
	if host != "example.com" || port != 0 {
		t.Errorf("portless connectTarget = %s, %d", host, port)
	}
}
