// Package proxy is a transparent egress proxy for sandboxes: it reads the
// traffic a sandbox sends (SNI, URL, method, status, body size and hash),
// applies an allow/deny verdict asked of a policy callback, and moves the
// traffic — blind where it must, MITM where it must read — without copying
// a body it would only fingerprint.
//
// The proxy is a library, not a program: the consumer owns the listener's
// place in the kernel (redirect or TPROXY), the verdict (Decide), the record
// sink (Record) and, optionally, per-client credential substitution (Vault).
// Nothing here knows about sessions, sandboxes or accounts; the client
// address is the only attribution it carries.
package proxy

import (
	"net"
	"strings"
)

// peekCap bounds how much of the client's first flight is held back while
// deciding. A TLS ClientHello with SNI and a cleartext request line with a
// Host both fit far below this.
const peekCap = 16 << 10

// headCap bounds a cleartext request head. It is not the peek window: a head
// that does not end inside it is refused, because a head that large is not a
// request the proxy reads, and holding it would hold the connection.
const headCap = 64 << 10

type connKind int

const (
	kindRaw connKind = iota
	kindTLS
	kindHTTP
	kindConnect
)

// classify says what the first flight of a connection is, from its bytes.
func classify(peek []byte) connKind {
	if len(peek) == 0 {
		return kindRaw
	}
	// TLS record: 0x16 (handshake), version 2.0/3.0 as legacy, record v3.
	// The record-layer version is 0x0301 for TLS 1.3 records (RFC 8446) and
	// 0x0303 for TLS 1.2 — both open a ClientHello, so both classify as TLS;
	// a classifier that only sees 0x0303 misses every TLS 1.3 client.
	if len(peek) >= 3 && peek[0] == 0x16 && peek[1] == 0x03 && (peek[2] == 0x01 || peek[2] == 0x03) {
		return kindTLS
	}
	line, _ := firstLine(peek)
	fields := strings.Fields(line)
	// A request line is METHOD TARGET VERSION: the version is the last
	// field, and TARGET is host:port for CONNECT, a path for the rest.
	if len(fields) >= 3 && (fields[2] == "HTTP/1.1" || fields[2] == "HTTP/1.0") {
		if fields[0] == "CONNECT" {
			return kindConnect
		}
		if isMethod(fields[0]) {
			return kindHTTP
		}
	}
	return kindRaw
}

func isMethod(s string) bool {
	switch s {
	case "GET", "HEAD", "POST", "PUT", "DELETE", "OPTIONS", "PATCH", "TRACE":
		return true
	}
	return false
}

// firstLine returns the first "\r\n"-terminated line of the buffer, or the
// whole buffer when it is not terminated yet.
func firstLine(b []byte) (string, int) {
	if i := indexOfCRLFCut(b); i >= 0 {
		return string(b[:i]), i + 2
	}
	return string(b), len(b)
}

func indexOfCRLFCut(b []byte) int {
	i := 0
	for i < len(b)-1 {
		if b[i] == '\r' && b[i+1] == '\n' {
			return i
		}
		i++
	}
	return -1
}

// headEnd finds the end of a request head (the blank line), or reports that
// the buffer does not hold one.
func headEnd(b []byte) (int, bool) {
	for i := 0; i+3 < len(b); i++ {
		if b[i] == '\r' && b[i+1] == '\n' && b[i+2] == '\r' && b[i+3] == '\n' {
			return i + 4, true
		}
	}
	return 0, false
}

// hostHeader finds the Host header in a cleartext request's head.
func hostHeader(b []byte) string {
	head, _ := headEnd(b)
	for _, line := range strings.Split(string(b[:head]), "\r\n") {
		if rest, ok := strings.CutPrefix(line, "Host:"); ok {
			return strings.TrimSpace(rest)
		}
		if rest, ok := strings.CutPrefix(line, "host:"); ok {
			return strings.TrimSpace(rest)
		}
	}
	return ""
}

// connectTarget pulls the target out of a CONNECT request line: the name
// (host rules) and, when the target is host:port, the port (port rules).
func connectTarget(peek []byte) (string, int) {
	line, _ := firstLine(peek)
	fields := strings.Fields(line)
	if len(fields) < 2 {
		return "", 0
	}
	t := fields[1]
	if h, p, err := net.SplitHostPort(t); err == nil {
		return h, atoiLoose(p)
	}
	return t, 0
}

// splitPort splits a "host:port" address into its parts; a bare host keeps
// port 0.
func splitPort(hp string) (net.IP, int) {
	host, port := hp, 0
	if h, p, err := net.SplitHostPort(hp); err == nil {
		host, port = h, atoiLoose(p)
	}
	ip := net.ParseIP(host)
	if ip != nil {
		ip = ip.To4()
	}
	return ip, port
}

func atoiLoose(s string) int {
	n := 0
	for _, c := range s {
		if c < '0' || c > '9' {
			break
		}
		n = n*10 + int(c-'0')
	}
	return n
}
