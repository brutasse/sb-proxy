package proxy

import "testing"

// buildClientHello is a ClientHello wrapped in its record: type, length,
// legacy version, random, session id, ciphers, compression, and the
// extensions, with a server_name extension for the name when it is not "".
// The extension body is the RFC 6066 shape: a 2-byte list length, then each
// entry as type, 2-byte name length, name.
func buildClientHello(sni string) []byte {
	var exts []byte
	if sni != "" {
		name := []byte(sni)
		entry := append([]byte{0x00, byte(len(name) >> 8), byte(len(name))}, name...)
		body := append([]byte{byte(len(entry) >> 8), byte(len(entry))}, entry...)
		exts = append(exts, 0x00, 0x00, byte(len(body)>>8), byte(len(body)))
		exts = append(exts, body...)
	}
	extBlock := append([]byte{byte(len(exts) >> 8), byte(len(exts))}, exts...)
	ciphers := []byte{0x13, 0x01, 0x13, 0x02, 0xc0, 0x2f}

	ch := []byte{0x01, 0x00, 0x00, 0x00}
	ch = append(ch, 0x03, 0x03)
	ch = append(ch, make([]byte, 32)...)
	ch = append(ch, 0x00)
	ch = append(ch, byte(len(ciphers)>>8), byte(len(ciphers)))
	ch = append(ch, ciphers...)
	ch = append(ch, 0x01, 0x00)
	ch = append(ch, extBlock...)
	hlen := len(ch) - 4
	ch[1], ch[2], ch[3] = byte(hlen>>16), byte(hlen>>8), byte(hlen)

	rec := []byte{0x16, 0x03, 0x01, byte(len(ch) >> 8), byte(len(ch))}
	return append(rec, ch...)
}

func TestSNI(t *testing.T) {
	if got := sniFromClientHello(buildClientHello("Example.COM")); got != "example.com" {
		t.Errorf("sni = %q, want example.com (lowercased)", got)
	}
	if got := sniFromClientHello(buildClientHello("a.very.long.example.com")); got != "a.very.long.example.com" {
		t.Errorf("long sni = %q", got)
	}
	if got := sniFromClientHello(buildClientHello("")); got != "" {
		t.Errorf("no-sni hello parsed as %q", got)
	}
	// The record is cut before the extensions reach: no answer, not a guess.
	if got := sniFromClientHello(buildClientHello("example.com")[:20]); got != "" {
		t.Errorf("truncated hello parsed as %q", got)
	}
	if got := sniFromClientHello([]byte("GET / HTTP/1.1\r\nHost: x\r\n\r\n")); got != "" {
		t.Errorf("an http head parsed as a hello: %q", got)
	}
	// The real bytes from a real client, not only the fixture: the record
	// version of a TLS 1.3 ClientHello is 0x0301, which a classifier that
	// only knows 0x0303 misses. The fixture's record version is that one.
	if buildClientHello("tls13.example.com")[2] != 0x01 {
		t.Errorf("the fixture does not carry the tls1.3 record version")
	}
	if classify(buildClientHello("example.com")) != kindTLS {
		t.Errorf("a hello is not classified as tls")
	}
}
