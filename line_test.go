package proxy

import (
	"strings"
	"testing"
)

// The line shapes are the wire contract: a line this writes parses where
// the old lines read, and the old lines read beside it. The key order and
// the nulls are part of the contract, which is why the tests hold the
// whole line, not the fields.

func TestLineIntercepted(t *testing.T) {
	port, status, bytes := int64(54321), int64(200), int64(42)
	rec := Record{
		At:         1767192000.5,
		Outcome:    OutcomeIntercepted,
		ClientIP:   "192.0.2.12",
		ClientPort: &port,
		Server:     "93.184.216.34:443",
		SNI:        "example.com",
		ALPN:       "http/1.1",
		TLSVersion: "TLSv1.3",
		Method:     "GET",
		URL:        "https://example.com/",
		Status:     &status,
		RequestBody: &Body{
			Bytes:  &bytes,
			Hashed: int64Ptr(42),
			Type:   strPtrOrNil("text/plain"),
		},
		ResponseBytes:     int64Ptr(1024),
		ResponseTruncated: false,
		ResponseType:      strPtrOrNil("application/json"),
		CredentialHeaders: []string{},
		MaskedParams:      []string{},
		SentHeaders:       []string{"accept", "host"},
		UpstreamVerified:  false,
	}
	want := `{"kind":"flow","mitm":"intercepted","client":{"ip":"192.0.2.12","port":54321},"sni":"example.com","alpn":"http/1.1","tls_version":"TLSv1.3","method":"GET","url":"https://example.com/","credential_headers":[],"masked_params":[],"sent_headers":["accept","host"],"status":200,"body":{"bytes":42,"hashed":42,"type":"text/plain"},"resp":{"bytes":1024,"type":"application/json"},"server":"93.184.216.34:443","at":1767192000.5,"upstream_verified":false}`
	if got := rec.Line(); got != want {
		t.Errorf("intercepted line:\n got %s\nwant %s", got, want)
	}
	// The plain-leg shape: no sni, no alpn, no tls version, all of them
	// null rather than absent, because absence would say the proxy never
	// read the connection.
	rec.SNI, rec.ALPN, rec.TLSVersion = "", "", ""
	rec.Server = "127.0.0.1:8080"
	line := rec.Line()
	for _, fragment := range []string{`"sni":null`, `"alpn":null`, `"tls_version":null`} {
		if !strings.Contains(line, fragment) {
			t.Errorf("plain-leg line lacks %s:\n%s", fragment, line)
		}
	}
}

func TestLineRefusedPolicy(t *testing.T) {
	port := int64(54321)
	rec := Record{
		At: 1.0, Outcome: OutcomeRefusedPolicy,
		ClientIP: "192.0.2.12", ClientPort: &port,
		Server: "93.184.216.34:443",
		Why:    "no rule allows this destination",
	}
	want := `{"kind":"flow","mitm":"refused_policy","client":{"ip":"192.0.2.12","port":54321},"sni":null,"server":"93.184.216.34:443","why":"no rule allows this destination","at":1,"upstream_verified":false}`
	if got := rec.Line(); got != want {
		t.Errorf("refused line:\n got %s\nwant %s", got, want)
	}
}

func TestLineError(t *testing.T) {
	port := int64(54321)
	rec := Record{
		At: 2.0, Outcome: OutcomeError,
		ClientIP: "192.0.2.12", ClientPort: &port,
		SNI:   "example.com",
		Error: "reaching the upstream: connection refused",
	}
	want := `{"kind":"flow","mitm":"error","client":{"ip":"192.0.2.12","port":54321},"sni":"example.com","error":"reaching the upstream: connection refused","at":2,"upstream_verified":false}`
	if got := rec.Line(); got != want {
		t.Errorf("error line:\n got %s\nwant %s", got, want)
	}
}

func TestLineTLSUnfinished(t *testing.T) {
	port := int64(54321)
	why := "the TLS handshake completed as far as the proxy and no request had arrived within 5 seconds; a client that rejected the certificate the proxy signed behaves this way, and so does one that hung up"
	rec := Record{
		At: 3.0, Outcome: OutcomeTLSUnfinished,
		ClientIP: "192.0.2.12", ClientPort: &port,
		SNI: "example.com",
		Why: why,
	}
	want := `{"kind":"flow","mitm":"tls_unfinished","client":{"ip":"192.0.2.12","port":54321},"sni":"example.com","why":"` + why + `","at":3,"upstream_verified":false}`
	if got := rec.Line(); got != want {
		t.Errorf("unfinished line:\n got %s\nwant %s", got, want)
	}
}

func TestLineRefusedCertificate(t *testing.T) {
	port := int64(54321)
	rec := Record{
		At: 4.0, Outcome: OutcomeRefusedCertificate,
		ClientIP: "192.0.2.12", ClientPort: &port,
		SNI: "example.com",
	}
	want := `{"kind":"flow","mitm":"refused_certificate","client":{"ip":"192.0.2.12","port":54321},"sni":"example.com","at":4,"upstream_verified":false}`
	if got := rec.Line(); got != want {
		t.Errorf("refused-certificate line:\n got %s\nwant %s", got, want)
	}
}

func TestLineResponseUnread(t *testing.T) {
	port, status := int64(54321), int64(200)
	rec := Record{
		At: 5.0, Outcome: OutcomeIntercepted,
		ClientIP: "192.0.2.12", ClientPort: &port,
		Server: "93.184.216.34:443",
		Method: "GET", URL: "https://example.com/",
		Status:            &status,
		CredentialHeaders: []string{},
		MaskedParams:      []string{},
		SentHeaders:       []string{"host"},
		ResponseBytes:     int64Ptr(3145728),
		ResponseTruncated: true,
	}
	line := rec.Line()
	// Declared and sent, nothing read: the shape the old writer gave the
	// same fact, hashed: 0 and truncated: true included.
	if !strings.Contains(line, `"resp":{"bytes":3145728,"hashed":0,"truncated":true}`) {
		t.Errorf("unread response:\n%s", line)
	}
}

func TestLineBodyTruncated(t *testing.T) {
	port, status := int64(54321), int64(200)
	rec := Record{
		At: 6.0, Outcome: OutcomeIntercepted,
		ClientIP: "192.0.2.12", ClientPort: &port,
		Server: "93.184.216.34:80",
		Method: "POST", URL: "http://example.com/upload",
		Status: &status,
		RequestBody: &Body{
			Bytes:     int64Ptr(3145728),
			Hashed:    int64Ptr(4096),
			SHA256:    strPtrOrNil("abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"),
			Truncated: boolPtr(true),
		},
		CredentialHeaders: []string{},
		MaskedParams:      []string{},
		SentHeaders:       []string{"content-length", "host"},
	}
	line := rec.Line()
	if !strings.Contains(line, `"body":{"bytes":3145728,"hashed":4096,"sha256":"abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789","truncated":true}`) {
		t.Errorf("truncated body:\n%s", line)
	}
	// And a body that was never there is absent, not empty: the reader
	// drops the field and the report prints nothing about it.
	rec.RequestBody = nil
	if strings.Contains(rec.Line(), `"body"`) {
		t.Errorf("an absent body is present:\n%s", rec.Line())
	}
}

func boolPtr(b bool) *bool { return &b }
