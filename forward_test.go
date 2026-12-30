package proxy

import (
	"net/http"
	"testing"
)

// TestRecordURL pins the URL the record stands at, in the shape the old
// writer's pretty_url gives it: the Host header as named, the port kept
// only when it is not the scheme's default, the destination where the
// request names nothing, and the absolute URI byte for byte.
func TestRecordURL(t *testing.T) {
	cases := []struct {
		name string
		se   session
		req  *http.Request
		want string
	}{
		{
			name: "origin form, host over sni",
			se:   session{scheme: "https", sni: "sni.example", dstHost: "192.0.2.1", dstPort: 443},
			req:  reqHost("/x", "host.example"),
			want: "https://host.example/x",
		},
		{
			name: "default port drops out",
			se:   session{scheme: "https", sni: "sni.example", dstHost: "192.0.2.1", dstPort: 443},
			req:  reqHost("/x", "host.example:443"),
			want: "https://host.example/x",
		},
		{
			name: "non-default port stays",
			se:   session{scheme: "http", dstHost: "192.0.2.1", dstPort: 8080},
			req:  reqHost("/x", "host.example:8443"),
			want: "http://host.example:8443/x",
		},
		{
			name: "no host names the destination, default port drops out",
			se:   session{scheme: "https", dstHost: "192.0.2.1", dstPort: 443},
			req:  reqHost("/x", ""),
			want: "https://192.0.2.1/x",
		},
		{
			name: "no host names the destination, non-default port stays",
			se:   session{scheme: "http", dstHost: "192.0.2.1", dstPort: 8080},
			req:  reqHost("/x", ""),
			want: "http://192.0.2.1:8080/x",
		},
		{
			name: "the query comes with the path",
			se:   session{scheme: "https", sni: "sni.example", dstHost: "192.0.2.1", dstPort: 443},
			req:  reqHost("/x?token=abc&plain=1", "host.example"),
			want: "https://host.example/x?token=abc&plain=1",
		},
		{
			name: "the absolute URI is byte for byte",
			se:   session{scheme: "http", dstHost: "192.0.2.1", dstPort: 80},
			req:  reqAbs("http://host.example:8080/x?y=1"),
			want: "http://host.example:8080/x?y=1",
		},
	}
	for _, tc := range cases {
		se := tc.se
		if got := se.recordURL(tc.req); got != tc.want {
			t.Errorf("%s: url = %q, want %q", tc.name, got, tc.want)
		}
	}
}

// TestRequestTarget pins where the upstream leg dials: the destination the
// session stands in front of, except when the request names its own — an
// absolute URI — in which case the name goes, and a name without a port
// keeps the port the scheme gives it.
func TestRequestTarget(t *testing.T) {
	cases := []struct {
		name string
		se   session
		req  *http.Request
		want string
	}{
		{
			name: "origin form goes to the destination",
			se:   session{scheme: "http", dst: "10.99.0.2:80"},
			req:  reqHost("/x", "10.99.0.2"),
			want: "10.99.0.2:80",
		},
		{
			name: "an absolute URI goes where it names",
			se:   session{scheme: "http", dst: "10.99.0.2:80"},
			req:  reqAbs("http://10.99.0.2:8080/x"),
			want: "10.99.0.2:8080",
		},
		{
			name: "a name without a port keeps the scheme's port",
			se:   session{scheme: "http", dst: "10.99.0.2:80"},
			req:  reqAbs("http://10.99.0.2/x"),
			want: "10.99.0.2:80",
		},
		{
			name: "the https default stands for the https name",
			se:   session{scheme: "http", dst: "10.99.0.2:80"},
			req:  reqAbs("https://10.99.0.2/x"),
			want: "10.99.0.2:443",
		},
		{
			name: "an ipv6 name takes the port in brackets",
			se:   session{scheme: "http", dst: "[::1]:80"},
			req:  reqAbs("http://[::1]/x"),
			want: "[::1]:80",
		},
		{
			name: "the tls session honors the name as well",
			se:   session{scheme: "https", sni: "upstream.example", dst: "127.0.0.1:8443"},
			req:  reqAbs("https://127.0.0.1:8443/x"),
			want: "127.0.0.1:8443",
		},
		{
			name: "the tls session without a named port keeps the scheme's port",
			se:   session{scheme: "https", sni: "upstream.example", dst: "127.0.0.1:8443"},
			req:  reqAbs("https://127.0.0.1/x"),
			want: "127.0.0.1:443",
		},
		{
			name: "a scheme with no default port stands where the session stands",
			se:   session{scheme: "http", dst: "10.99.0.2:80"},
			req:  reqAbs("gopher://10.99.0.2/x"),
			want: "10.99.0.2:80",
		},
	}
	for _, tc := range cases {
		se := tc.se
		if got := se.requestTarget(tc.req); got != tc.want {
			t.Errorf("%s: target = %q, want %q", tc.name, got, tc.want)
		}
	}
}

func reqHost(path, host string) *http.Request {
	r, err := http.NewRequest("GET", path, nil)
	if err != nil {
		panic(err)
	}
	r.Host = host
	return r
}

func reqAbs(target string) *http.Request {
	r, err := http.NewRequest("GET", target, nil)
	if err != nil {
		panic(err)
	}
	return r
}
