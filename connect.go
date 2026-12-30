package proxy

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"
)

// serveConnect is the guest's CONNECT, which this proxy answers the way a
// proxy answers it: the head that asked for it is consumed where it arrived,
// the destination is dialed, the 200 goes out — the one response this proxy
// ever writes itself — and the bytes follow, blind in both directions,
// because a CONNECT is a name the policy has answered and nothing the proxy
// is licensed to read.
func (se *session) serveConnect(host string, port int) {
	target := net.JoinHostPort(host, strconv.Itoa(port))
	timeout := se.s.cfg.DialTimeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	dialer := &net.Dialer{Timeout: timeout}
	up, err := dialer.Dial("tcp", target)
	if err != nil {
		se.recordError(fmt.Sprintf("reaching the upstream: %v", err))
		return
	}
	defer up.Close()
	if _, err := se.conn.Write([]byte("HTTP/1.1 200 Connection established\r\n\r\n")); err != nil {
		se.recordError(fmt.Sprintf("the guest went away before the tunnel was offered: %v", err))
		return
	}
	toUp := make(chan struct{})
	go func() {
		defer close(toUp)
		_, _ = io.Copy(up, se.conn)
		if c, ok := up.(interface{ CloseWrite() error }); ok {
			_ = c.CloseWrite()
		}
	}()
	_, _ = io.Copy(se.conn, up)
	_ = se.conn.Close()
	<-toUp
	se.recordConnect(host, port, up)
}

// recordConnect is the tunnel's record, written at the tunnel's end, in the
// shape the tunnel's 200 would have worn had it been a response the old
// writer read: method, status, the name as asked, the headers as sent, and
// the destination as dialed. The tunnel carried no body the record could
// see, and the record says nothing about what it carried.
func (se *session) recordConnect(host string, port int, up net.Conn) {
	url := "http://" + net.JoinHostPort(host, strconv.Itoa(port))
	maskedURL, maskedParams := MaskedURL(url)
	headers := connectHeadHeaders(se.head)

	rec := se.baseRecord(OutcomeIntercepted)
	rec.Server = up.RemoteAddr().String()
	rec.Method = "CONNECT"
	rec.URL = maskedURL
	rec.Status = int64Ptr(200)
	rec.CredentialHeaders = []string{}
	for _, name := range headers {
		if credentialHeaders[name] {
			rec.CredentialHeaders = append(rec.CredentialHeaders, name)
		}
	}
	rec.MaskedParams = maskedParams
	if rec.MaskedParams == nil {
		rec.MaskedParams = []string{}
	}
	rec.SentHeaders = headers
	if rec.SentHeaders == nil {
		rec.SentHeaders = []string{}
	}
	se.s.record(rec)
}

// connectHeadHeaders is every header the CONNECT sent, lowercased and
// sorted, the host included, because the host is what the origin received
// and the origin received it.
func connectHeadHeaders(head []byte) []string {
	end, ok := headEnd(head)
	if !ok {
		return nil
	}
	lines := bytes.Split(head[:end], []byte("\r\n"))
	if len(lines) < 2 {
		return nil
	}
	names := []string{}
	for _, line := range lines[1:] {
		name, _, ok := strings.Cut(string(line), ":")
		if !ok {
			continue
		}
		name = strings.ToLower(strings.TrimSpace(name))
		if name != "" {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	return names
}
