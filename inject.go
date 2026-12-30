package proxy

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"hash"
	"io"
	"strings"
)

// injectHeaders substitutes the active placeholders in the request's header
// values, in place: the values Go's server parsed are the values the forward
// writes, so the substitution here is the substitution on the wire. The
// credential list the record carries is built from the same pass.
func (se *session) injectHeaders(header map[string][]string, host string, res *subResult) {
	if se.snap == nil || len(se.snap.creds) == 0 {
		return
	}
	active, detect := se.snap.subsFor(host, locHeader)
	for _, values := range header {
		for i, value := range values {
			values[i] = substituteValue(value, active, detect, res)
		}
	}
}

// substituteValue replaces every active placeholder with its value and marks
// the detect-only placeholders it left: those went out literally, and the
// record says so. Substitution first, then the pass-through check, because a
// substituted placeholder is no longer there to be mistaken for one that
// passed.
func substituteValue(text string, active, detect []subEntry, res *subResult) string {
	for _, e := range active {
		if strings.Contains(text, e.placeholder) {
			res.injected[e.name] = true
			text = strings.ReplaceAll(text, e.placeholder, e.value)
		}
	}
	for _, e := range detect {
		if strings.Contains(text, e.placeholder) {
			res.passed[e.name] = true
		}
	}
	return text
}

// bodyReader is the request body on its way out: it substitutes the active
// placeholders, marks the detect-only ones, sizes the body as the client
// sent it, and hashes the first HashCap bytes of what the client sent. The
// hash covers the wire bytes, not the substituted stream — the record
// describes the sandbox's traffic, and a secret's value is not part of it —
// so it never depends on the vault's state or the substitution's effect.
//
// A Read boundary can fall inside a placeholder, which is why the reader
// keeps a tail it cannot yet rule out: at most longestPlaceholder-1 bytes
// may be held back from the output between reads. At end of stream the tail
// is what it is: literal bytes, flushed as they are.
//
// A compressed request body is one the scanner cannot see into: it is
// forwarded untouched and sized and hashed as compressed bytes, with no
// substitution and no pass-through mark, because the placeholder is not in
// the bytes on the wire.
type bodyReader struct {
	src    io.Reader
	active []subEntry
	detect []subEntry
	res    *subResult
	cap    int
	// retain is how many bytes of the buffer's tail may still be the head
	// of a placeholder: one less than the longest placeholder frozen for
	// this body.
	retain int

	buf   []byte
	pend  []byte
	chunk []byte
	eof   bool
	fail  error

	h      hash.Hash
	hashed int64
	total  int64
}

// newBodyReader wraps one request's body for the host it is going to, or
// reports that there is no body to wrap. The wrap exists for the record as
// much as for the vault: the size comes from the header but the hash and
// the count come from the bytes, and a body nobody reads is a body the
// record cannot size honestly.
func (se *session) newBodyReader(host string) *bodyReader {
	if se.body == nil {
		return nil
	}
	var active, detect []subEntry
	if se.snap != nil {
		active, detect = se.snap.subsFor(host, locBody)
	}
	r := &bodyReader{
		src:    se.body,
		active: active,
		detect: detect,
		res:    se.subRes,
		cap:    se.s.cfg.HashCap,
		chunk:  make([]byte, 32<<10),
		h:      sha256.New(),
	}
	for _, e := range append(append([]subEntry{}, active...), detect...) {
		if len(e.placeholder) > r.retain+1 {
			r.retain = len(e.placeholder) - 1
		}
	}
	return r
}

func (r *bodyReader) Read(p []byte) (int, error) {
	n := 0
	for n < len(p) {
		if len(r.pend) > 0 {
			c := copy(p[n:], r.pend)
			n += c
			r.pend = r.pend[c:]
			continue
		}
		if len(r.buf) == 0 {
			if err := r.fill(); err != nil {
				return n, err
			}
			if len(r.buf) == 0 {
				if r.fail != nil {
					return n, r.fail
				}
				if r.eof {
					if n > 0 {
						return n, nil
					}
					return 0, io.EOF
				}
				// Nothing read and no error: the bytes are on the way, and
				// the source will say so when they are not.
				continue
			}
		}
		at, entry, isDetect := r.match(r.buf)
		if at >= 0 {
			// The prefix before the match goes out first; when it does not
			// all fit, the rest goes out on the next Read, and the match
			// is found again where it stands then.
			if c := copy(p[n:], r.buf[:at]); c < at {
				n += c
				r.buf = r.buf[c:]
				return n, nil
			}
			n += at
			r.buf = r.buf[at:]
			if isDetect {
				// Not covered here: it goes out literally, and the record
				// names it. The placeholder's bytes stay in the buffer
				// until they are written, one Read at a time like any
				// other bytes.
				r.res.passed[entry.name] = true
				tail := r.buf[:len(entry.placeholder)]
				c := copy(p[n:], tail)
				n += c
				r.buf = r.buf[c:]
			} else {
				r.res.injected[entry.name] = true
				value := []byte(entry.value)
				c := copy(p[n:], value)
				n += c
				r.pend = value[c:]
				r.buf = r.buf[len(entry.placeholder):]
			}
			continue
		}
		if r.eof {
			old := len(r.buf)
			c := copy(p[n:], r.buf)
			n += c
			r.buf = r.buf[c:]
			if c < old {
				return n, nil
			}
			continue
		}
		// The tail within retain bytes of the end may still be the head of
		// a placeholder, so only the rest may go out; the rest of the
		// stream decides about it, or the end of the stream does.
		safe := len(r.buf) - r.retain
		if safe <= 0 {
			if err := r.fill(); err != nil {
				return n, err
			}
			continue
		}
		c := copy(p[n:], r.buf[:safe])
		n += c
		r.buf = r.buf[c:]
	}
	return n, nil
}

// fill reads one chunk from the source, accounting the bytes for the size
// and the hash before any substitution can happen to them.
func (r *bodyReader) fill() error {
	if r.eof {
		return nil
	}
	n, err := r.src.Read(r.chunk)
	r.total += int64(n)
	if r.hashed < int64(r.cap) {
		take := r.chunk[:n]
		if want := int64(r.cap) - r.hashed; int64(len(take)) > want {
			take = take[:want]
		}
		_, _ = r.h.Write(take)
		r.hashed += int64(len(take))
	}
	if n > 0 {
		r.buf = append(r.buf, r.chunk[:n]...)
	}
	if err == io.EOF {
		r.eof = true
		return nil
	}
	if err != nil {
		r.fail = err
		r.eof = true
		return err
	}
	return nil
}

// match finds the earliest placeholder in b, active or detect, and says
// which it was. Active wins a tie on position: the substitution is the
// intent, and the placeholders are random enough that one sitting inside
// another is not a case worth more than a deterministic answer.
func (r *bodyReader) match(b []byte) (int, subEntry, bool) {
	at, entry, isDetect := -1, subEntry{}, false
	for _, e := range r.active {
		if i := bytes.Index(b, []byte(e.placeholder)); i >= 0 && (at < 0 || i < at) {
			at, entry, isDetect = i, e, false
		}
	}
	for _, e := range r.detect {
		if i := bytes.Index(b, []byte(e.placeholder)); i >= 0 && (at < 0 || i < at) {
			at, entry, isDetect = i, e, true
		}
	}
	return at, entry, isDetect
}

// hash returns the SHA256 of what the hash covers, for the record.
func (r *bodyReader) hash() string {
	return hex.EncodeToString(r.h.Sum(nil))
}

// finish is the record's answer to "what did the body carry": the size as
// the client sent it, the count the hash covers, and whether more was sent
// than was hashed. All nil or zero together is the body that was never
// there, which the record leaves out rather than naming empty.
func (r *bodyReader) finish(declared int64) (total *int64, hashed int64, sha *string, truncated *bool) {
	if declared > 0 {
		v := declared
		total = &v
	} else if r.total > 0 {
		v := r.total
		total = &v
	}
	if total == nil {
		return nil, 0, nil, nil
	}
	if r.hashed > 0 {
		h := r.hash()
		v := r.hashed
		sha = &h
		hashed = v
	}
	if r.hashed < *total {
		v := true
		truncated = &v
	}
	return total, hashed, sha, truncated
}

// chunkedWriter frames a stream as chunked, for a body whose post-
// substitution length the proxy cannot know before it has sent it.
type chunkedWriter struct {
	w   *bufio.Writer
	src io.Reader
	buf []byte
}

func (c *chunkedWriter) run() error {
	for {
		n, err := c.src.Read(c.buf)
		if n > 0 {
			if _, werr := c.w.WriteString(chunkSizeLine(n)); werr != nil {
				return werr
			}
			if _, werr := c.w.Write(c.buf[:n]); werr != nil {
				return werr
			}
			if _, werr := c.w.WriteString("\r\n"); werr != nil {
				return werr
			}
		}
		if err == io.EOF {
			if _, werr := c.w.WriteString("0\r\n\r\n"); werr != nil {
				return werr
			}
			return c.w.Flush()
		}
		if err != nil {
			return err
		}
	}
}

func chunkSizeLine(n int) string {
	const hexdigits = "0123456789abcdef"
	out := []byte{}
	for n > 0 {
		out = append([]byte{hexdigits[n&0xF]}, out...)
		n >>= 4
	}
	return string(out) + "\r\n"
}
