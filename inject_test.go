package proxy

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"strings"
	"testing"
)

func testBodyReader(src io.Reader, active, detect []subEntry, res *subResult, cap int) *bodyReader {
	r := &bodyReader{
		src:    src,
		active: active,
		detect: detect,
		res:    res,
		cap:    cap,
		chunk:  make([]byte, 7), // small on purpose: the boundaries are the case
		h:      sha256.New(),
	}
	for _, e := range append(append([]subEntry{}, active...), detect...) {
		if len(e.placeholder) > r.retain+1 {
			r.retain = len(e.placeholder) - 1
		}
	}
	return r
}

func readAll(t *testing.T, r io.Reader, p int) (string, error) {
	t.Helper()
	var out strings.Builder
	buf := make([]byte, p)
	var lastErr error
	for {
		n, err := r.Read(buf)
		out.Write(buf[:n])
		if err == io.EOF {
			break
		}
		if err != nil {
			lastErr = err
			break
		}
		if n == 0 {
			t.Fatalf("a zero read with no error")
		}
	}
	return out.String(), lastErr
}

func TestBodyReaderSubstitution(t *testing.T) {
	active := []subEntry{{name: "TOKEN", placeholder: "sbproxy-ph-000102030405060708090a0b0c0d0e0f", value: "real-token-value"}}
	body := "pre " + active[0].placeholder + " post"

	for _, psize := range []int{1, 2, 7, 16, 4096} {
		res := newSubResult()
		br := testBodyReader(strings.NewReader(body), active, nil, res, 4096)
		got, err := readAll(t, br, psize)
		if err != nil {
			t.Fatalf("psize %d: %v", psize, err)
		}
		if got != "pre real-token-value post" {
			t.Errorf("psize %d: out = %q", psize, got)
		}
		if len(res.injected) != 1 || !res.injected["TOKEN"] {
			t.Errorf("psize %d: the injection was not marked: %v", psize, res.injected)
		}
	}
}

func TestBodyReaderPassThrough(t *testing.T) {
	detect := []subEntry{{name: "HIDDEN", placeholder: "sbproxy-ph-ffffffffffffffffffffffffffffffff"}}
	body := "x " + detect[0].placeholder + " y"
	res := newSubResult()
	br := testBodyReader(strings.NewReader(body), nil, detect, res, 4096)
	got, err := readAll(t, br, 3)
	if err != nil {
		t.Fatal(err)
	}
	if got != body {
		t.Errorf("the uncovered placeholder was not left literal: %q", got)
	}
	if len(res.passed) != 1 || !res.passed["HIDDEN"] {
		t.Errorf("the pass-through was not marked: %v", res.passed)
	}
}

func TestBodyReaderPlaceholderAtEnd(t *testing.T) {
	active := []subEntry{{name: "TOKEN", placeholder: "ph-ph-ph", value: "V"}}
	res := newSubResult()
	// The placeholder is the whole tail, and the stream ends on its last
	// byte: it must still be substituted, not flushed as a false literal.
	br := testBodyReader(strings.NewReader("abc"+active[0].placeholder), active, nil, res, 4096)
	got, err := readAll(t, br, 2)
	if err != nil {
		t.Fatal(err)
	}
	if got != "abcV" {
		t.Errorf("tail placeholder = %q", got)
	}
	if !res.injected["TOKEN"] {
		t.Errorf("the tail substitution was not marked")
	}
}

func TestBodyReaderPartialPlaceholderAtEOF(t *testing.T) {
	active := []subEntry{{name: "TOKEN", placeholder: "ph-ph-ph", value: "V"}}
	res := newSubResult()
	// The stream ends inside what looks like the head of a placeholder:
	// at the end of the stream it is literal bytes, and it is flushed as
	// such rather than held for bytes that will not come.
	br := testBodyReader(strings.NewReader("abcph-ph"), active, nil, res, 4096)
	got, err := readAll(t, br, 2)
	if err != nil {
		t.Fatal(err)
	}
	if got != "abcph-ph" {
		t.Errorf("partial placeholder = %q", got)
	}
}

func TestBodyReaderSizeAndHash(t *testing.T) {
	body := strings.Repeat("x", 100)
	br := testBodyReader(strings.NewReader(body), nil, nil, newSubResult(), 4096)
	if _, err := readAll(t, br, 31); err != nil {
		t.Fatal(err)
	}
	total, hashed, sha, truncated := br.finish(-1)
	if total == nil || *total != 100 {
		t.Errorf("total = %v, want 100", total)
	}
	if hashed != 100 {
		t.Errorf("hashed = %d, want 100", hashed)
	}
	sum := sha256.Sum256([]byte(body))
	if sha == nil || *sha != hex.EncodeToString(sum[:]) {
		t.Errorf("sha = %v, want %s", sha, hex.EncodeToString(sum[:]))
	}
	if truncated != nil {
		t.Errorf("truncated = %v, want nil", *truncated)
	}
}

func TestBodyReaderHashCap(t *testing.T) {
	body := strings.Repeat("y", 100)
	br := testBodyReader(strings.NewReader(body), nil, nil, newSubResult(), 10)
	if _, err := readAll(t, br, 7); err != nil {
		t.Fatal(err)
	}
	total, hashed, sha, truncated := br.finish(-1)
	if total == nil || *total != 100 {
		t.Errorf("total = %v", total)
	}
	if hashed != 10 {
		t.Errorf("hashed = %d, want 10", hashed)
	}
	sum := sha256.Sum256([]byte("yyyyyyyyyy"))
	if sha == nil || *sha != hex.EncodeToString(sum[:]) {
		t.Errorf("sha covers the wrong bytes")
	}
	if truncated == nil || !*truncated {
		t.Errorf("truncated = %v, want true", truncated)
	}
}

func TestBodyReaderDeclaredSize(t *testing.T) {
	body := strings.Repeat("z", 50)
	br := testBodyReader(strings.NewReader(body), nil, nil, newSubResult(), 4096)
	if _, err := readAll(t, br, 13); err != nil {
		t.Fatal(err)
	}
	// The declared size wins over the read size, the way the record has
	// always said it: the header is the size.
	total, _, _, _ := br.finish(50)
	if total == nil || *total != 50 {
		t.Errorf("total = %v, want the declared 50", total)
	}
	// A client that declared more than it sent: the size is still the
	// declaration, and the hash covers what arrived, which is less.
	br2 := testBodyReader(strings.NewReader(body), nil, nil, newSubResult(), 4096)
	if _, err := readAll(t, br2, 13); err != nil {
		t.Fatal(err)
	}
	total, _, _, truncated := br2.finish(100)
	if total == nil || *total != 100 {
		t.Errorf("lying client total = %v", total)
	}
	if truncated == nil || !*truncated {
		t.Errorf("the short body is not truncated")
	}
}

func TestBodyReaderNoBody(t *testing.T) {
	br := testBodyReader(strings.NewReader(""), nil, nil, newSubResult(), 4096)
	total, _, _, _ := br.finish(0)
	if total != nil {
		t.Errorf("a body that was never there is not absent: %v", *total)
	}
}

func TestBodyReaderReadError(t *testing.T) {
	errBoom := errors.New("boom")
	br := testBodyReader(io.MultiReader(strings.NewReader("abc"), errReader{err: errBoom}), nil, nil, newSubResult(), 4096)
	_, err := readAll(t, br, 2)
	if !errors.Is(err, errBoom) {
		t.Errorf("the read error did not come through: %v", err)
	}
}

type errReader struct{ err error }

func (e errReader) Read(p []byte) (int, error) {
	return 0, e.err
}

func TestChunkedWriter(t *testing.T) {
	// The framing the origin must see: size, bytes, CRLF, per chunk, and
	// the zero chunk that ends it. The small source buffer keeps the chunks
	// small on purpose.
	var raw bytes.Buffer
	cw := &chunkedWriter{w: bufio.NewWriter(&raw), src: strings.NewReader("hello world"), buf: make([]byte, 4)}
	if err := cw.run(); err != nil {
		t.Fatal(err)
	}
	want := "4\r\nhell\r\n4\r\no wo\r\n3\r\nrld\r\n0\r\n\r\n"
	if raw.String() != want {
		t.Errorf("chunked framing:\n got %q\nwant %q", raw.String(), want)
	}
}
