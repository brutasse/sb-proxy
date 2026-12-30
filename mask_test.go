package proxy

import (
	"reflect"
	"testing"
)

func TestMaskedURL(t *testing.T) {
	cases := []struct {
		name   string
		url    string
		want   string
		params []string
	}{
		{"no query", "https://example.com/path", "https://example.com/path", nil},
		{"no credential", "https://example.com/path?a=1&b=2", "https://example.com/path?a=1&b=2", nil},
		{"one credential", "https://example.com/path?key=secret", "https://example.com/path?key=<masked>", []string{"key"}},
		{"several, others byte for byte",
			"https://example.com/path?x=1&token=t%3Dv&y=2",
			"https://example.com/path?x=1&token=<masked>&y=2",
			[]string{"token"}},
		{"plus is not re-encoded", "https://example.com/q?q=a+b", "https://example.com/q?q=a+b", nil},
		{"fragment kept", "https://example.com/p?api_key=k#section", "https://example.com/p?api_key=<masked>#section", []string{"api_key"}},
		{"encoded name decoded", "https://example.com/p?%72efresh_token=r", "https://example.com/p?%72efresh_token=<masked>", []string{"refresh_token"}},
		{"name without value is not a credential", "https://example.com/p?token", "https://example.com/p?token", nil},
		{"no scheme is left alone", "path?key=x", "path?key=x", nil},
		{"sig and code are broad", "https://example.com/p?sig=s&code=c", "https://example.com/p?sig=<masked>&code=<masked>", []string{"sig", "code"}},
	}
	for _, c := range cases {
		got, names := MaskedURL(c.url)
		if got != c.want || !reflect.DeepEqual(names, c.params) {
			t.Errorf("%s:\n got %q, %v\nwant %q, %v", c.name, got, names, c.want, c.params)
		}
	}
}

func TestCredentialAndSentHeaders(t *testing.T) {
	header := map[string][]string{
		"Authorization":       {"Bearer x"},
		"Cookie":              {"a=b", "c=d"},
		"Accept":              {"text/html"},
		"X-Api-Key":           {"k"},
		"Private-Token":       {"t"},
		"Proxy-Authorization": {"Basic x"},
		"User-Agent":          {"ua"},
	}
	want := []string{"Authorization", "Cookie", "Private-Token", "Proxy-Authorization", "X-Api-Key"}
	got := CredentialHeaderNames(header)
	if !reflect.DeepEqual(got, want) {
		t.Errorf("credential headers = %v, want %v (case as sent, sorted)", got, want)
	}
	sent := SentHeaders(header, "Example.com")
	// host lowercased, duplicates included, sorted
	wantSent := []string{"accept", "authorization", "cookie", "host", "private-token", "proxy-authorization", "user-agent", "x-api-key", "cookie"}
	if !reflect.DeepEqual(sent, sorted(wantSent)) {
		t.Errorf("sent headers = %v, want %v", sent, sorted(wantSent))
	}
	if len(sent) != 9 {
		t.Errorf("sent headers length = %d, want 9 (cookie twice)", len(sent))
	}
}

func sorted(in []string) []string {
	out := append([]string{}, in...)
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j] < out[j-1]; j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out
}
