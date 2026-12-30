package proxy

import (
	"net/url"
	"sort"
	"strings"
)

// MaskedMarker is what the record says where a credential's value used to
// be. The name stays, because "?key=<masked>" still says a key was sent and
// "?" alone does not.
const MaskedMarker = "<masked>"

// credentialHeaders are the header names that carry a credential. Values
// are never read: the record names the header, and that is what the report
// needs to say "this session sent a token to the address above it".
var credentialHeaders = map[string]bool{
	"authorization":       true,
	"cookie":              true,
	"private-token":       true,
	"x-api-key":           true,
	"proxy-authorization": true,
}

// secretParams are the query parameter names whose value is a secret. key,
// sig and code are broad, and over-reaching is affordable now that the
// consequence is one less-readable URL in a record: removing the parameter
// instead took the signature off a presigned URL and the key off a
// query-authenticated one.
var secretParams = map[string]bool{
	"token": true, "access_token": true, "refresh_token": true, "id_token": true,
	"api_key": true, "apikey": true, "key": true, "secret": true,
	"password": true, "passwd": true, "auth": true,
	"code": true, "sig": true, "signature": true, "x-api-key": true,
}

// CredentialHeaderNames returns the names of the transmitted headers that
// carry a credential, with their case as sent, sorted: the header map a Go
// server hands over loses the order they were sent in, and the record is
// read byte for byte, so the order is the one the reader can rely on. The
// values are never read: the report needs the name, and a name is not a
// copy of the secret.
func CredentialHeaderNames(header map[string][]string) []string {
	names := []string{}
	for name := range header {
		if credentialHeaders[strings.ToLower(name)] {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	return names
}

// SentHeaders is every header name that was transmitted, lowercased and
// sorted, duplicates included: the request is not rewritten, so this is what
// the origin received rather than evidence of what the proxy took out of it.
// host is passed separately because the request's Host is not in the header
// map a Go server hands over, and it was transmitted.
func SentHeaders(header map[string][]string, host string) []string {
	names := []string{}
	if host != "" {
		names = append(names, "host")
	}
	for name, values := range header {
		for range values {
			names = append(names, strings.ToLower(name))
		}
	}
	sort.Strings(names)
	return names
}

// MaskedURL returns the URL to write to a record, and the names of the query
// parameters whose value it no longer shows. One with no credential in its
// query is returned exactly as it arrived, byte for byte.
func MaskedURL(u string) (string, []string) {
	if u == "" || !strings.Contains(u, "?") {
		return u, nil
	}
	scheme, rest, _ := strings.Cut(u, "://")
	if scheme == "" {
		return u, nil
	}
	path, query, _ := cutQuery(rest)
	query, names := maskQuery(query)
	if len(names) == 0 {
		return u, nil
	}
	out := scheme + "://" + path + "?" + query
	if fragment := fragmentOf(u); fragment != "" {
		out += "#" + fragment
	}
	return out, names
}

// cutQuery splits an absolute-URL remainder ("host/path?query#fragment")
// into its path-plus-query head and its query, without touching the
// fragment and without re-encoding anything.
func cutQuery(rest string) (path, query, fragment string) {
	fragment = ""
	if i := strings.Index(rest, "#"); i >= 0 {
		fragment = rest[i+1:]
		rest = rest[:i]
	}
	if i := strings.Index(rest, "?"); i >= 0 {
		return rest[:i], rest[i+1:], fragment
	}
	return rest, "", fragment
}

func fragmentOf(u string) string {
	if i := strings.Index(u, "#"); i >= 0 {
		return u[i+1:]
	}
	return ""
}

// maskQuery masks the values of the credential parameters and returns the
// names it masked. The query is split the way it arrived: non-credential
// pairs are kept byte for byte, because re-encoding what is not a credential
// would put this function's spelling of the request into a record about the
// request — q=a+b arrives as q=a%2Bb.
func maskQuery(query string) (string, []string) {
	if query == "" {
		return query, nil
	}
	pairs := []string{}
	names := []string{}
	for _, pair := range strings.Split(query, "&") {
		name, sep, _ := strings.Cut(pair, "=")
		plain, err := url.PathUnescape(name)
		if err != nil {
			plain = name
		}
		if sep != "" && secretParams[strings.ToLower(plain)] {
			names = append(names, plain)
			pairs = append(pairs, name+"="+MaskedMarker)
		} else {
			pairs = append(pairs, pair)
		}
	}
	return strings.Join(pairs, "&"), names
}
