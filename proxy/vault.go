package proxy

import (
	cryptorand "crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
)

// Which part of an outbound request a substitution fires in. A location is
// a property of the credential's use, not of the request: the same host can
// be served with a header-only credential and a body-only one at once.
const (
	locHeader = iota
	locBody
)

// Vault is the collection of credentials one sandbox's traffic may carry.
// It implements the placeholder model: the sandbox's environment holds an
// opaque placeholder, the real value lives only here, and the substitution
// happens at egress — in the request headers and, when the credential says
// so, the request body, outbound only. A client that computes a signature
// from the secret, or validates its format before sending, sees the
// placeholder and fails: that is the model's contract, and it is the reason
// the placeholder is opaque rather than shaped like the value it stands for.
type Vault struct {
	mu    sync.RWMutex
	creds map[string]*credential
}

// Locations says which parts of an outbound request the secret is
// substituted into. Both false is refused: a credential that substitutes
// nowhere is a credential that only leaks a placeholder.
type Locations struct {
	Header bool
	Body   bool
}

// HostScope says which outbound hosts the secret is substituted for. It
// scopes where substitution happens, not which requests are allowed: a
// request the proxy refuses never reaches a substitution, and a request to a
// host outside this scope goes out carrying the placeholder literally,
// which the record names as a pass-through.
type HostScope struct {
	// Unrestricted covers every host, for the caller that reaches domains
	// it cannot enumerate in advance.
	Unrestricted bool
	// Hosts is the exact list, case-insensitive on match.
	Hosts []string
}

type credential struct {
	name        string
	placeholder string
	value       string
	scope       HostScope
	loc         Locations
	kind        int
	cert        tls.Certificate
}

const (
	kindSecret = iota
	kindClientCert
)

// NewVault makes an empty vault.
func NewVault() *Vault {
	return &Vault{creds: map[string]*credential{}}
}

// Add registers one credential and returns the placeholder the consumer
// puts in the sandbox's environment under the credential's name. The name
// must be unique in the vault; the value never leaves the library except
// as the effect of a substitution on an outbound request.
func (v *Vault) Add(name, value string, scope HostScope, loc Locations) (string, error) {
	if name == "" {
		return "", errors.New("a credential needs the name its environment variable carries")
	}
	if !loc.Header && !loc.Body {
		return "", fmt.Errorf("%s: a credential must substitute somewhere; header and body are both off", name)
	}
	placeholder, err := mintPlaceholder()
	if err != nil {
		return "", err
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if _, taken := v.creds[name]; taken {
		return "", fmt.Errorf("%s: the name is already taken in this vault", name)
	}
	v.creds[name] = &credential{name: name, placeholder: placeholder, value: value, scope: scope, loc: loc}
	return placeholder, nil
}

// AddClientCert registers the upstream leg's client certificate under name,
// scoped like a secret but without a placeholder: the certificate is a fact
// of the transport, not something the sandbox's request carries, so the
// vault holds it and the proxy presents it. The pair is parsed here, because
// a certificate that would not stand is known at registration, not at the
// dial that fails on it.
func (v *Vault) AddClientCert(name, certPEM, keyPEM string, scope HostScope) error {
	if name == "" {
		return errors.New("a credential needs the name its environment variable carries")
	}
	cert, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
	if err != nil {
		return fmt.Errorf("%s: the client certificate would not stand: %v", name, err)
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if _, taken := v.creds[name]; taken {
		return fmt.Errorf("%s: the name is already taken in this vault", name)
	}
	v.creds[name] = &credential{name: name, scope: scope, kind: kindClientCert, cert: cert}
	return nil
}

// Set replaces a credential's value, live. Running connections keep the
// snapshot they took when they started; the new value applies to the
// connections that start after, which is the rotation contract — no
// connection mixes two vault versions.
func (v *Vault) Set(name, value string) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	c, ok := v.creds[name]
	if !ok {
		return fmt.Errorf("%s: no such credential in this vault", name)
	}
	if c.kind != kindSecret {
		return fmt.Errorf("%s: a client certificate is replaced with SetClientCert", name)
	}
	c.value = value
	return nil
}

// SetClientCert rotates a registered client certificate, live, under the
// same rotation contract as Set: the new pair stands on the connections
// that start after, and no connection mixes two versions.
func (v *Vault) SetClientCert(name, certPEM, keyPEM string) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	c, ok := v.creds[name]
	if !ok {
		return fmt.Errorf("%s: no such credential in this vault", name)
	}
	if c.kind != kindClientCert {
		return fmt.Errorf("%s: a secret is replaced with Set", name)
	}
	cert, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
	if err != nil {
		return fmt.Errorf("%s: the client certificate would not stand: %v", name, err)
	}
	c.cert = cert
	return nil
}

// Remove drops a credential. Its placeholder stops substituting for the
// connections that start after: a removed secret's placeholder goes out
// literally from then on, the way the docs' disabled credential behaves.
func (v *Vault) Remove(name string) {
	v.mu.Lock()
	defer v.mu.Unlock()
	delete(v.creds, name)
}

// Snapshot freezes the vault's credential set for one connection. The
// connection holds this snapshot for its whole life — rotation and removal
// take effect on the connections that start after it, and no connection
// mixes values from two vault versions. Where a frozen credential applies
// is still a question of the request it meets: a keep-alive connection can
// name a different host on every request, so the host and location checks
// run per request over the frozen set, here.
func (v *Vault) Snapshot() *vaultSnap {
	v.mu.RLock()
	defer v.mu.RUnlock()
	snap := &vaultSnap{creds: make([]frozenCred, 0, len(v.creds))}
	for _, c := range v.creds {
		snap.creds = append(snap.creds, frozenCred{
			name: c.name, placeholder: c.placeholder, value: c.value,
			scope: c.scope, loc: c.loc,
			kind: c.kind, cert: c.cert,
		})
	}
	return snap
}

type vaultSnap struct{ creds []frozenCred }

type frozenCred struct {
	name        string
	placeholder string
	value       string
	scope       HostScope
	loc         Locations
	kind        int
	cert        tls.Certificate
}

// certFor is the snapshot's answer to "does this upstream leg stand behind
// a client certificate": the entry whose scope covers host, or nothing. A
// certificate is transport, not substitution, so the entry it returns is
// never part of a substitution list.
func (v *vaultSnap) certFor(host string) (string, tls.Certificate, bool) {
	if v == nil {
		return "", tls.Certificate{}, false
	}
	for _, c := range v.creds {
		if c.kind != kindClientCert {
			continue
		}
		if hostInScope(host, c.scope) {
			return c.name, c.cert, true
		}
	}
	return "", tls.Certificate{}, false
}

// hostInScope says whether host stands in scope, case-insensitively.
func hostInScope(host string, scope HostScope) bool {
	if scope.Unrestricted {
		return true
	}
	for _, h := range scope.Hosts {
		if strings.EqualFold(h, host) {
			return true
		}
	}
	return false
}

// subsFor splits the frozen set for one request to host, at one location,
// into the entries that substitute (active) and the rest (detect). The
// detect list is not optional: a placeholder that reaches a host or a
// location its credential does not cover went out literally, and the
// record names it as a pass-through rather than letting it pass unremarked.
func (v *vaultSnap) subsFor(host string, loc int) (active, detect []subEntry) {
	if v == nil {
		return nil, nil
	}
	for _, c := range v.creds {
		if c.kind != kindSecret {
			continue
		}
		entry := subEntry{name: c.name, placeholder: c.placeholder, value: c.value}
		if hostInScope(host, c.scope) && ((loc == locHeader && c.loc.Header) || (loc == locBody && c.loc.Body)) {
			active = append(active, entry)
		} else {
			detect = append(detect, entry)
		}
	}
	return active, detect
}

type subEntry struct {
	name        string
	placeholder string
	value       string
}

// subResult carries the names a request's substitution fired, per location
// the request actually used. Names, never values or placeholders.
type subResult struct {
	injected map[string]bool
	passed   map[string]bool
}

func newSubResult() *subResult {
	return &subResult{injected: map[string]bool{}, passed: map[string]bool{}}
}

func (r *subResult) names(set map[string]bool) []string {
	if len(set) == 0 {
		return nil
	}
	out := make([]string, 0, len(set))
	for name := range set {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

// mintPlaceholder draws the opaque stand-in from the host's entropy. A host
// that cannot draw bytes does not mint placeholders: an unguessable
// placeholder is the whole reason a client that never sees the value is
// safe.
func mintPlaceholder() (string, error) {
	var b [16]byte
	if _, err := cryptorand.Read(b[:]); err != nil {
		return "", fmt.Errorf("drawing the placeholder: %w", err)
	}
	return "sbproxy-ph-" + hex.EncodeToString(b[:]), nil
}
