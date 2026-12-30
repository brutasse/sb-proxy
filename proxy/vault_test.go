package proxy

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"strings"
	"testing"
)

func TestVaultAddAndMint(t *testing.T) {
	v := NewVault()
	ph, err := v.Add("GITHUB_TOKEN", "the-value", HostScope{Unrestricted: true}, Locations{Header: true})
	if err != nil {
		t.Fatal(err)
	}
	if ph == "" || !strings.HasPrefix(ph, "sbproxy-ph-") || len(ph) != len("sbproxy-ph-")+32 {
		t.Errorf("placeholder shape = %q", ph)
	}
	// Two mints of the same name are not possible, and the shape is the
	// reason a client that computes a signature from the secret sees the
	// placeholder and fails, which is the model's contract.
	if _, err := v.Add("GITHUB_TOKEN", "again", HostScope{Unrestricted: true}, Locations{Header: true}); err == nil {
		t.Errorf("a second credential with the same name was accepted")
	}
	if _, err := v.Add("", "x", HostScope{Unrestricted: true}, Locations{Header: true}); err == nil {
		t.Errorf("a nameless credential was accepted")
	}
	if _, err := v.Add("NOWHERE", "x", HostScope{Unrestricted: true}, Locations{}); err == nil {
		t.Errorf("a credential that substitutes nowhere was accepted")
	}
}

func TestVaultSetAndRemove(t *testing.T) {
	v := NewVault()
	ph, _ := v.Add("TOKEN", "first", HostScope{Unrestricted: true}, Locations{Header: true})

	snap1 := v.Snapshot()
	if err := v.Set("TOKEN", "second"); err != nil {
		t.Fatal(err)
	}
	if err := v.Set("NOPE", "x"); err == nil {
		t.Errorf("setting an absent credential was accepted")
	}
	snap2 := v.Snapshot()

	sub := func(snap *vaultSnap, host string) string {
		active, detect := snap.subsFor(host, locHeader)
		return substituteValue("prefix "+ph+" suffix", active, detect, newSubResult())
	}
	if got := sub(snap1, ""); got != "prefix first suffix" {
		t.Errorf("the old snapshot rotated: %q", got)
	}
	if got := sub(snap2, ""); got != "prefix second suffix" {
		t.Errorf("the new snapshot kept the old value: %q", got)
	}

	v.Remove("TOKEN")
	snap3 := v.Snapshot()
	if len(snap3.creds) != 0 {
		t.Errorf("a removed credential is still frozen: %v", snap3.creds)
	}
	v.Remove("TOKEN") // idempotent
}

func TestVaultScoping(t *testing.T) {
	v := NewVault()
	ph, _ := v.Add("ONLY_HOSTS", "v", HostScope{Hosts: []string{"Example.COM"}}, Locations{Header: true})
	phBody, _ := v.Add("BODY_ONLY", "v", HostScope{Unrestricted: true}, Locations{Body: true})
	snap := v.Snapshot()

	if active, detect := snap.subsFor("example.com", locHeader); len(active) != 1 || len(detect) != 1 {
		t.Errorf("covered host: active %d, detect %d", len(active), len(detect))
	}
	if active, detect := snap.subsFor("other.com", locHeader); len(active) != 0 || len(detect) != 2 {
		t.Errorf("uncovered host: active %d, detect %d", len(active), len(detect))
	}
	// The body credential is not on in the header, and the header credential
	// is not on in the body: a location that is off is a location the
	// placeholder passes through, and the record says so.
	if active, detect := snap.subsFor("example.com", locBody); len(active) != 1 || len(detect) != 1 {
		t.Errorf("body location: active %d, detect %d", len(active), len(detect))
	}
	if active, detect := snap.subsFor("other.com", locBody); len(active) != 1 || len(detect) != 1 {
		// The body credential is still on here; only the header credential
		// falls to the detect list, for being out of its host scope.
		t.Errorf("body location, uncovered: active %d, detect %d", len(active), len(detect))
	}

	res := newSubResult()
	active, detect := snap.subsFor("other.com", locBody)
	got := substituteValue("x "+phBody+" y", active, detect, res)
	if got != "x v y" {
		t.Errorf("body substitution on an uncovered host: %q", got)
	}
	if len(res.injected) != 1 {
		t.Errorf("a body substitution outside its host scope was not marked injected: %v", res.injected)
	}
	active, detect = snap.subsFor("other.com", locHeader)
	got = substituteValue("x "+ph+" y", active, detect, res)
	if got != "x "+ph+" y" {
		t.Errorf("an uncovered header placeholder was substituted: %q", got)
	}
	if len(res.passed) != 1 {
		t.Errorf("the uncovered placeholder was not marked passed: %v", res.passed)
	}
}

func TestSubResultNames(t *testing.T) {
	res := newSubResult()
	res.injected["b"] = true
	res.injected["a"] = true
	res.passed["z"] = true
	if got, want := res.names(res.injected), []string{"a", "b"}; !equal(got, want) {
		t.Errorf("injected names = %v, want %v", got, want)
	}
	if got := res.names(map[string]bool{}); got != nil {
		t.Errorf("an empty name set is not nil: %v", got)
	}
}

func equal(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// leafPEM renders a minted leaf as the PEM pair AddClientCert takes.
func leafPEM(t *testing.T, leaf tls.Certificate) (string, string) {
	t.Helper()
	certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Certificate[0]}))
	der, err := x509.MarshalPKCS8PrivateKey(leaf.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	return certPEM, keyPEM
}

func TestVaultClientCert(t *testing.T) {
	ca, err := CAEnsure(t.TempDir(), CAParams{CommonName: "client CA", Organization: "test"})
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := ca.MintLeaf("client.example")
	if err != nil {
		t.Fatal(err)
	}
	certPEM, keyPEM := leafPEM(t, leaf)
	scope := HostScope{Hosts: []string{"upstream.example"}}

	v := NewVault()
	if err := v.AddClientCert("", certPEM, keyPEM, scope); err == nil {
		t.Error("a nameless client certificate was accepted")
	}
	if err := v.AddClientCert("cert", certPEM, "not a key", scope); err == nil {
		t.Error("a certificate that would not stand was accepted")
	}
	if err := v.AddClientCert("cert", certPEM, keyPEM, scope); err != nil {
		t.Fatal(err)
	}
	_, err = v.Add("TOKEN", "v", scope, Locations{Header: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := v.AddClientCert("TOKEN", certPEM, keyPEM, scope); err == nil {
		t.Error("a client certificate took a secret's name")
	}

	snap := v.Snapshot()
	// The covered host substitutes the secret and carries the certificate;
	// the other substitutes nothing, and the certificate never enters a
	// substitution list — not even as a pass-through, because it has no
	// placeholder to pass.
	if active, detect := snap.subsFor("upstream.example", locHeader); len(active) != 1 || len(detect) != 0 {
		t.Errorf("covered host: active %d, detect %d", len(active), len(detect))
	}
	if active, detect := snap.subsFor("other.com", locHeader); len(active) != 0 || len(detect) != 1 {
		t.Errorf("uncovered host: active %d, detect %d", len(active), len(detect))
	}
	if _, _, ok := snap.certFor("upstream.example"); !ok {
		t.Error("the covered host did not find its certificate")
	}
	if _, _, ok := snap.certFor("UPSTREAM.EXAMPLE"); !ok {
		t.Error("the scope match is case-sensitive")
	}
	if _, _, ok := snap.certFor("other.com"); ok {
		t.Error("the uncovered host found a certificate")
	}

	// The rotation stands on the connections that start after, the way the
	// secret's does.
	rotated, err := ca.MintLeaf("client-rotated.example")
	if err != nil {
		t.Fatal(err)
	}
	rotPEM, rotKey := leafPEM(t, rotated)
	if err := v.SetClientCert("cert", rotPEM, rotKey); err != nil {
		t.Fatal(err)
	}
	snap2 := v.Snapshot()
	if _, c, ok := snap2.certFor("upstream.example"); !ok || !bytes.Equal(c.Certificate[0], rotated.Certificate[0]) {
		t.Error("the rotation did not stand on the new snapshot")
	}
	if _, c, _ := snap.certFor("upstream.example"); !bytes.Equal(c.Certificate[0], leaf.Certificate[0]) {
		t.Error("the old snapshot rotated")
	}

	// The kind guards refuse the cross-wire rotation.
	if err := v.Set("cert", "x"); err == nil {
		t.Error("Set took a client certificate's value")
	}
	if err := v.SetClientCert("TOKEN", rotPEM, rotKey); err == nil {
		t.Error("SetClientCert took a secret's name")
	}
	v.Remove("cert")
	if _, _, ok := v.Snapshot().certFor("upstream.example"); ok {
		t.Error("a removed certificate still stands")
	}
}
