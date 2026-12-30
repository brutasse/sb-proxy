package proxy

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	cryptorand "crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// CA is the authority the proxy signs with, and the leaves it mints for the
// names a connection asks for. It is loaded from or written to a
// certificate directory, in the file layout mitmproxy 12 uses, so an
// authority a previous build created keeps signing after the upgrade — a
// proxy that silently generated a second one stops matching the certificate
// every client that pinned the first is using, and the failure arrives as
// certificate errors rather than as a report.
//
// The layout, as mitmproxy writes it:
//
//	mitmproxy-ca.pem       the CA certificate and private key, concatenated
//	mitmproxy-ca-cert.pem  the certificate only
//
// Both directions are kept: this library loads a store mitmproxy wrote, and
// mitmproxy loads a store this library wrote, so the two builds can share a
// host's authority without re-pinning.
type CA struct {
	cert *x509.Certificate
	key  any // crypto.Signer
	der  []byte

	mu     sync.Mutex
	leaves map[string]cachedLeaf
}

type cachedLeaf struct {
	cert    tls.Certificate
	expires time.Time
}

// CAParams is what a generated authority calls itself. The common name is
// what a person sees in `openssl x509 -subject` when a sandbox reports an
// unexpected issuer, so it says what the certificate is for rather than
// being a tool's default.
type CAParams struct {
	CommonName   string
	Organization string
	// Validity of the generated CA. Zero means the default.
	Validity time.Duration
}

const (
	// caFile is the store's one file: certificate and key, in the shape
	// mitmproxy's CertStore reads and writes.
	caFile = "mitmproxy-ca.pem"
	// caCertFile is the public half, the file a sandbox is told to trust.
	caCertFile = "mitmproxy-ca-cert.pem"

	// caValidityDefault keeps a generated authority past the reach of a
	// rotation: it is created once, before any request has to arrive for
	// it to exist, and it stays the same after.
	caValidityDefault = 20 * 365 * 24 * time.Hour
	// leafTTL is how long an issued SNI leaf stays valid; renewing an hour
	// early means a slow cache never serves a dead cert.
	leafTTL      = 24 * time.Hour
	leafRenewAge = time.Hour
)

// CAEnsure loads the authority in dir, or creates it there when it is not.
// An existing certificate wins over the parameters: a second authority would
// invalidate every sandbox that trusts the first.
func CAEnsure(dir string, params CAParams) (*CA, error) {
	if ca, err := CALoad(dir); err == nil {
		return ca, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if params.CommonName == "" {
		return nil, errors.New("no CA in the directory and no common name to generate one with")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("the certificate directory %s could not be made: %w", dir, err)
	}
	_ = os.Chmod(dir, 0o700)
	validity := params.Validity
	if validity <= 0 {
		validity = caValidityDefault
	}
	key, err := rsa.GenerateKey(cryptorand.Reader, 2048)
	if err != nil {
		return nil, fmt.Errorf("generating the CA key: %w", err)
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: params.CommonName, Organization: []string{params.Organization}},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(validity),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(cryptorand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return nil, fmt.Errorf("creating the CA certificate: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	ca := &CA{cert: cert, key: key, der: der, leaves: map[string]cachedLeaf{}}
	keyPEM, err := marshalKey(key)
	if err != nil {
		return nil, fmt.Errorf("the CA key could not be written to PEM: %w", err)
	}
	body := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	body = append(body, keyPEM...)
	if err := os.WriteFile(filepath.Join(dir, caFile), body, 0o600); err != nil {
		return nil, fmt.Errorf("the CA could not be written to %s: %w", filepath.Join(dir, caFile), err)
	}
	if err := os.WriteFile(filepath.Join(dir, caCertFile), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		return nil, fmt.Errorf("the CA certificate could not be written to %s: %w", filepath.Join(dir, caCertFile), err)
	}
	return ca, nil
}

// CALoad reads the authority from dir. A certificate without its key signs
// nothing, and a key without a certificate has nothing to sign: either half
// missing is a refusal, not a guess.
func CALoad(dir string) (*CA, error) {
	body, err := os.ReadFile(filepath.Join(dir, caFile))
	if err != nil {
		return nil, err
	}
	var certDER, keyBytes []byte
	for rest := body; ; {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		switch block.Type {
		case "CERTIFICATE":
			if certDER == nil {
				certDER = block.Bytes
			}
		case "PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY":
			if keyBytes == nil {
				keyBytes = pem.EncodeToMemory(block)
			}
		}
	}
	if certDER == nil || keyBytes == nil {
		return nil, fmt.Errorf("%s holds no certificate or no key: a certificate without its key signs nothing", filepath.Join(dir, caFile))
	}
	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		return nil, fmt.Errorf("%s does not parse as a certificate: %w", caFile, err)
	}
	if !cert.IsCA {
		return nil, fmt.Errorf("%s is not a certificate authority: leaves it signs would not verify", caFile)
	}
	key, err := parseKey(keyBytes)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", caFile, err)
	}
	// The key must match the certificate: a store whose halves disagree
	// signs leaves the certificate will not stand behind.
	if !keyMatches(cert, key) {
		return nil, fmt.Errorf("%s: the key does not match the certificate", caFile)
	}
	return &CA{cert: cert, key: key, der: certDER, leaves: map[string]cachedLeaf{}}, nil
}

// CertPEM is the public half: what a consumer publishes where a sandbox can
// read it. The key never leaves the certificate directory.
func (ca *CA) CertPEM() []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.der})
}

// Fingerprint is the SHA-256 of the certificate in the shape openssl prints
// it: what a person compares against `openssl x509 -noout -fingerprint -sha256`.
func (ca *CA) Fingerprint() string {
	return fingerprintOf(ca.der)
}

// fingerprintOf is the SHA-256 of a certificate's DER, colon-hex and upper
// case, the shape `openssl x509 -fingerprint -sha256` prints.
func fingerprintOf(der []byte) string {
	sum := sha256.Sum256(der)
	pairs := make([]string, len(sum))
	for at, b := range sum {
		pairs[at] = fmt.Sprintf("%02X", b)
	}
	return strings.Join(pairs, ":")
}

// MintLeaf signs the leaf for a name a connection asked for: a DNS SAN for
// the SNI, or an IP SAN when the destination is addressed and sent no SNI.
// The chain is the certificate alone — the CA is never sent, because the
// client that verifies it was told to trust the authority, not the leaf.
func (ca *CA) MintLeaf(name string) (tls.Certificate, error) {
	return ca.mint(name, "")
}

// MintIPLeaf signs the leaf for a destination that sent no SNI.
func (ca *CA) MintIPLeaf(ip net.IP) (tls.Certificate, error) {
	return ca.mint("", ip.String())
}

func (ca *CA) mint(name, ip string) (tls.Certificate, error) {
	slot := name
	if slot == "" {
		slot = "ip:" + ip
	}
	ca.mu.Lock()
	if cached, ok := ca.leaves[slot]; ok && time.Now().Before(cached.expires.Add(-leafRenewAge)) {
		ca.mu.Unlock()
		return cached.cert, nil
	}
	keyPair, err := ecdsa.GenerateKey(elliptic.P256(), cryptorand.Reader)
	if err != nil {
		ca.mu.Unlock()
		return tls.Certificate{}, fmt.Errorf("generating the leaf key: %w", err)
	}
	serial, err := randomSerial()
	if err != nil {
		ca.mu.Unlock()
		return tls.Certificate{}, err
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: serial,
		NotBefore:    now.Add(-time.Minute),
		NotAfter:     now.Add(leafTTL),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if ip != "" {
		template.Subject = pkix.Name{CommonName: ip}
		template.IPAddresses = []net.IP{net.ParseIP(ip)}
	} else {
		template.Subject = pkix.Name{CommonName: name}
		template.DNSNames = []string{name}
	}
	der, err := x509.CreateCertificate(cryptorand.Reader, template, ca.cert, &keyPair.PublicKey, ca.key)
	if err != nil {
		ca.mu.Unlock()
		return tls.Certificate{}, fmt.Errorf("signing the leaf for %s: %w", slot, err)
	}
	leaf := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: keyPair}
	ca.leaves[slot] = cachedLeaf{cert: leaf, expires: now.Add(leafTTL)}
	ca.mu.Unlock()
	return leaf, nil
}

// randomSerial draws a 128-bit serial from the host's entropy. The redraw on
// an all-zero draw keeps the serial positive: a zero serial is invalid in
// X.509, and the odds of drawing it are not worth a shared code path.
func randomSerial() (*big.Int, error) {
	var b [16]byte
	for {
		if _, err := cryptorand.Read(b[:]); err != nil {
			return nil, fmt.Errorf("drawing the serial: %w", err)
		}
		if b != ([16]byte{}) {
			return new(big.Int).SetBytes(b[:]), nil
		}
	}
}

// parseKey reads a PEM private key in any of the three shapes a store may
// carry: PKCS#8 (what modern tools write), PKCS#1 RSA, PKCS#1 EC.
func parseKey(pemBytes []byte) (any, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return nil, errors.New("no PEM block in the key")
	}
	if key, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		return key, nil
	}
	if key, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return key, nil
	}
	if key, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
		return key, nil
	}
	return nil, errors.New("the key is not a PEM private key this proxy can use")
}

// marshalKey writes a private key as a PKCS#8 PEM, the shape a modern
// reader — mitmproxy's included — loads without a second guess.
func marshalKey(key any) ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

// keyMatches checks the key against the certificate's public key.
func keyMatches(cert *x509.Certificate, key any) bool {
	switch k := key.(type) {
	case *rsa.PrivateKey:
		pub, ok := cert.PublicKey.(*rsa.PublicKey)
		return ok && pub.Equal(&k.PublicKey)
	case *ecdsa.PrivateKey:
		pub, ok := cert.PublicKey.(*ecdsa.PublicKey)
		return ok && pub.Equal(&k.PublicKey)
	default:
		return false
	}
}
