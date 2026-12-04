// Package certauthority keeps silencio's root certificate on disk and issues cached leaf certificates per host.
package certauthority

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/technoamaniac/silencio/internal/atomicfile"
	"github.com/technoamaniac/silencio/internal/domains"
)

const (
	rootCertFile  = "ca.pem"
	rootKeyFile   = "ca-key.pem"
	rootValidity  = 10 * 365 * 24 * time.Hour
	leafValidity  = 30 * 24 * time.Hour
	leafRenewal   = 24 * time.Hour // A cached leaf is replaced once it is this close to expiring.
	clockSkew     = 24 * time.Hour // Certificates start this far in the past so clients with slow clocks accept them.
	maxNameLength = 48             // The most of a host's name a root's name keeps, so it fits the 64 characters of a common name (RFC 5280).
	maxLeaves     = 10_000         // Cached leaves, so names made up below an intercepted domain can't use up memory, as the resolver caps its cache.
)

// Authority issues leaf certificates signed by silencio's root; it is safe for concurrent use.
type Authority struct {
	root    *x509.Certificate
	rootKey crypto.Signer
	leafKey *ecdsa.PrivateKey // Shared by every leaf, so issuing one costs a signature, not a key generation.
	now     func() time.Time

	mu     sync.Mutex
	leaves map[string]*tls.Certificate
}

// LoadOrCreate loads the root certificate and key from dir, creating both on first run; a new root's name includes name, if any, so roots on several hosts can be told apart.
func LoadOrCreate(dir, name string) (*Authority, error) {
	certPath, keyPath := filepath.Join(dir, rootCertFile), filepath.Join(dir, rootKeyFile)
	_, certErr := os.Stat(certPath)
	_, keyErr := os.Stat(keyPath)

	var root *x509.Certificate
	var rootKey crypto.Signer
	var err error
	switch {
	case errors.Is(certErr, fs.ErrNotExist) && errors.Is(keyErr, fs.ErrNotExist):
		root, rootKey, err = createRoot(dir, certPath, keyPath, name)
	case certErr == nil && keyErr == nil:
		root, rootKey, err = loadRoot(certPath, keyPath)
	default:
		err = fmt.Errorf("need both %s and %s: restore the missing one, or delete both to create a new root that clients must reinstall", certPath, keyPath)
	}

	if err != nil {
		return nil, err
	}

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generating leaf key: %w", err)
	}

	return &Authority{root: root, rootKey: rootKey, leafKey: leafKey, now: time.Now, leaves: map[string]*tls.Certificate{}}, nil
}

// Root returns the root certificate; callers must not modify it.
func (a *Authority) Root() *x509.Certificate {
	return a.root
}

// GetCertificate returns a leaf for the client's server name and can be used as tls.Config.GetCertificate.
func (a *Authority) GetCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	host := strings.TrimSuffix(strings.ToLower(hello.ServerName), ".")
	if host == "" {
		return nil, errors.New("client sent no server name")
	}

	// Hosts below a registrable domain share one wildcard leaf, so CDN hosts with many unique names don't each need their own; a wildcard over a public suffix such as *.co.uk is never valid.
	cacheKey, names := host, []string{host}
	if registrable, ok := domains.Registrable(host); ok && host != registrable {
		parent := host[strings.IndexByte(host, '.')+1:]
		cacheKey, names = "*."+parent, []string{"*." + parent, parent}
	}

	// Signing happens outside the lock, so first connections to different hosts don't wait for each other; two at once for the same host both sign and one result is kept.
	now := a.now()
	a.mu.Lock()
	leaf, ok := a.leaves[cacheKey]
	a.mu.Unlock()

	if ok && now.Add(leafRenewal).Before(leaf.Leaf.NotAfter) {
		return leaf, nil
	}

	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}

	notAfter := now.Add(leafValidity)
	if notAfter.After(a.root.NotAfter) {
		notAfter = a.root.NotAfter
	}

	template := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: names[0]},
		DNSNames:     names,
		NotBefore:    now.Add(-clockSkew),
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, a.root, &a.leafKey.PublicKey, a.rootKey)
	if err != nil {
		return nil, fmt.Errorf("issuing certificate for %s: %w", host, err)
	}

	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}

	leaf = &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: a.leafKey, Leaf: parsed}
	a.mu.Lock()
	if len(a.leaves) >= maxLeaves {
		clear(a.leaves)
	}

	a.leaves[cacheKey] = leaf
	a.mu.Unlock()

	return leaf, nil
}

// Fingerprint returns the SHA-256 fingerprint of cert as upper-case hex pairs separated by colons, the form people compare when they install a root.
func Fingerprint(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.Raw)

	return strings.ReplaceAll(fmt.Sprintf("% X", sum[:]), " ", ":")
}

// createRoot generates a new root key and self-signed certificate named after name, and saves them, the key readable only by its owner.
func createRoot(dir, certPath, keyPath, name string) (*x509.Certificate, crypto.Signer, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, nil, err
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("generating root key: %w", err)
	}

	serial, err := randomSerial()
	if err != nil {
		return nil, nil, err
	}

	now := time.Now()
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: rootName(name), Organization: []string{"silencio"}},
		NotBefore:             now.Add(-clockSkew),
		NotAfter:              now.Add(rootValidity),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return nil, nil, fmt.Errorf("creating root certificate: %w", err)
	}

	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, err
	}

	if err := atomicfile.Write(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		return nil, nil, err
	}

	if err := atomicfile.Write(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		return nil, nil, err
	}

	root, err := x509.ParseCertificate(der)

	return root, key, err
}

// loadRoot reads the root certificate and key and checks that they belong together.
func loadRoot(certPath, keyPath string) (*x509.Certificate, crypto.Signer, error) {
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		return nil, nil, err
	}

	keyPEM, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, nil, err
	}

	certBlock, _ := pem.Decode(certPEM)
	if certBlock == nil || certBlock.Type != "CERTIFICATE" {
		return nil, nil, fmt.Errorf("%s: no PEM certificate", certPath)
	}

	root, err := x509.ParseCertificate(certBlock.Bytes)
	if err != nil {
		return nil, nil, fmt.Errorf("%s: %w", certPath, err)
	}

	if !root.IsCA {
		return nil, nil, fmt.Errorf("%s: not a CA certificate", certPath)
	}

	keyBlock, _ := pem.Decode(keyPEM)
	if keyBlock == nil || keyBlock.Type != "PRIVATE KEY" {
		return nil, nil, fmt.Errorf("%s: no PKCS #8 PEM private key", keyPath)
	}

	parsed, err := x509.ParsePKCS8PrivateKey(keyBlock.Bytes)
	if err != nil {
		return nil, nil, fmt.Errorf("%s: %w", keyPath, err)
	}

	key, ok := parsed.(crypto.Signer)
	if !ok || !key.Public().(interface{ Equal(crypto.PublicKey) bool }).Equal(root.PublicKey) {
		return nil, nil, fmt.Errorf("%s does not match %s", keyPath, certPath)
	}

	return root, key, nil
}

// randomSerial returns a random 128-bit serial number, as CAs use to keep serials unique without state.
func randomSerial() (*big.Int, error) {
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, fmt.Errorf("generating serial number: %w", err)
	}

	return serial, nil
}

// rootName returns the common name of a new root: "Silencio", with name in brackets if there is one.
func rootName(name string) string {
	if name == "" {
		return "Silencio"
	}

	if runes := []rune(name); len(runes) > maxNameLength {
		name = string(runes[:maxNameLength])
	}

	return "Silencio (" + name + ")"
}
