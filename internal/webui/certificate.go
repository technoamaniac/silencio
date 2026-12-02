package webui

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"math/big"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"time"

	"github.com/technoamaniac/silencio/internal/atomicfile"
)

const (
	selfSignedValidity = 825 * 24 * time.Hour
	selfSignedRenewal  = 30 * 24 * time.Hour // A saved certificate is replaced once it is this close to expiring.
)

// LoadCertificate returns the certificate the web UI serves: the one in certFile and keyFile if given, otherwise a self-signed one for ip and names kept in dir.
func LoadCertificate(dir string, ip netip.Addr, names []string, certFile, keyFile string) (tls.Certificate, error) {
	if certFile != "" || keyFile != "" {
		cert, err := tls.LoadX509KeyPair(certFile, keyFile)
		if err != nil {
			return tls.Certificate{}, fmt.Errorf("loading web certificate: %w", err)
		}

		return cert, nil
	}

	certPath, keyPath := filepath.Join(dir, "web.pem"), filepath.Join(dir, "web-key.pem")
	if cert, err := tls.LoadX509KeyPair(certPath, keyPath); err == nil {
		leaf, err := x509.ParseCertificate(cert.Certificate[0])
		if err == nil && covers(leaf, ip, names) && time.Now().Add(selfSignedRenewal).Before(leaf.NotAfter) {
			return cert, nil
		}
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("generating web key: %w", err)
	}

	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("generating serial number: %w", err)
	}

	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "silencio web", Organization: []string{"silencio"}},
		IPAddresses:  []net.IP{ip.AsSlice()},
		DNSNames:     append([]string{"localhost"}, names...),
		NotBefore:    now.Add(-24 * time.Hour),
		NotAfter:     now.Add(selfSignedValidity),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("creating web certificate: %w", err)
	}

	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return tls.Certificate{}, err
	}

	if err := os.MkdirAll(dir, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return tls.Certificate{}, err
	}

	if err := atomicfile.Write(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		return tls.Certificate{}, err
	}

	if err := atomicfile.Write(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		return tls.Certificate{}, err
	}

	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}

// covers reports whether leaf is valid for ip and every name.
func covers(leaf *x509.Certificate, ip netip.Addr, names []string) bool {
	if leaf.VerifyHostname(ip.String()) != nil {
		return false
	}

	for _, name := range names {
		if leaf.VerifyHostname(name) != nil {
			return false
		}
	}

	return true
}
