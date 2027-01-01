package certauthority

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/technoamaniac/silencio/internal/limits"
)

func newAuthority(t *testing.T) (*Authority, string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "data")
	a, err := LoadOrCreate(dir, "")
	if err != nil {
		t.Fatal(err)
	}

	return a, dir
}

func TestLoadOrCreateCreatesThenReloadsTheSameRoot(t *testing.T) {
	a, dir := newAuthority(t)

	info, err := os.Stat(filepath.Join(dir, rootKeyFile))
	if err != nil {
		t.Fatal(err)
	}

	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("root key permissions = %o, want 600", perm)
	}

	again, err := LoadOrCreate(dir, "blackhole")
	if err != nil {
		t.Fatal(err)
	}

	if !again.Root().Equal(a.Root()) || again.Root().Subject.CommonName != "Silencio" {
		t.Errorf("LoadOrCreate on an existing directory = %q, want the saved root, which keeps its name", again.Root().Subject.CommonName)
	}

	named, err := LoadOrCreate(filepath.Join(t.TempDir(), "named"), "blackhole")
	if err != nil {
		t.Fatal(err)
	}

	if got, want := named.Root().Subject.CommonName, "Silencio (blackhole)"; got != want {
		t.Errorf("LoadOrCreate(dir, blackhole) root name = %q, want %q", got, want)
	}

	long, err := LoadOrCreate(filepath.Join(t.TempDir(), "long"), strings.Repeat("é", 100))
	if err != nil {
		t.Fatal(err)
	}

	if got := []rune(long.Root().Subject.CommonName); len(got) > 64 {
		t.Errorf("root name of a 100-character name has %d characters, want at most 64", len(got))
	}
}

func TestFingerprint(t *testing.T) {
	const want = "BA:78:16:BF:8F:01:CF:EA:41:41:40:DE:5D:AE:22:23:B0:03:61:A3:96:17:7A:9C:B4:10:FF:61:F2:00:15:AD" // SHA-256 of "abc".
	if got := Fingerprint(&x509.Certificate{Raw: []byte("abc")}); got != want {
		t.Errorf("Fingerprint(abc) = %s, want %s", got, want)
	}
}

func TestLoadOrCreateRejectsIncompleteOrMismatchedFiles(t *testing.T) {
	tests := []struct {
		name    string
		corrupt func(t *testing.T, dir string)
	}{
		{name: "missing key", corrupt: func(t *testing.T, dir string) {
			if err := os.Remove(filepath.Join(dir, rootKeyFile)); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "key from another root", corrupt: func(t *testing.T, dir string) {
			_, otherDir := newAuthority(t)
			otherKey, err := os.ReadFile(filepath.Join(otherDir, rootKeyFile))
			if err != nil {
				t.Fatal(err)
			}

			if err := os.WriteFile(filepath.Join(dir, rootKeyFile), otherKey, 0o600); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "not PEM", corrupt: func(t *testing.T, dir string) {
			if err := os.WriteFile(filepath.Join(dir, rootCertFile), []byte("garbage"), 0o644); err != nil {
				t.Fatal(err)
			}
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, dir := newAuthority(t)
			tt.corrupt(t, dir)

			if _, err := LoadOrCreate(dir, ""); err == nil {
				t.Error("LoadOrCreate succeeded, want an error")
			}
		})
	}
}

func TestLeafPassesTLSHandshake(t *testing.T) {
	a, _ := newAuthority(t)
	roots := x509.NewCertPool()
	roots.AddCert(a.Root())

	for _, host := range []string{"example.com", "api.example.com", "rr1---sn-abc.cdn.example.net"} {
		t.Run(host, func(t *testing.T) {
			serverConn, clientConn := net.Pipe()
			defer clientConn.Close()

			go func() {
				defer serverConn.Close()
				_ = tls.Server(serverConn, &tls.Config{GetCertificate: a.GetCertificate}).HandshakeContext(t.Context())
			}()

			client := tls.Client(clientConn, &tls.Config{ServerName: host, RootCAs: roots})
			if err := client.HandshakeContext(t.Context()); err != nil {
				t.Errorf("handshake for %s: %v", host, err)
			}
		})
	}
}

func TestGetCertificateSharesWildcardLeavesAndRenews(t *testing.T) {
	a, _ := newAuthority(t)
	get := func(host string) *tls.Certificate {
		t.Helper()
		cert, err := a.GetCertificate(&tls.ClientHelloInfo{ServerName: host})
		if err != nil {
			t.Fatal(err)
		}

		return cert
	}

	first := get("a.cdn.example.net")
	if get("B.cdn.example.net.") != first {
		t.Error("hosts under the same parent got different leaves, want one shared wildcard leaf")
	}

	if get("example.com") == get("api.example.com") {
		t.Error("example.com shared the *.example.com leaf, want its own")
	}

	if names := get("example.co.uk").Leaf.DNSNames; !slices.Equal(names, []string{"example.co.uk"}) {
		t.Errorf("leaf for example.co.uk names %v, want only example.co.uk, never a *.co.uk wildcard", names)
	}

	if names := get("www.example.co.uk").Leaf.DNSNames; !slices.Equal(names, []string{"*.example.co.uk", "example.co.uk"}) {
		t.Errorf("leaf for www.example.co.uk names %v, want *.example.co.uk and example.co.uk", names)
	}

	// First connections at once, to several hosts and to the same one, each get a leaf that covers their host.
	var wg sync.WaitGroup
	for i := range 32 {
		host := fmt.Sprintf("www.site%d.example.org", i%8)
		wg.Go(func() {
			cert, err := a.GetCertificate(&tls.ClientHelloInfo{ServerName: host})
			if err != nil || cert.Leaf.VerifyHostname(host) != nil {
				t.Errorf("concurrent GetCertificate(%s) = %v, want a leaf covering it", host, err)
			}
		})
	}

	wg.Wait()

	a.now = func() time.Time { return first.Leaf.NotAfter.Add(-time.Hour) }
	if renewed := get("a.cdn.example.net"); renewed == first {
		t.Error("leaf close to expiry was reused, want a new one")
	}

	if _, err := a.GetCertificate(&tls.ClientHelloInfo{}); err == nil {
		t.Error("GetCertificate without a server name succeeded, want an error")
	}

	for i := len(a.leaves); i < limits.Leaves; i++ {
		a.leaves[fmt.Sprintf("*.made-up-%d.example.com", i)] = first
	}

	get("one-more.example.net")
	if len(a.leaves) != 1 {
		t.Errorf("leaves cached after the cache filled = %d, want 1, the cache cleared before the new leaf", len(a.leaves))
	}
}
