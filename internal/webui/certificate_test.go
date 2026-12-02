package webui

import (
	"crypto/x509"
	"net/netip"
	"testing"
)

func TestLoadCertificate(t *testing.T) {
	dir := t.TempDir()
	ip := netip.MustParseAddr("192.168.1.2")

	first, err := LoadCertificate(dir, ip, nil, "", "")
	if err != nil {
		t.Fatal(err)
	}

	leaf, err := x509.ParseCertificate(first.Certificate[0])
	if err != nil || leaf.VerifyHostname("192.168.1.2") != nil {
		t.Fatalf("certificate does not cover the IP: %v", err)
	}

	again, err := LoadCertificate(dir, ip, nil, "", "")
	if err != nil || string(again.Certificate[0]) != string(first.Certificate[0]) {
		t.Errorf("LoadCertificate reloaded a different certificate, err = %v", err)
	}

	moved, err := LoadCertificate(dir, netip.MustParseAddr("10.0.0.9"), nil, "", "")
	if err != nil || string(moved.Certificate[0]) == string(first.Certificate[0]) {
		t.Errorf("LoadCertificate kept a certificate for another IP, err = %v", err)
	}

	if _, err := LoadCertificate(dir, ip, nil, "missing.pem", "missing-key.pem"); err == nil {
		t.Error("LoadCertificate(missing files) succeeded, want error")
	}

	named, err := LoadCertificate(dir, ip, []string{"silencio.example.com"}, "", "")
	if err != nil {
		t.Fatal(err)
	}

	if leaf, err := x509.ParseCertificate(named.Certificate[0]); err != nil || leaf.VerifyHostname("silencio.example.com") != nil {
		t.Errorf("certificate does not cover the configured name: %v", err)
	}
}
