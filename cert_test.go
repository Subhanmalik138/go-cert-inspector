package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"
)

// testCertTemplate returns the certificate template shared by the test
// helpers, so tests that need the private key can sign the same shape.
func testCertTemplate(notAfter time.Time) *x509.Certificate {
	return &x509.Certificate{
		SerialNumber: big.NewInt(42),
		Subject: pkix.Name{
			CommonName:   "test.example.com",
			Organization: []string{"Test Co"},
		},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
}

// makeTestCert generates a self-signed certificate with the given expiry and
// SANs, and returns its DER bytes plus the parsed certificate.
func makeTestCert(t *testing.T, notAfter time.Time, dnsNames []string, ips []net.IP) ([]byte, *x509.Certificate) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := testCertTemplate(notAfter)
	tmpl.DNSNames = dnsNames
	tmpl.IPAddresses = ips
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse generated certificate: %v", err)
	}
	return der, cert
}

func pemBundle(t *testing.T, ders ...[]byte) []byte {
	t.Helper()
	var b strings.Builder
	for _, der := range ders {
		if err := pem.Encode(&b, &pem.Block{Type: "CERTIFICATE", Bytes: der}); err != nil {
			t.Fatalf("pem encode: %v", err)
		}
	}
	return []byte(b.String())
}

func TestParseCertificatesPEM(t *testing.T) {
	der1, _ := makeTestCert(t, time.Now().Add(90*24*time.Hour), []string{"one.example.com"}, nil)
	der2, _ := makeTestCert(t, time.Now().Add(60*24*time.Hour), []string{"two.example.com"}, nil)

	// Bundle the two certs plus a non-certificate PEM block (a private key
	// must be skipped, not treated as an error).
	bundle := pemBundle(t, der1, der2)
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	bundle = append(bundle, keyPEM...)

	certs, err := ParseCertificates(bundle)
	if err != nil {
		t.Fatalf("ParseCertificates: %v", err)
	}
	if len(certs) != 2 {
		t.Fatalf("got %d certs, want 2", len(certs))
	}
	if certs[0].DNSNames[0] != "one.example.com" || certs[1].DNSNames[0] != "two.example.com" {
		t.Fatalf("unexpected cert order/content: %v / %v", certs[0].DNSNames, certs[1].DNSNames)
	}
}

func TestParseCertificatesDER(t *testing.T) {
	der, _ := makeTestCert(t, time.Now().Add(90*24*time.Hour), nil, nil)
	certs, err := ParseCertificates(der)
	if err != nil {
		t.Fatalf("ParseCertificates(DER): %v", err)
	}
	if len(certs) != 1 || certs[0].SerialNumber.Int64() != 42 {
		t.Fatalf("unexpected DER parse result: %+v", certs)
	}
}

func TestParseCertificatesInvalid(t *testing.T) {
	for _, input := range [][]byte{
		[]byte("not a certificate at all"),
		[]byte("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"),
		{},
	} {
		if _, err := ParseCertificates(input); err == nil {
			t.Fatalf("ParseCertificates(%q) = nil error, want error", input)
		}
	}
}

func TestSummarizeStatuses(t *testing.T) {
	now := time.Now()
	cases := []struct {
		name     string
		notAfter time.Time
		want     string
	}{
		{"valid", now.Add(90 * 24 * time.Hour), StatusValid},
		{"expiring soon", now.Add(5 * 24 * time.Hour), StatusExpiringSoon},
		{"expired", now.Add(-24 * time.Hour), StatusExpired},
		{"boundary", now.Add(30 * 24 * time.Hour), StatusExpiringSoon}, // warnDays == 30
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, cert := makeTestCert(t, c.notAfter, nil, nil)
			info := Summarize(cert, now, 30)
			if info.Status != c.want {
				t.Fatalf("status = %q, want %q (days_left=%d)", info.Status, c.want, info.DaysLeft)
			}
		})
	}
}

func TestSummarizeFields(t *testing.T) {
	der, cert := makeTestCert(t, time.Now().Add(90*24*time.Hour),
		[]string{"test.example.com", "www.test.example.com"},
		[]net.IP{net.ParseIP("127.0.0.1")})
	info := Summarize(cert, time.Now(), 30)

	if !strings.Contains(info.Subject, "test.example.com") {
		t.Fatalf("subject = %q, want it to contain test.example.com", info.Subject)
	}
	if len(info.DNSNames) != 2 || info.DNSNames[1] != "www.test.example.com" {
		t.Fatalf("dns_names = %v", info.DNSNames)
	}
	if len(info.IPAddresses) != 1 || info.IPAddresses[0] != "127.0.0.1" {
		t.Fatalf("ip_addresses = %v", info.IPAddresses)
	}
	if len(info.ExtKeyUsage) != 1 || info.ExtKeyUsage[0] != "server-auth" {
		t.Fatalf("ext_key_usage = %v", info.ExtKeyUsage)
	}
	// SHA-256 fingerprint: 32 octets -> 64 hex chars + 31 colons = 95 chars.
	if len(info.FingerprintSHA256) != 95 {
		t.Fatalf("fingerprint = %q (len %d, want 95)", info.FingerprintSHA256, len(info.FingerprintSHA256))
	}
	if !info.SelfSigned {
		t.Fatal("self-signed cert not detected as self-signed")
	}
	if info.Serial != "2a" { // 42 in hex
		t.Fatalf("serial = %q, want %q", info.Serial, "2a")
	}
	_ = der
}

func TestWorstStatus(t *testing.T) {
	valid := CertInfo{Status: StatusValid}
	soon := CertInfo{Status: StatusExpiringSoon}
	expired := CertInfo{Status: StatusExpired}
	if got := WorstStatus([]CertInfo{valid, soon}); got != StatusExpiringSoon {
		t.Fatalf("WorstStatus = %q, want expiring-soon", got)
	}
	if got := WorstStatus([]CertInfo{soon, expired, valid}); got != StatusExpired {
		t.Fatalf("WorstStatus = %q, want expired", got)
	}
	if got := WorstStatus([]CertInfo{valid}); got != StatusValid {
		t.Fatalf("WorstStatus = %q, want valid", got)
	}
}

func TestSplitHostPort(t *testing.T) {
	cases := []struct {
		in       string
		wantHost string
		wantPort int
		wantErr  bool
	}{
		{"example.com", "example.com", 443, false},
		{"example.com:8443", "example.com", 8443, false},
		{"[::1]:8443", "::1", 8443, false},
		{"127.0.0.1:443", "127.0.0.1", 443, false},
		{"::1", "", 0, true},
		{"example.com:0", "", 0, true},
		{"example.com:99999", "", 0, true},
		{"example.com:notaport", "", 0, true},
		{"", "", 0, true},
	}
	for _, c := range cases {
		host, port, err := splitHostPort(c.in)
		if c.wantErr {
			if err == nil {
				t.Fatalf("splitHostPort(%q) = no error, want error", c.in)
			}
			continue
		}
		if err != nil {
			t.Fatalf("splitHostPort(%q) = %v, want no error", c.in, err)
		}
		if host != c.wantHost || port != c.wantPort {
			t.Fatalf("splitHostPort(%q) = %q:%d, want %q:%d", c.in, host, port, c.wantHost, c.wantPort)
		}
	}
}

func TestExitFor(t *testing.T) {
	if exitFor(StatusValid) != 0 || exitFor(StatusExpiringSoon) != 2 || exitFor(StatusExpired) != 2 {
		t.Fatal("exitFor mapping wrong")
	}
}
