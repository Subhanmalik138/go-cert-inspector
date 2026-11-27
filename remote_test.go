package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// testTLSServer starts a local TLS server presenting a freshly generated
// self-signed certificate expiring at notAfter. It returns the server and
// the host/port to dial.
func testTLSServer(t *testing.T, notAfter time.Time) (*httptest.Server, string, int) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	der, _ := makeTestCertWithKey(t, notAfter, key)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	tlsCert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatalf("load test key pair: %v", err)
	}

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{tlsCert}}
	srv.StartTLS()
	t.Cleanup(srv.Close)

	host, portStr, err := net.SplitHostPort(srv.Listener.Addr().String())
	if err != nil {
		t.Fatalf("split test server address: %v", err)
	}
	port, err := net.LookupPort("tcp", portStr)
	if err != nil {
		t.Fatalf("parse test server port: %v", err)
	}
	return srv, host, port
}

// makeTestCertWithKey is makeTestCert with a caller-supplied key, so the test
// can keep the private key for building a tls.Certificate.
func makeTestCertWithKey(t *testing.T, notAfter time.Time, key *rsa.PrivateKey) ([]byte, *x509.Certificate) {
	t.Helper()
	// Reuse the template from makeTestCert by generating a cert with the
	// same parameters but this key.
	tmpl := testCertTemplate(notAfter)
	tmpl.DNSNames = []string{"localhost"}
	tmpl.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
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

func TestInspectTLSInsecure(t *testing.T) {
	_, host, port := testTLSServer(t, time.Now().Add(90*24*time.Hour))
	rep, err := InspectTLS(host, port, 5*time.Second, true, 30)
	if err != nil {
		t.Fatalf("InspectTLS: %v", err)
	}
	if rep.Leaf.Status != StatusValid {
		t.Fatalf("leaf status = %q, want valid", rep.Leaf.Status)
	}
	if rep.Verified {
		t.Fatal("insecure inspection must not report verified")
	}
	if !strings.Contains(rep.VerifyError, "skipped") {
		t.Fatalf("verify error = %q, want it to mention skipping", rep.VerifyError)
	}
	if rep.TLSVersion == "" || rep.CipherSuite == "" {
		t.Fatalf("missing TLS version/cipher: %q / %q", rep.TLSVersion, rep.CipherSuite)
	}
}

func TestInspectTLSUnverified(t *testing.T) {
	_, host, port := testTLSServer(t, time.Now().Add(90*24*time.Hour))
	rep, err := InspectTLS(host, port, 5*time.Second, false, 30)
	if err != nil {
		t.Fatalf("InspectTLS: %v", err)
	}
	if rep.Verified {
		t.Fatal("self-signed test cert must not verify against system roots")
	}
	if rep.VerifyError == "" {
		t.Fatal("expected a verification error for the self-signed cert")
	}
	if rep.WorstStatus != StatusValid {
		t.Fatalf("worst status = %q, want valid (unverified is not an expiry problem)", rep.WorstStatus)
	}
}

func TestInspectTLSExpired(t *testing.T) {
	_, host, port := testTLSServer(t, time.Now().Add(-24*time.Hour))
	rep, err := InspectTLS(host, port, 5*time.Second, true, 30)
	if err != nil {
		t.Fatalf("InspectTLS: %v", err)
	}
	if rep.Leaf.Status != StatusExpired {
		t.Fatalf("leaf status = %q, want expired", rep.Leaf.Status)
	}
	if rep.WorstStatus != StatusExpired {
		t.Fatalf("worst status = %q, want expired", rep.WorstStatus)
	}
}

func TestInspectTLSConnectionRefused(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	addr := ln.Addr().String()
	ln.Close() // nothing listening anymore
	host, portStr, _ := net.SplitHostPort(addr)
	port, _ := net.LookupPort("tcp", portStr)
	if _, err := InspectTLS(host, port, 2*time.Second, true, 30); err == nil {
		t.Fatal("InspectTLS to a closed port = nil error, want error")
	}
}

func TestTLSReportJSON(t *testing.T) {
	_, host, port := testTLSServer(t, time.Now().Add(90*24*time.Hour))
	rep, err := InspectTLS(host, port, 5*time.Second, true, 30)
	if err != nil {
		t.Fatalf("InspectTLS: %v", err)
	}
	data, err := json.Marshal(rep)
	if err != nil {
		t.Fatalf("marshal report: %v", err)
	}
	var decoded TLSReport
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatalf("unmarshal report: %v", err)
	}
	if decoded.Leaf.Subject == "" || decoded.Host != host || decoded.Port != port {
		t.Fatalf("JSON round-trip lost fields: %+v", decoded)
	}
}
