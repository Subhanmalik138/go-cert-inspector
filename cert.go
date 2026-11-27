// Package main implements certinfo, a CLI for inspecting X.509 certificates
// from files and live TLS endpoints.
package main

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"time"
)

// Certificate validity statuses.
const (
	StatusValid        = "valid"
	StatusExpiringSoon = "expiring-soon"
	StatusExpired      = "expired"
)

// CertInfo is a JSON-friendly summary of one X.509 certificate.
type CertInfo struct {
	Subject            string    `json:"subject"`
	Issuer             string    `json:"issuer"`
	Serial             string    `json:"serial"`
	NotBefore          time.Time `json:"not_before"`
	NotAfter           time.Time `json:"not_after"`
	DaysLeft           int       `json:"days_left"`
	Status             string    `json:"status"`
	DNSNames           []string  `json:"dns_names,omitempty"`
	IPAddresses        []string  `json:"ip_addresses,omitempty"`
	EmailAddresses     []string  `json:"email_addresses,omitempty"`
	URIs               []string  `json:"uris,omitempty"`
	KeyUsage           []string  `json:"key_usage,omitempty"`
	ExtKeyUsage        []string  `json:"ext_key_usage,omitempty"`
	SignatureAlgorithm string    `json:"signature_algorithm"`
	PublicKeyAlgorithm string    `json:"public_key_algorithm"`
	FingerprintSHA256  string    `json:"fingerprint_sha256"`
	IsCA               bool      `json:"is_ca"`
	SelfSigned         bool      `json:"self_signed"`
}

// ParseCertificates parses a PEM bundle (one or more CERTIFICATE blocks) or
// a single DER-encoded certificate. Non-certificate PEM blocks (e.g. private
// keys) are skipped.
func ParseCertificates(data []byte) ([]*x509.Certificate, error) {
	var certs []*x509.Certificate
	rest := data
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse PEM certificate: %w", err)
		}
		certs = append(certs, cert)
	}
	if len(certs) > 0 {
		return certs, nil
	}
	// No PEM blocks at all: try the input as a single raw DER certificate.
	cert, err := x509.ParseCertificate(data)
	if err != nil {
		return nil, errors.New("input is neither a PEM certificate bundle nor a DER certificate")
	}
	return []*x509.Certificate{cert}, nil
}

// ParseCertificateFile reads certificates from path. Use "-" to read from stdin.
func ParseCertificateFile(path string) ([]*x509.Certificate, error) {
	var data []byte
	var err error
	if path == "-" {
		data, err = io.ReadAll(os.Stdin)
	} else {
		data, err = os.ReadFile(path)
	}
	if err != nil {
		return nil, err
	}
	return ParseCertificates(data)
}

// Summarize reduces a parsed certificate to its report form. Status is
// "expired" once NotAfter has passed, "expiring-soon" when the remaining
// lifetime is within warnDays, and "valid" otherwise.
func Summarize(cert *x509.Certificate, now time.Time, warnDays int) CertInfo {
	daysLeft := int(cert.NotAfter.Sub(now).Hours() / 24)

	status := StatusValid
	switch {
	case now.After(cert.NotAfter):
		status = StatusExpired
	case daysLeft <= warnDays:
		status = StatusExpiringSoon
	}

	uris := make([]string, 0, len(cert.URIs))
	for _, u := range cert.URIs {
		uris = append(uris, u.String())
	}

	return CertInfo{
		Subject:            cert.Subject.String(),
		Issuer:             cert.Issuer.String(),
		Serial:             cert.SerialNumber.Text(16),
		NotBefore:          cert.NotBefore.UTC(),
		NotAfter:           cert.NotAfter.UTC(),
		DaysLeft:           daysLeft,
		Status:             status,
		DNSNames:           cert.DNSNames,
		IPAddresses:        ipStrings(cert.IPAddresses),
		EmailAddresses:     cert.EmailAddresses,
		URIs:               uris,
		KeyUsage:           keyUsageNames(cert.KeyUsage),
		ExtKeyUsage:        extKeyUsageNames(cert.ExtKeyUsage),
		SignatureAlgorithm: cert.SignatureAlgorithm.String(),
		PublicKeyAlgorithm: cert.PublicKeyAlgorithm.String(),
		FingerprintSHA256:  fingerprint(cert.Raw),
		IsCA:               cert.IsCA,
		SelfSigned:         isSelfSigned(cert),
	}
}

// isSelfSigned reports whether a certificate signed itself: same raw
// subject and issuer, and a signature that verifies against its own key.
// (CheckSignatureFrom is unsuitable here: it also demands CA constraints.)
func isSelfSigned(cert *x509.Certificate) bool {
	if !bytes.Equal(cert.RawSubject, cert.RawIssuer) {
		return false
	}
	return cert.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature) == nil
}

// WorstStatus returns the most severe status in the list:
// expired beats expiring-soon beats valid.
func WorstStatus(infos []CertInfo) string {
	worst := StatusValid
	for _, info := range infos {
		switch info.Status {
		case StatusExpired:
			return StatusExpired
		case StatusExpiringSoon:
			worst = StatusExpiringSoon
		}
	}
	return worst
}

func ipStrings(ips []net.IP) []string {
	out := make([]string, 0, len(ips))
	for _, ip := range ips {
		out = append(out, ip.String())
	}
	return out
}

var keyUsageBits = []struct {
	bit  x509.KeyUsage
	name string
}{
	{x509.KeyUsageDigitalSignature, "digital-signature"},
	{x509.KeyUsageContentCommitment, "content-commitment"},
	{x509.KeyUsageKeyEncipherment, "key-encipherment"},
	{x509.KeyUsageDataEncipherment, "data-encipherment"},
	{x509.KeyUsageKeyAgreement, "key-agreement"},
	{x509.KeyUsageCertSign, "cert-sign"},
	{x509.KeyUsageCRLSign, "crl-sign"},
	{x509.KeyUsageEncipherOnly, "encipher-only"},
	{x509.KeyUsageDecipherOnly, "decipher-only"},
}

func keyUsageNames(usage x509.KeyUsage) []string {
	var names []string
	for _, b := range keyUsageBits {
		if usage&b.bit != 0 {
			names = append(names, b.name)
		}
	}
	return names
}

var extKeyUsageNamesMap = map[x509.ExtKeyUsage]string{
	x509.ExtKeyUsageAny:                            "any",
	x509.ExtKeyUsageServerAuth:                     "server-auth",
	x509.ExtKeyUsageClientAuth:                     "client-auth",
	x509.ExtKeyUsageCodeSigning:                    "code-signing",
	x509.ExtKeyUsageEmailProtection:                "email-protection",
	x509.ExtKeyUsageIPSECEndSystem:                 "ipsec-end-system",
	x509.ExtKeyUsageIPSECTunnel:                    "ipsec-tunnel",
	x509.ExtKeyUsageIPSECUser:                      "ipsec-user",
	x509.ExtKeyUsageTimeStamping:                   "time-stamping",
	x509.ExtKeyUsageOCSPSigning:                    "ocsp-signing",
	x509.ExtKeyUsageMicrosoftServerGatedCrypto:     "ms-server-gated-crypto",
	x509.ExtKeyUsageNetscapeServerGatedCrypto:      "netscape-server-gated-crypto",
	x509.ExtKeyUsageMicrosoftCommercialCodeSigning: "ms-commercial-code-signing",
	x509.ExtKeyUsageMicrosoftKernelCodeSigning:     "ms-kernel-code-signing",
}

func extKeyUsageNames(usages []x509.ExtKeyUsage) []string {
	var names []string
	for _, u := range usages {
		if name, ok := extKeyUsageNamesMap[u]; ok {
			names = append(names, name)
		} else {
			names = append(names, fmt.Sprintf("unknown(%d)", int(u)))
		}
	}
	return names
}

// fingerprint renders a SHA-256 digest the way OpenSSL does: uppercase hex
// octets separated by colons.
func fingerprint(raw []byte) string {
	sum := sha256.Sum256(raw)
	hexStr := strings.ToUpper(hex.EncodeToString(sum[:]))
	var b strings.Builder
	for i := 0; i < len(hexStr); i += 2 {
		if i > 0 {
			b.WriteByte(':')
		}
		b.WriteString(hexStr[i : i+2])
	}
	return b.String()
}
