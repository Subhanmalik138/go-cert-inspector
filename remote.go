package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"strconv"
	"time"
)

// TLSReport is the result of inspecting a remote TLS endpoint.
type TLSReport struct {
	Host        string     `json:"host"`
	Port        int        `json:"port"`
	TLSVersion  string     `json:"tls_version"`
	CipherSuite string     `json:"cipher_suite"`
	Verified    bool       `json:"verified"`
	VerifyError string     `json:"verify_error,omitempty"`
	Leaf        CertInfo   `json:"leaf"`
	Chain       []CertInfo `json:"chain,omitempty"`
	WorstStatus string     `json:"worst_status"`
}

// InspectTLS dials host:port, captures the certificate chain the server
// presents, and verifies the leaf against the system roots — unless
// insecure is set, in which case verification is skipped but the chain is
// still captured and reported. Verification failure is a finding, not an
// error: it is reported in the result and the returned error stays nil.
func InspectTLS(host string, port int, timeout time.Duration, insecure bool, warnDays int) (*TLSReport, error) {
	now := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	dialer := &net.Dialer{}
	raw, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		return nil, fmt.Errorf("dial %s:%d: %w", host, port, err)
	}
	defer raw.Close()

	conn := tls.Client(raw, &tls.Config{
		InsecureSkipVerify: true, // we verify manually below, so the chain is always captured
		ServerName:         host,
	})
	if err := conn.HandshakeContext(ctx); err != nil {
		return nil, fmt.Errorf("TLS handshake with %s:%d: %w", host, port, err)
	}
	defer conn.Close()

	state := conn.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		return nil, fmt.Errorf("server %s:%d presented no certificates", host, port)
	}

	infos := make([]CertInfo, 0, len(state.PeerCertificates))
	for _, cert := range state.PeerCertificates {
		infos = append(infos, Summarize(cert, now, warnDays))
	}

	report := &TLSReport{
		Host:        host,
		Port:        port,
		TLSVersion:  tls.VersionName(state.Version),
		CipherSuite: tls.CipherSuiteName(state.CipherSuite),
		Leaf:        infos[0],
		Chain:       infos[1:],
		WorstStatus: WorstStatus(infos),
	}

	switch {
	case insecure:
		report.VerifyError = "verification skipped (--insecure)"
	default:
		// The handshake above skipped verification, so verify the leaf
		// explicitly against the system roots with the presented
		// intermediates. A failure here is reported, not fatal.
		opts := x509.VerifyOptions{DNSName: host}
		if len(state.PeerCertificates) > 1 {
			opts.Intermediates = x509.NewCertPool()
			for _, c := range state.PeerCertificates[1:] {
				opts.Intermediates.AddCert(c)
			}
		}
		if _, err := state.PeerCertificates[0].Verify(opts); err != nil {
			report.VerifyError = err.Error()
		} else {
			report.Verified = true
		}
	}

	return report, nil
}
