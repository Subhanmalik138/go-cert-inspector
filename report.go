package main

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
)

// FileReport is the result of inspecting a certificate file.
type FileReport struct {
	Path         string     `json:"path"`
	Certificates []CertInfo `json:"certificates"`
	WorstStatus  string     `json:"worst_status"`
}

// PrintJSON writes v as indented JSON followed by a newline.
func PrintJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

// PrintCertText renders one certificate's summary in human-readable form.
func PrintCertText(w io.Writer, info CertInfo, index, total int) {
	if total > 1 {
		fmt.Fprintf(w, "Certificate %d/%d\n", index+1, total)
	}
	fmt.Fprintf(w, "  Subject:    %s\n", info.Subject)
	fmt.Fprintf(w, "  Issuer:     %s\n", info.Issuer)
	fmt.Fprintf(w, "  Serial:     %s\n", info.Serial)
	fmt.Fprintf(w, "  Valid:      %s -> %s (%s)\n",
		info.NotBefore.Format("2006-01-02"), info.NotAfter.Format("2006-01-02"), daysLeftText(info))
	fmt.Fprintf(w, "  Status:     %s\n", info.Status)
	if len(info.DNSNames) > 0 {
		fmt.Fprintf(w, "  DNS names:  %s\n", strings.Join(info.DNSNames, ", "))
	}
	if len(info.IPAddresses) > 0 {
		fmt.Fprintf(w, "  IP addrs:   %s\n", strings.Join(info.IPAddresses, ", "))
	}
	if len(info.EmailAddresses) > 0 {
		fmt.Fprintf(w, "  Emails:     %s\n", strings.Join(info.EmailAddresses, ", "))
	}
	if len(info.URIs) > 0 {
		fmt.Fprintf(w, "  URIs:       %s\n", strings.Join(info.URIs, ", "))
	}
	if len(info.KeyUsage) > 0 {
		fmt.Fprintf(w, "  Key usage:  %s\n", strings.Join(info.KeyUsage, ", "))
	}
	if len(info.ExtKeyUsage) > 0 {
		fmt.Fprintf(w, "  Ext usage:  %s\n", strings.Join(info.ExtKeyUsage, ", "))
	}
	fmt.Fprintf(w, "  Signature:  %s / %s\n", info.SignatureAlgorithm, info.PublicKeyAlgorithm)
	fmt.Fprintf(w, "  SHA-256:    %s\n", info.FingerprintSHA256)
	fmt.Fprintf(w, "  CA:         %v   Self-signed: %v\n", info.IsCA, info.SelfSigned)
}

// PrintFileText renders a whole file report in human-readable form.
func PrintFileText(w io.Writer, rep *FileReport) {
	fmt.Fprintf(w, "%s: %d certificate(s), worst status: %s\n", rep.Path, len(rep.Certificates), rep.WorstStatus)
	for i, info := range rep.Certificates {
		PrintCertText(w, info, i, len(rep.Certificates))
	}
}

// PrintTLSText renders a TLS endpoint report in human-readable form.
func PrintTLSText(w io.Writer, rep *TLSReport) {
	fmt.Fprintf(w, "%s:%d  TLS %s  %s\n", rep.Host, rep.Port, rep.TLSVersion, rep.CipherSuite)
	if rep.Verified {
		fmt.Fprintln(w, "  Chain: verified against system roots")
	} else {
		fmt.Fprintf(w, "  Chain: NOT verified (%s)\n", rep.VerifyError)
	}
	fmt.Fprintf(w, "  Worst status: %s\n", rep.WorstStatus)
	PrintCertText(w, rep.Leaf, 0, 1)
	for i, info := range rep.Chain {
		fmt.Fprintf(w, "  --- intermediate %d ---\n", i+1)
		PrintCertText(w, info, 0, 1)
	}
}

func daysLeftText(info CertInfo) string {
	switch info.Status {
	case StatusExpired:
		return fmt.Sprintf("expired %d day(s) ago", -info.DaysLeft)
	case StatusExpiringSoon:
		return fmt.Sprintf("%d day(s) left", info.DaysLeft)
	default:
		return fmt.Sprintf("%d day(s) left", info.DaysLeft)
	}
}
