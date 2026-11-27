// Command certinfo inspects X.509 certificates in files and on live TLS
// endpoints, and flags certificates that are expired or about to expire.
//
// Exit codes: 0 when every certificate is valid, 2 when any certificate is
// expired or expiring soon (CI-friendly), 1 on usage, I/O or parse errors.
package main

import (
	"flag"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"time"
)

const usageText = `certinfo — TLS certificate inspector

Usage:
  certinfo file <cert.pem> [--json] [--warn-days N]
  certinfo tls <host[:port]> [--json] [--warn-days N] [--insecure] [--timeout 10s]

Commands:
  file   Inspect a PEM bundle or DER certificate file ("-" reads stdin).
  tls    Inspect the certificate chain a TLS server presents (default port 443).

Flags:
  --json        Machine-readable JSON output instead of human-readable text.
  --warn-days   Days before expiry to start warning (default 30).
  --insecure    (tls only) Skip chain verification against the system roots.
  --timeout     (tls only) Dial + handshake timeout (default 10s).

Exit codes:
  0  all certificates valid (and, for tls, chain verified unless --insecure)
  2  a certificate is expired or expiring soon, or the chain did not verify
  1  usage, I/O, or parse error
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usageText)
		os.Exit(1)
	}
	var code int
	switch os.Args[1] {
	case "file":
		code = runFile(os.Args[2:])
	case "tls":
		code = runTLS(os.Args[2:])
	case "-h", "--help", "help":
		fmt.Print(usageText)
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n", os.Args[1])
		fmt.Fprint(os.Stderr, usageText)
		os.Exit(1)
	}
	os.Exit(code)
}

func runFile(args []string) int {
	fs := flag.NewFlagSet("file", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	jsonOut := fs.Bool("json", false, "JSON output")
	warnDays := fs.Int("warn-days", 30, "days before expiry to warn")
	flagArgs, posArgs := splitFlags(args, map[string]bool{"warn-days": true})
	if err := fs.Parse(flagArgs); err != nil {
		return 1
	}
	if len(posArgs) != 1 {
		fmt.Fprintln(os.Stderr, "file: exactly one certificate file is required")
		return 1
	}
	path := posArgs[0]

	certs, err := ParseCertificateFile(path)
	if err != nil {
		fmt.Fprintf(os.Stderr, "file: %v\n", err)
		return 1
	}
	now := time.Now()
	rep := &FileReport{Path: path}
	for _, c := range certs {
		rep.Certificates = append(rep.Certificates, Summarize(c, now, *warnDays))
	}
	rep.WorstStatus = WorstStatus(rep.Certificates)

	if *jsonOut {
		if err := PrintJSON(os.Stdout, rep); err != nil {
			fmt.Fprintf(os.Stderr, "file: %v\n", err)
			return 1
		}
	} else {
		PrintFileText(os.Stdout, rep)
	}
	return exitFor(rep.WorstStatus)
}

func runTLS(args []string) int {
	fs := flag.NewFlagSet("tls", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	jsonOut := fs.Bool("json", false, "JSON output")
	warnDays := fs.Int("warn-days", 30, "days before expiry to warn")
	insecure := fs.Bool("insecure", false, "skip chain verification")
	timeout := fs.Duration("timeout", 10*time.Second, "dial + handshake timeout")
	flagArgs, posArgs := splitFlags(args, map[string]bool{"warn-days": true, "timeout": true})
	if err := fs.Parse(flagArgs); err != nil {
		return 1
	}
	if len(posArgs) != 1 {
		fmt.Fprintln(os.Stderr, "tls: exactly one host[:port] is required")
		return 1
	}
	host, port, err := splitHostPort(posArgs[0])
	if err != nil {
		fmt.Fprintf(os.Stderr, "tls: %v\n", err)
		return 1
	}

	rep, err := InspectTLS(host, port, *timeout, *insecure, *warnDays)
	if err != nil {
		fmt.Fprintf(os.Stderr, "tls: %v\n", err)
		return 1
	}

	if *jsonOut {
		if err := PrintJSON(os.Stdout, rep); err != nil {
			fmt.Fprintf(os.Stderr, "tls: %v\n", err)
			return 1
		}
	} else {
		PrintTLSText(os.Stdout, rep)
	}
	if !rep.Verified {
		return 2
	}
	return exitFor(rep.WorstStatus)
}

// splitHostPort accepts "example.com", "example.com:8443" and "[::1]:8443".
func splitHostPort(target string) (string, int, error) {
	if target == "" {
		return "", 0, fmt.Errorf("empty host")
	}
	if !strings.Contains(target, ":") {
		return target, 443, nil
	}
	if strings.Count(target, ":") > 1 && !strings.HasPrefix(target, "[") {
		return "", 0, fmt.Errorf("bare IPv6 address %q must be bracketed, e.g. [::1]:8443", target)
	}
	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		return "", 0, fmt.Errorf("invalid host[:port] %q: %w", target, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return "", 0, fmt.Errorf("invalid port in %q", target)
	}
	return host, port, nil
}

// splitFlags separates flag arguments (which may appear anywhere on the
// command line) from positional arguments, so `certinfo file c.pem --json`
// works as well as `certinfo file --json c.pem`. valueFlags names the flags
// that consume the following argument as their value.
func splitFlags(args []string, valueFlags map[string]bool) (flags, positional []string) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			positional = append(positional, args[i+1:]...)
			break
		}
		if strings.HasPrefix(a, "-") && a != "-" {
			flags = append(flags, a)
			name := strings.TrimLeft(a, "-")
			if eq := strings.Index(name, "="); eq >= 0 {
				name = name[:eq]
			}
			if valueFlags[name] && !strings.Contains(a, "=") && i+1 < len(args) {
				i++
				flags = append(flags, args[i])
			}
			continue
		}
		positional = append(positional, a)
	}
	return flags, positional
}

// exitFor maps a worst status to the CLI exit code.
func exitFor(worst string) int {
	if worst == StatusExpired || worst == StatusExpiringSoon {
		return 2
	}
	return 0
}
