# certinfo — TLS Certificate Inspector CLI

A small, dependency-free Go CLI that inspects X.509 certificates — from a
file or straight off a live TLS endpoint — and tells you, in plain language
or JSON, whether they are valid, about to expire, or already expired.

Built for the job every on-call engineer eventually gets: *"is the cert the
problem, and when does it expire?"* — answerable in one command, and usable
in CI so an expiring certificate fails the build before it fails production.

## Usage

```sh
# Inspect a PEM bundle or DER certificate file
certinfo file server.crt
certinfo file bundle.pem --warn-days 14 --json

# Read a certificate from stdin
cat server.crt | certinfo file -

# Inspect what a live server actually presents
certinfo tls example.com
certinfo tls example.com:8443 --json

# Check a self-signed / internal endpoint without chain verification
certinfo tls internal.corp:443 --insecure
```

### Exit codes

| Code | Meaning |
| ---- | ------- |
| 0 | Every certificate is valid (and the chain verified, unless `--insecure`) |
| 2 | A certificate is expired or expiring soon, or the chain did not verify |
| 1 | Usage, I/O, or parse error |

Exit code 2 is the point: put `certinfo tls api.example.com` in a nightly
CI job and a certificate expiring within `--warn-days` (default 30) fails the
job while there is still time to renew.

## Example output

```
$ certinfo tls example.com
example.com:443  TLS TLSv1.3  TLS_AES_256_GCM_SHA384
  Chain: verified against system roots
  Worst status: valid
  Subject:    CN=example.com
  Issuer:     CN=Example CA
  Serial:     0a1b2c...
  Valid:      2025-11-01 -> 2026-02-01 (64 day(s) left)
  Status:     valid
  DNS names:  example.com, www.example.com
  Key usage:  digital-signature, key-encipherment
  Ext usage:  server-auth
  Signature:  SHA256-RSA / RSA
  SHA-256:    AA:BB:CC:...
  CA:         false   Self-signed: false
```

## Design decisions

- **Verify manually, never trust the handshake alone.** The TLS dial uses
  `InsecureSkipVerify` so the full presented chain is always captured, then
  the leaf is verified explicitly against the system roots. A server with a
  broken chain still gets its certificates reported — the verification
  failure is a finding in the output, not a crash.
- **Expiry is a first-class result, not a log line.** Every certificate is
  classified `valid` / `expiring-soon` / `expired`, the worst status drives
  the exit code, and `--warn-days` tunes the threshold per deployment.
- **Zero dependencies.** Everything is `crypto/x509`, `crypto/tls` and the
  standard library, so the binary builds anywhere and the supply chain is
  exactly one module.
- **Files and endpoints share one model.** `CertInfo` is the same struct for
  `file` and `tls`, so the JSON output is identical in shape whichever
  source you inspect.

## Running tests

```sh
go test ./...
go vet ./...
```

Tests generate RSA certificates in memory (valid, expiring-soon, expired)
and exercise PEM/DER parsing, status classification, and live TLS
inspection against a local `httptest` server — no network access needed.

## Tech stack

- Go 1.23, standard library only
- `crypto/x509` / `crypto/tls` for parsing, verification, and handshakes

## License

MIT — see [LICENSE](LICENSE).
