# QuickSSL

A fast, single-file, zero-dependency Ruby CLI tool for inspecting TLS/SSL certificates served by any domain, URL, or IP address.

## Features

- **Zero dependencies** — Single executable script using only the Ruby standard library (Ruby 3.0+).
- **Flexible input parsing** — Accepts bare domains, full URLs (stripping scheme, credentials, path, query, and fragment), custom ports, IPv4/IPv6 addresses (including bracketed `[IPv6]:port`), and Internationalized Domain Names (IDNs via built-in RFC 3492 Punycode encoding).
- **Inspects broken and legacy endpoints** — Completes the TLS handshake down to TLS 1.0 without aborting on trust errors so expired, self-signed, or misconfigured certificates can still be examined.
- **Reports every problem at once** — Evaluates the full chain against the system OpenSSL trust store (for the `SSL server` purpose) and lists all issues instead of stopping at the first error:
  - Hostname and IP coverage checked strictly against SANs (no CN fallback; IP targets require a matching IP SAN)
  - Expired or not-yet-valid leaf and CA certificates
  - Self-signed certificates, untrusted root CAs, and incomplete chains (naming the missing issuer)
  - Weak signature algorithms (`MD2`, `MD4`, `MD5`, `SHA-1`) across the chain (excluding root CA self-signatures)
  - Weak public keys (`RSA < 2048-bit`, `DSA < 2048-bit`, `EC < 224-bit`)
- **Clear warnings and status** — Warns on outdated protocols (`TLSv1`, `TLSv1.1`) and highlights certificates expiring within 14 days.
- **Script-friendly and terminal-safe** — Structured exit codes, automatic ANSI color disable when piped or when `NO_COLOR` is set, and control-character sanitization on untrusted certificate fields.

## Requirements

- Ruby 3.0 or newer (standard library only; no external gems)

## Installation

### Clone and symlink (recommended)

Clone the repository and symlink `ssl.rb` into a directory on your `PATH` (for example `~/.local/bin`):

```bash
git clone https://github.com/pku188/QuickSSL.git
cd QuickSSL
chmod +x ssl.rb
mkdir -p ~/.local/bin
ln -s "$PWD/ssl.rb" ~/.local/bin/ssl
```

Or install system-wide:

```bash
sudo ln -s "$PWD/ssl.rb" /usr/local/bin/ssl
```

### Direct download

```bash
mkdir -p ~/.local/bin
curl -fsSL https://raw.githubusercontent.com/pku188/QuickSSL/main/ssl.rb -o ~/.local/bin/ssl
chmod +x ~/.local/bin/ssl
```

You can also run the script directly without installing it:

```bash
./ssl.rb example.com
# or
ruby ssl.rb example.com
```

## Usage

```text
ssl <domain | URL | IP>[:port] ...
```

Options:
- `-h`, `--help` — show usage information and exit.

### Examples

```bash
# Check a single domain (defaults to port 443)
ssl example.com

# Check multiple targets in one run
ssl example.com github.com expired.badssl.com

# Full URLs are normalized automatically
ssl "https://example.com/docs/getting-started?ref=nav#top"

# Specify a custom port
ssl example.com:8443

# Check IPv4 and IPv6 addresses (SNI is omitted for IP targets)
ssl 1.1.1.1
ssl 2606:4700:4700::1111
ssl "[2606:4700:4700::1111]:443"

# Internationalized Domain Names (IDN) are converted to Punycode automatically
ssl münchen.de
```

## Example Output

```text
$ ssl example.com expired.badssl.com

 example.com (93.184.216.34, TLSv1.3)
 SANs:    www.example.com  example.com
 Expires: 15-03-2027 (in 79 days)
 Issuer:  DigiCert Inc – DigiCert Global G3 TLS ECC SHA384 2020 CA1

 ✔ Certificate is valid

 expired.badssl.com (104.154.89.105, TLSv1.2)
 SANs:    *.badssl.com  badssl.com
 Expires: 12-04-2015 (expired 4276 days ago)
 Issuer:  COMODO CA Limited – COMODO RSA Domain Validation Secure Server CA

 ✘ SSL certificate has expired
```

## Configuration

### Color Output

ANSI colors are enabled automatically when output goes to an interactive terminal and disabled automatically when piped or redirected. Set the `NO_COLOR` environment variable to any non-empty value to disable colors unconditionally:

```bash
NO_COLOR=1 ssl example.com
```

### Built-in Defaults

Built-in defaults are defined as constants in `ssl.rb` (`Certificate` and `Report`) and can be adjusted directly if desired:

| Constant | Default | Description |
| --- | --- | --- |
| `CONNECT_TIMEOUT` | `5` | DNS resolution and TCP connect timeout (seconds) |
| `HANDSHAKE_TIMEOUT` | `10` | TLS handshake timeout (seconds) |
| `EXPIRY_WARNING_DAYS` | `14` | Highlight certificates expiring within this many days |
| `MIN_RSA_BITS` | `2048` | Minimum accepted RSA public key size (bits) |
| `MIN_DSA_BITS` | `2048` | Minimum accepted DSA public key size (bits) |
| `MIN_EC_BITS` | `224` | Minimum accepted EC public key size (bits) |
| `OUTDATED_TLS` | `TLSv1`, `TLSv1.1` | Protocol versions flagged with an outdated-protocol warning |

## Exit Codes

| Code | Meaning |
| --- | --- |
| `0` | All checked certificates are valid (or `-h` / `--help` was shown) |
| `1` | One or more certificates failed validation (expired, hostname mismatch, untrusted/incomplete chain, weak crypto, etc.) |
| `2` | Invalid target, missing arguments, DNS failure, timeout, or TCP/TLS connection error |
| `130` | Interrupted (`Ctrl+C`) |

Outdated protocol warnings (`TLSv1`, `TLSv1.1`) and upcoming expiry highlights (within 14 days) are shown visually in the report and do not trigger exit code `1`. When multiple targets are checked at once, QuickSSL exits with the highest exit code encountered across all targets.

```bash
# Use in scripts or CI checks
ssl example.com > /dev/null && echo "Certificate OK"
```

## License

Copyright (c) 2026 Przemysław Kucaj. Released under the [MIT License](LICENSE).
