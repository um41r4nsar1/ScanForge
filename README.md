# ScanForge

A terminal-based vulnerability scanner for websites and networks. The scan engine is written in C (about 90% of the code); report generation and NVD tooling are in Python (about 10%).

ScanForge is a **detection-only** tool. It identifies exposed services, misconfigurations and known-vulnerable versions. It does not exploit anything, brute-force credentials, or attempt denial of service.

> **Legal notice.** Scan only systems you own or have explicit written permission to test. Unauthorized scanning can be illegal. ScanForge asks you to confirm authorization before every run (`--authorized` for non-interactive use).

---

## Features

| Area | What it checks |
|---|---|
| **Port discovery** | Multithreaded TCP connect sweep (top ports, 1-1024, or all 65535), IPv4 and IPv6 |
| **Service identification** | Banner grabbing with active probes, TLS auto-detection, product and version extraction (SSH, FTP, SMTP, HTTP, MySQL, Redis, and more) |
| **Known vulnerabilities** | Version-range matching against a built-in CVE table plus your own rules (`--vulndb`) |
| **Exposure rules** | Telnet, FTP, SMB, RDP, VNC, databases, Docker API, AJP, NFS, memcached and similar services reachable from the scan origin |
| **Unauthenticated services** | Redis without auth, anonymous FTP, open memcached, open Docker Engine API, open Elasticsearch |
| **TLS** | Expired or soon-to-expire certificates, self-signed certs, hostname mismatch, weak signature hash, short RSA keys, SSLv3/TLS 1.0/1.1 acceptance, weak cipher suites (RC4, 3DES, DES, EXPORT, NULL/anonymous) |
| **Web hardening** | HSTS, CSP, clickjacking, nosniff, Referrer-Policy, version-disclosing headers, cookie flags, CORS origin reflection (with and without credentials), TRACE and risky methods |
| **Sensitive files** (intense) | `.git`, `.env`, `.svn`, `.DS_Store`, `.htpasswd`, private keys, SQL dumps, config backups, phpinfo, server-status, actuator, Werkzeug console, admin panels, directory listings |
| **Input handling** (intense) | Non-destructive tests on parameters found in page links: unencoded reflection (XSS indicator) and database error messages (SQL injection indicator) |
| **UDP** (intense) | DNS open resolver, SNMP default community, NTP, memcached UDP amplification |

Every finding carries a severity (CRITICAL / HIGH / MEDIUM / LOW / INFO), a stable ID, evidence, and a remediation hint.

## Scan modes

| Mode | Flag | Ports | Extra checks |
|---|---|---|---|
| Quick | `-q` | ~60 common ports | Banners, TLS, headers, cookies |
| Normal (default) | `-n` | 1-1024 plus common ports | + CORS, HTTP methods, weak-cipher probe |
| Intense | `-i` | all 65535 | + sensitive-file probes, input tests, UDP probes |

## Build

Requirements: GCC or Clang, `make`, OpenSSL development headers, Python 3.8+ (reports only, standard library only).

```bash
# Debian / Ubuntu
sudo apt install build-essential libssl-dev
# Fedora / RHEL
sudo dnf install gcc make openssl-devel
# macOS (Homebrew)
brew install openssl   # then: make CFLAGS="-I$(brew --prefix openssl)/include" LIBS="-L$(brew --prefix openssl)/lib -lssl -lcrypto"

make            # builds ./scanforge (PIE, RELRO, stack protector, FORTIFY)
sudo make install
```

## Usage

```text
scanforge [options] <target>

  <target>  hostname, IP, or URL (https://example.com:8443/)

  -q, --quick          top ports, banners, TLS and header checks
  -n, --normal         ports 1-1024 + top ports, CORS/method checks (default)
  -i, --intense        all 65535 TCP ports, UDP probes, sensitive-file and input tests
  -p, --ports SPEC     custom ports, e.g. 22,80,8000-8100
  -t, --threads N      concurrent connections for the port sweep (default 200)
  -T, --timeout MS     per-connection timeout in ms (default 1500)
  -o, --output FILE    write JSON results to FILE
      --vulndb FILE    extra version rules: product|lo|hi|cve|severity|description
      --authorized     confirm you are permitted to scan this target
      --no-color       disable ANSI colors
```

Examples:

```bash
# Intense scan of your own host, JSON saved for reporting
scanforge -i --authorized -o scan.json staging.example.com

# Fast web-only check
scanforge -q -p 80,443,8080,8443 https://staging.example.com

# Slower, gentler scan of a fragile network
scanforge -t 50 -T 3000 192.168.1.10
```

**Exit status:** `0` no high/critical findings, `1` error, `2` at least one HIGH or CRITICAL finding (handy for CI gates).

## Reports (Python)

```bash
python3 tools/report.py scan.json -f both -o report      # report.html (dark theme) + report.md
python3 tools/report.py scan.json --baseline last.json   # highlight new and resolved findings
python3 tools/report.py scan.json --enrich               # add CVSS scores from NVD for CVE findings
python3 tools/report.py scan.json --fail-on high         # exit 2 if anything >= high
```

### Custom version rules from NVD

```bash
python3 tools/vulndb_sync.py --cpe cpe:2.3:a:nginx:nginx --name nginx --min-severity high -o data/nginx.db
scanforge --vulndb data/nginx.db example.com
```

Rule format (one per line, `lo <= version < hi`): `product|lo|hi|cve|severity|description`. See `data/custom_vulndb.csv`. Set `NVD_API_KEY` to raise NVD rate limits.

## Architecture

```text
src/
  main.c        CLI, phase orchestration, authorization gate
  core.c        shared context, thread-safe finding store with de-duplication
  net.c         non-blocking connect, UDP exchange, TCP/TLS connection wrapper
  portscan.c    lock-free worker pool for the port sweep and per-port jobs
  service.c     banner grabbing, service ID, exposure rules, unauthenticated-service checks
  vulndb.c      version comparison and CVE range matching
  tlscheck.c    certificate and protocol/cipher audit (OpenSSL)
  http.c        HTTP client, header/cookie/CORS checks, file probes, input tests
  udp.c         UDP service probes
  report.c      terminal output and JSON writer
tools/
  report.py       JSON -> HTML / Markdown, NVD enrichment, baseline diff, CI gate
  vulndb_sync.py  NVD -> ScanForge version rules
```

Scan phases: connect sweep, service identification, TLS and web audit, UDP probes, report. Phases 2 and 3 run in parallel worker pools.

## Limitations

Know what this tool does not do before relying on it:

- **Version matching is banner-based.** Linux distributions backport security fixes without changing version strings, so a match can be a false positive, and hidden or altered banners cause false negatives. Always verify the installed package.
- **TCP connect scanning only.** There is no SYN scan, OS fingerprinting, or evasion; a firewall or IDS will see every connection. Filtered ports cost one timeout each, so full sweeps of filtered hosts are slow (tune `-t` and `-T`).
- **No authenticated or logged-in scanning.** Web checks cover the unauthenticated surface only. Forms and POST bodies are not tested, and the crawler reads only links on the landing page.
- **Input tests are indicators, not proof.** A reflected marker or a database error message suggests a flaw but does not prove exploitability.
- **Not a replacement for a full audit.** Use it alongside tools such as Nmap, OpenVAS/Greenbone, or Burp/ZAP, and manual testing.
- **Built-in CVE table is deliberately small.** Extend it with `--vulndb`.

## Safety design

- Authorization prompt on every run; refuses to run non-interactively without `--authorized`
- Benign probes only: PING, `version`, anonymous FTP login, single-quote and marker strings
- No exploit payloads, credential guessing, or state-changing requests (GET, HEAD and OPTIONS only)
- Bounded response sizes, bounded redirects (none followed), per-connection timeouts

## Extending

- **New exposure rule:** add a row to `RISKY[]` in `src/service.c`.
- **New sensitive-file probe:** add a row to `PROBES[]` in `src/http.c` (path, response marker, severity).
- **New CVE rule:** add to `BUILTIN_DB[]` in `src/vulndb.c`, or ship a `--vulndb` file.
- **New protocol check:** add a `check_*` function in `service.c` and dispatch it at the end of `service_probe()`.

## Testing

The scanner was validated against a local lab (a Python web server with planted `.git`/`.env` files and a SQL-error endpoint, mock FTP/SSH/Redis services, and an `openssl s_server` with a self-signed TLS 1.0 certificate). All planted issues were reported, and an AddressSanitizer + UBSan build ran clean. Not yet validated: live NVD lookups in the Python tools (the parser was tested against mock data), IPv6 targets, and large-network sweeps.

Build with sanitizers yourself:

```bash
gcc -O1 -g -fsanitize=address,undefined -D_GNU_SOURCE src/*.c -o scanforge-asan -lssl -lcrypto -lpthread
```

## License

Choose a license before publishing (MIT or Apache-2.0 are common for security tooling).
