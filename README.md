# Post-Quantum Test CLI

**Preference-aware Post-Quantum Cryptography (PQC) & TLS readiness measurement CLI with CycloneDX 1.6 CBOM generation, middlebox intolerance diagnostics, and SHA-256-verified remediation diffing.**

Built in pure Go (`crypto/tls`, Go 1.26+) with zero external dependencies for **U.S. infrastructure teams, public-sector operators, and security researchers** tracking TLS 1.3 ML-KEM migration under **NIST IR 8547, NIST SP 800-52r2, CNSA 2.0, OMB M-23-02, and RFC 10024**. Companion web checker: [postquantumtest.io](https://postquantumtest.io).

---

## In Plain English: What This Does & Why It Matters

Even though large-scale quantum computers do not exist yet, attackers can **copy and store encrypted internet traffic today** and unlock it years from now once quantum hardware matures ("Harvest Now, Decrypt Later"). That puts long-lived medical records, banking sessions, and government portals at risk right now unless websites enable a NIST-standardized post-quantum hybrid key exchange (`X25519MLKEM768`).

![Why post-quantum TLS matters: Harvest Now, Decrypt Later](docs/assets/harvest-now-decrypt-later.svg)

`postquantumtestio` is a lightweight, non-invasive measurement tool that checks whether public websites are actually protected — and gives organizations verifiable proof when they fix gaps:

- **Checks websites like a normal visitor's browser:** It opens only standard HTTPS connections (no logins, no scraping, no intrusive probes) to see which cryptographic lock the server picks.
- **Catches hidden misconfigurations & broken firewalls:** It distinguishes sites that are protected by default (`pqc_ready`) from sites where post-quantum security is installed but turned down (`pqc_forced`), outdated (`legacy_tls`), or blocked by old perimeter firewalls (`intolerant`).
- **Creates audit-ready before/after proof:** Generates plain-English PDF-ready reports, standard CycloneDX 1.6 cryptographic inventories (CBOM), and tamper-evident SHA-256 before/after remediation bundles (`postquantumtestio diff`).

![How postquantumtestio checks a website in 3 non-invasive steps](docs/assets/how-it-works-cascade.svg)

### Snapshot: First U.S. Infrastructure Benchmark (10 Dec 2026)

Measured from U.S.-hosted runners (`github-us`, [workflow run `48609028987`](https://github.com/justmaaarco/postquantumtest/actions/runs/48609028987)) using [`benchmarks/us/`](benchmarks/us/README.md):

[Read and cite the U.S. benchmark on Post-Quantum Test](https://postquantumtest.io/study/us) for sector denominators, measurement notes, and versioned JSON, CBOM, and checksum downloads.

| U.S. Sector | Reachable | Quantum-Safe Default (`pqc_ready`) | Gaps Observed |
|---|---|---|---|
| **U.S. State Portals (50)** | 49 / 50 | **32 (65.3%)** | 7 classical TLS 1.3 · 10 legacy TLS 1.2 |
| **U.S. Federal Portals (35)** | 35 / 35 | **31 (88.6%)** | 3 legacy TLS 1.2 · 1 hybrid `ClientHello` middlebox reset (`energy.gov`) |
| **U.S. Banks & Credit Unions (35)** | 35 / 35 | **31 (88.6%)** | 4 legacy TLS 1.2 |
| **U.S. Health Systems & Insurers (35)** | 34 / 35 | **26 (76.5%)** | 3 classical TLS 1.3 · 5 legacy TLS 1.2 |

---

## Why postquantumtestio?

Most TLS scanners only tell you whether a server speaks TLS 1.3. Turning on Post-Quantum hybrid key exchange (`X25519MLKEM768`) in production exposes three real-world operational blind spots:

1. **Expired/invalid certs hide cryptographic telemetry** — Standard TLS clients abort before you can inspect the negotiated key exchange. `postquantumtestio` runs `InsecureSkipVerify` during the probe and performs **manual `x509` chain verification afterwards**, so you always capture `ConnectionState().CurveID` *and* still catch expired/broken chains.
2. **Server-preferred classical fallback (`pqc_forced`)** — Some TLS 1.3 servers support ML-KEM only when a client refuses classical curves, leaving normal browsers exposed to Harvest-Now-Decrypt-Later (HNDL). The 3-step preference-aware cascade separates default browser negotiation (`pqc_ready`) from forced-only support (`pqc_forced`).
3. **~1.2 KB hybrid `ClientHello` middlebox intolerance** — Legacy firewalls, WAFs, and DPI load balancers frequently blackhole (timeout) or TCP-reset larger ML-KEM `ClientHello` packets while accepting classical TLS. `postquantumtestio` separates **TCP connect** from **TLS handshake** to distinguish:
   - `clean_tls_alert` (server cleanly rejected hybrid ML-KEM, no middlebox breakage)
   - `middlebox_timeout` (TCP succeeded, hybrid `ClientHello` silently dropped / blackholed)
   - `middlebox_reset` (TCP `RST` or abrupt `EOF` right after sending hybrid `ClientHello`)
   - `tcp_unreachable` (host/port unreachable)

---

## Features

- **Three-step preference-aware PQC cascade**:
  1. **Probe 1 (Browser-like)**: Offers standardized hybrid ML-KEM curves (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`) ahead of classical curves (`X25519`, `P-256`, `P-384`, `P-521`) to test what modern browsers negotiate by default (`pqc_ready`).
  2. **Probe 2 (Strict PQC-only)**: If Probe 1 negotiates TLS 1.3 with a classical group, tests strictly ML-KEM curves to distinguish `pqc_forced` ("supported but not preferred") from `classical_only`.
  3. **Probe 3 (Small classical fallback)**: If Probe 1 fails after TCP succeeded, falls back to a compact classical ClientHello (TLS 1.0–1.3) to classify ~1.2 KB hybrid `ClientHello` middlebox intolerance (`intolerant`) and measure legacy TLS servers.
- **Before/after remediation diff & SHA-256 evidence bundles (`postquantumtestio diff`)**: Compare baseline and verification JSON snapshots across endpoints, track PQC upgrades and resolved middlebox intolerance, and export tamper-evident bundles (`SHA256SUMS.txt` + HTML/Markdown/JSON).
- **Confirmed middlebox intolerance detection**: Flags endpoints where the ~1.2 KB hybrid `ClientHello` timed out or reset, while a smaller classical handshake succeeded.
- **Manual X.509 certificate inspection**: Public key algorithm/bits, expiry countdown, chain validity, SANs, and SHA-256 fingerprint—even on expired certificates.
- **CycloneDX 1.6 CBOM export (`--format cbom` / `--cbom-out`)**: Machine-readable Cryptographic Bill of Materials with `nistQuantumSecurityLevel` mapped for NIST IR 8547 and CNSA 2.0 inventories.
- **Print-to-PDF HTML & Markdown assessment reports (`--html-out` / `--md-out`)**: Self-contained reports with `--client` and `--author` metadata and a 30/60/90-day migration roadmap.
- **Cross-platform, zero external dependencies**: Pure Go standard library, single static binary for **macOS, Linux, and Windows**.

See [METHODOLOGY.md](METHODOLOGY.md) for the full probe specification and [verification/](verification/README.md) to independently replicate results against OpenSSL 3.5+.
For a single endpoint, the [OpenSSL walkthrough](https://postquantumtest.io/learn/check-post-quantum-tls-openssl) shows both handshakes and how to read the negotiated group.

---

## Installation

The repository is now [`justmaaarco/postquantumtest`](https://github.com/justmaaarco/postquantumtest). The command and release archives still use `postquantumtestio`. If you cloned the CLI before the rename, update its remote before pulling or pushing.

```bash
git remote set-url origin https://github.com/justmaaarco/postquantumtest.git
```

### Prebuilt Binaries (macOS, Linux, Windows)

Download the archive for your OS and architecture from **[GitHub Releases](https://github.com/justmaaarco/postquantumtest/releases/latest)** (`darwin_arm64`, `darwin_amd64`, `linux_amd64`, `linux_arm64`, `windows_amd64`, `windows_arm64`) and check it against `checksums.txt` before running it.

**macOS (Apple Silicon / Intel) & Linux:**

```bash
VERSION=0.2.0          # the latest version on the Releases page
OS=darwin ARCH=arm64   # OS: darwin or linux; ARCH: arm64 or amd64
FILE="postquantumtestio_${VERSION}_${OS}_${ARCH}.tar.gz"
BASE="https://github.com/justmaaarco/postquantumtest/releases/download/v${VERSION}"

curl -sSfLO "$BASE/$FILE"
curl -sSfLO "$BASE/checksums.txt"
grep " $FILE\$" checksums.txt | shasum -a 256 -c -   # must print "OK"

tar -xzf "$FILE" postquantumtestio
sudo mv postquantumtestio /usr/local/bin/postquantumtestio
postquantumtestio version
```

**Windows (PowerShell):** download the `.zip` and `checksums.txt`, then compare the output of `(Get-FileHash .\postquantumtestio_<version>_windows_amd64.zip -Algorithm SHA256).Hash.ToLower()` with the matching line in `checksums.txt`.

To verify the build origin, follow the [attestation instructions for your release](SECURITY.md#verifying-release-binaries). The signing identity changed with the repository name.

> **macOS note:** If Gatekeeper warns on an unsigned binary downloaded via browser, run `xattr -d com.apple.quarantine /usr/local/bin/postquantumtestio`.

### Install via Go (macOS, Linux, Windows)

Requires **Go 1.26+**. Use `@main` until the first release with the new module path. Tags through v0.2.0 declare the previous path.

```bash
go install github.com/justmaaarco/postquantumtest/cmd/postquantumtestio@main
```

### Build from Source / Cross-Compile All Platforms

```bash
git clone https://github.com/justmaaarco/postquantumtest.git
cd postquantumtest
go build -o postquantumtestio ./cmd/postquantumtestio

# Cross-compile macOS, Linux, and Windows release archives into dist/
make build-all                         # macOS / Linux
.\scripts\build-all.ps1 -Version 0.2.0 # Windows PowerShell
```

---

## Quick Start

### Scan one or more domains

```bash
postquantumtestio scan -L nist.gov cisa.gov cloudflare.com
```

### Generate an operator assessment package (JSON + CBOM + Markdown + PDF-ready HTML)

```bash
postquantumtestio scan -L -f benchmarks/us/us-states.txt \
  --vantage us-east \
  --client "State Infrastructure Baseline" \
  --author "Marco Di Rosa" \
  --cbom-out reports/us-states.cbom.json \
  --html-out reports/us-states-report.html \
  --md-out reports/us-states-report.md \
  --json-out reports/us-states.json
```

Open `reports/us-states-report.html` in any browser and press **Ctrl/Cmd+P -> Save as PDF** for a clean, offline-safe report.

### Export CycloneDX 1.6 CBOM from stdin

```bash
cat domains.txt | postquantumtestio scan -f - --format cbom --quiet > inventory.cbom.json
```

### Verify remediation before & after with an evidence bundle

```bash
postquantumtestio scan -L -f targets.txt --vantage us-east --json-out baseline.json
# ... after enabling X25519MLKEM768 or resolving middlebox intolerance ...
postquantumtestio scan -L -f targets.txt --vantage us-east --json-out current.json
postquantumtestio diff baseline.json current.json --evidence-dir evidence-bundle/
```

---

## CLI Reference

```text
postquantumtestio scan [flags] [target ...]

Flags:
  -f, --file <path>         Read targets from file (one per line; "-" for stdin)
  -c, --concurrency <n>     Concurrent workers (default 20)
  -t, --timeout <duration>  Per-probe TCP/TLS timeout (default 8s)
  -p, --port <port>         Default port when omitted (default 443)
  -L, --follow-redirects    Follow same-domain HTTPS redirects (e.g. apex -> www) before probing
  --format <fmt>            Primary output: table, json, cbom, markdown, html (default table)
  -o, --output <path>       Write primary output to file instead of stdout
  --json-out <path>         Also write full JSON report to path
  --cbom-out <path>         Also write CycloneDX 1.6 CBOM JSON to path
  --md-out <path>           Also write executive Markdown report to path
  --html-out <path>         Also write print-to-PDF HTML report to path
  --client <name>           Organization name for executive/CBOM reports
  --author <name>           Author or operator name for reports
  --title <text>            Custom report title
  --vantage <label>         Measurement vantage label (e.g. "us-east", "local-verify")
  --no-color                Disable ANSI colors in table output
  --quiet                   Suppress stderr progress logs

postquantumtestio diff [flags] <baseline.json> <current.json>

Flags:
  --format <fmt>            Primary output: table, json, markdown, html (default table)
  -o, --output <path>       Write primary output to file instead of stdout
  --json-out <path>         Also write diff JSON to path
  --md-out <path>           Also write Markdown remediation report to path
  --html-out <path>         Also write print-to-PDF HTML remediation report to path
  --evidence-dir <dir>      Write full tamper-evident bundle + SHA256SUMS.txt
  --client <name>           Override organization name
  --author <name>           Override author or operator name
  --title <text>            Custom diff report title
  --no-color                Disable ANSI colors in table output
  --quiet                   Suppress stderr progress logs
```

---

## Public JSON API (No API Key Required)

Need to check a single domain or query the December 2026 benchmarks from a script, CI job, or AI agent without installing the CLI? The companion web service exposes free, keyless `GET` endpoints documented by an [OpenAPI 3.1 specification](https://postquantumtest.io/api/v1/openapi.json):

| Endpoint | Purpose |
|---|---|
| `GET https://postquantumtest.io/api/v1/check?domain=cloudflare.com` | Live browser-like ML-KEM TLS check with same-domain apex redirect resolution, forced-only detection, and certificate metadata (10-min cache; 30 fresh checks/hr per IP) |
| `GET https://postquantumtest.io/api/v1/study/site?domain=barclays.co.uk` | Instant CC BY 4.0 lookup across the 873 reachable domains in the December 2026 global, UK, and EU benchmark (`404` JSON if absent) |
| `GET https://postquantumtest.io/api/v1/study/summary` | Aggregate sector adoption totals for both the global/UK/EU (873 sites) and U.S. critical-sector (155 sites) benchmarks |

```bash
curl -fsS "https://postquantumtest.io/api/v1/check?domain=cloudflare.com"
curl -fsS "https://postquantumtest.io/api/v1/study/site?domain=barclays.co.uk"
curl -fsS "https://postquantumtest.io/api/v1/study/summary"
```

Benchmark data is licensed under CC BY 4.0; live check responses may be cached for up to 24 hours (see [API terms](https://postquantumtest.io/terms)). For bulk scanning, middlebox intolerance classification, CycloneDX 1.6 CBOMs, or SHA-256 diff bundles, run the local `postquantumtestio` CLI above.

---

## U.S. Critical-Sector Benchmarks, Pilot Program & Replication

- **U.S. Critical-Sector Benchmarks ([`benchmarks/us/`](benchmarks/us/README.md)):** Curated non-invasive public target lists across all 50 U.S. state portals, 35 federal executive portals, 35 U.S. banks/credit unions, and 35 U.S. health systems/insurers, paired with a monthly U.S.-vantage GitHub Actions workflow.
- **U.S. Operator Pilot Program ([`pilot/`](pilot/README.md)):** Permission-first, zero-cost readiness baselines, CycloneDX 1.6 CBOMs, and SHA-256-verified before/after remediation bundles for U.S. public-sector, banking, healthcare, university, and critical-infrastructure operators.
- **Independent Replication ([`verification/`](verification/README.md)):** 50-domain public test vector and OpenSSL 3.5+ `s_client` cross-check scripts (`bash` and PowerShell).
- **Software citation:** See [`CITATION.cff`](CITATION.cff).
- **December 2026 HTTPS measurements:** Cite the [versioned dataset on Zenodo](https://doi.org/10.5281/zenodo.25065465). The archive includes the CSV, JSON, methodology, and offline reproduction script.

---

## Roadmap

- [x] Three-step preference-aware `X25519MLKEM768` cascade (`pqc_ready` vs. `pqc_forced`) + classical fallback
- [x] Additional standardized PQC curves (`SecP256r1MLKEM768`, `SecP384r1MLKEM1024`)
- [x] Hybrid `ClientHello` middlebox timeout/reset vs. clean TLS alert classification
- [x] Manual `x509` chain verification & certificate hygiene findings
- [x] CycloneDX 1.6 CBOM JSON export & print-to-PDF HTML / Markdown reports
- [x] Diff mode (`postquantumtestio diff`) with SHA-256 evidence bundles
- [x] Same-domain redirect resolution (`-L`) & U.S. critical-sector benchmark suite
- [ ] Longitudinal U.S. sector snapshots & immutable Zenodo DOI dataset releases
- [ ] Multi-vantage U.S. comparison reports (CDN POP / regional WAF variance)

---

## Responsible Use

Only scan endpoints you own or have explicit written authorization to assess. See [SECURITY.md](SECURITY.md).

## Contributing

Contributions are welcome: see [CONTRIBUTING.md](CONTRIBUTING.md), the [Code of Conduct](CODE_OF_CONDUCT.md) and the [changelog](CHANGELOG.md). Please report vulnerabilities privately as described in [SECURITY.md](SECURITY.md).

## License

Licensed under the [Apache License 2.0](LICENSE).
