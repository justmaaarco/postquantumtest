# Post-Quantum Test CLI

**Check whether a TLS server negotiates post-quantum key exchange (ML-KEM) with a Go client, and keep the evidence.** One Go binary, standard library only.

```console
$ go install github.com/justmaaarco/postquantumtest/cmd/postquantumtestio@latest
$ postquantumtestio scan postquantumtest.io

TARGET                  GRADE  STATUS     TLS      KEY EXCHANGE    PQC PROBE  CERT
------                  -----  ------     ---      ------------    ---------  ----
postquantumtest.io:443  A      pqc_ready  TLS 1.3  X25519MLKEM768  ok (31ms)  ECDSA (P-384) 384b, 84d left
```

| You want to | Run |
|---|---|
| Check servers you run | `postquantumtestio scan -f hosts.txt` |
| Add the result to a cryptographic inventory | `postquantumtestio scan --cbom-out cbom.json example.com` (CycloneDX 1.6) |
| Show what changed after a fix | `postquantumtestio diff before.json after.json` |

Timings, certificate details and grades vary by run. The status describes what this Go client observed: `pqc_ready` means the server chose a hybrid group from a mixed offer, and `pqc_forced` means it chose a classical one but accepted a hybrid-only retry. A browser or another network can get a different result.

Only scan servers you own or have permission to test. Our own site, `postquantumtest.io`, is fine to try.

Prefer a browser? [postquantumtest.io](https://postquantumtest.io) runs a related check. Its [December 2026 study](https://postquantumtest.io/study) covers 873 sites, measured with the website's own scanner rather than this CLI.

[Quick start](#quick-start) · [Measurement methodology](METHODOLOGY.md) · [Offline research guide](research/README.md) · [Study protocol](research/PROTOCOL.md) · [Companion website](https://postquantumtest.io) · [Cite this work](#research-and-citation)

## What the result means

A team migrating a cloud service may see one successful hybrid key exchange and still need to decide whether to close the change ticket. Check that the service, client profile and observation location match before comparing reports. Evidence of persistence and the cause of a change must come from separate records.

- **Hybrid negotiation.** `pqc_ready` means the mixed Go offer negotiated a hybrid group. `pqc_forced` means the mixed offer negotiated a classical group and a hybrid-only follow-up succeeded. Browser clients can produce different results.
- **Uncertain outcomes.** A failed follow-up cannot rule out hybrid support. A timeout or reset followed by a successful classical fallback cannot identify the responsible device or setting.
- **Certificate evidence.** The client inspects the certificate chain separately. A hybrid exchange alone cannot establish certificate validity or an organization’s security posture.

The CLI exports JSON, Markdown, printable HTML and CBOM reports. Offline comparisons can include the original inputs and a SHA-256 manifest. The [methodology](METHODOLOGY.md) explains the labels and limits. See [verification](verification/README.md) for independent review.

## U.S. snapshot of 10 December 2026

The [archive](benchmarks/us/README.md) records 120 hybrid results among 153 reachable targets out of 155 selected. Percentages below use reachable records in each group. This was one run with the supplied location label `github-us`.

| Selected group | Reachable | Hybrid with mixed offer | Other reachable results |
|---|---:|---:|---|
| State portals | 49 / 50 | 32 (65.3%) | 7 classical TLS 1.3, 10 legacy |
| Federal portals | 35 / 35 | 31 (88.6%) | 3 legacy, 1 classical fallback after a failed mixed handshake |
| Banks and credit unions | 35 / 35 | 31 (88.6%) | 4 legacy |
| Health systems and insurers | 34 / 35 | 26 (76.5%) | 3 classical TLS 1.3, 5 legacy |

See the [U.S. study](https://postquantumtest.io/study/us) for downloads and measurement notes. The lists document historical selection and confer no authorization for new tests.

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
VERSION=0.3.1          # the latest version on the Releases page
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

Requires **Go 1.26+**. Tags through v0.2.0 declare the previous module path, so use v0.3.0 or later.

```bash
go install github.com/justmaaarco/postquantumtest/cmd/postquantumtestio@latest
```

### Build from Source / Cross-Compile All Platforms

```bash
git clone https://github.com/justmaaarco/postquantumtest.git
cd postquantumtest
go build -o postquantumtestio ./cmd/postquantumtestio

# Cross-compile macOS, Linux, and Windows release archives into dist/
make build-all                         # macOS / Linux
.\scripts\build-all.ps1 -Version 0.3.1 # Windows PowerShell
```

---

## Quick Start

From the repository root, compare an archived report with itself. This exercises the comparison without contacting any listed service.

```bash
postquantumtestio diff benchmarks/us/snapshots/2026-12-10/us-states.json benchmarks/us/snapshots/2026-12-10/us-states.json
```

Expect no hybrid upgrades or regressions. Since [v0.3.0](CHANGELOG.md), the unreachable record stays `unknown` even when compared with itself.

With two authorized local reports, export a comparison and its input checksums.

```bash
postquantumtestio diff --evidence-dir evidence-bundle baseline.json current.json
```

Keep the bundle private. It contains copies of the original reports. For a controlled evaluation with synthetic records, see the [offline research guide](research/README.md).

### Before a live measurement

Only use `scan` on services you own or have explicit written permission to assess. On port 443, `-L` sends HTTP requests and can contact other destinations. The redirect heuristic cannot establish authorization. See the [security policy](SECURITY.md#responsible-scanning).

---

## CLI Reference

The [research guide](research/README.md) documents the development verifier.

```text
postquantumtestio scan [flags] [target ...]

Flags:
  -f, --file <path>         Read targets from file (one per line; "-" for stdin)
  -c, --concurrency <n>     Concurrent workers (default 20)
  -t, --timeout <duration>  Per-probe TCP/TLS timeout (default 8s)
  -p, --port <port>         Default port when omitted (default 443)
  -L, --follow-redirects    Discover a landing host using HTTP requests on port 443
  --retry <n>               Extra attempts per probe after a timeout, a reset or a failed connection (default 0)
  --retry-delay <duration>  Wait before the first retry; doubles each time (default 250ms)
  --max-cidr-hosts <n>      Most addresses a scan may expand from CIDR ranges (default 1024)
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
  --md-out <path>           Also write Markdown comparison report to path
  --html-out <path>         Also write print-to-PDF HTML comparison report to path
  --evidence-dir <dir>      Write inputs, reports and SHA256SUMS.txt
  --client <name>           Override organization name
  --author <name>           Override author or operator name
  --title <text>            Custom diff report title
  --no-color                Disable ANSI colors in table output
  --quiet                   Suppress stderr progress logs
```

---

## Public JSON API (No API Key Required)

The companion service provides keyless `GET` endpoints. Its [OpenAPI specification](https://postquantumtest.io/api/v1/openapi.json) and [terms](https://postquantumtest.io/terms) describe usage and caching. The web and CLI clients can use different measurement profiles.

| Endpoint | Purpose |
|---|---|
| `/api/v1/study/summary` | Aggregate counts from the archived studies |
| `/api/v1/study/site?domain={domain}` | Lookup in the December 9 web dataset |
| `/api/v1/check?domain={domain}` | May trigger a live measurement. Use only within authorized scope. |

The summary endpoint reads existing study data.

```bash
curl -fsS "https://postquantumtest.io/api/v1/study/summary"
```

## Research and citation

Marco Di Rosa · [ORCID 0009-0002-6468-6139](https://orcid.org/0009-0002-6468-6139)

| What you used | Zenodo DOI |
| --- | --- |
| [CLI v0.3.1](https://github.com/justmaaarco/postquantumtest/releases/tag/v0.3.1) for a specific run | [10.5281/zenodo.25377326](https://doi.org/10.5281/zenodo.25377326) |
| The CLI as a project (all archived versions) | [10.5281/zenodo.25377325](https://doi.org/10.5281/zenodo.25377325) |
| [Website measurements from 9 December 2026](https://postquantumtest.io/study#citations) | [10.5281/zenodo.25065465](https://doi.org/10.5281/zenodo.25065465) |

For reproducibility, cite the version you ran. [CITATION.cff](CITATION.cff) provides the software citation. The website scanner collected the 9 December dataset. The [U.S. snapshot](https://postquantumtest.io/study/us) has its own citation and downloads.

### Research materials

- [U.S. benchmark](benchmarks/us/README.md) includes the original snapshot and instructions for offline integrity checks.
- [Operator pilot](pilot/README.md) invites a retrospective review of one change using authorized records kept locally.
- [Verification guide](verification/README.md) explains what a comparison with another TLS implementation can establish.

## Roadmap

- [ ] Evaluate migration decisions against independent change histories, including incomplete records and reversals.
- [ ] Report errors, inconclusive cases, time to decision and independent review outcomes under the [study protocol](research/PROTOCOL.md).

---

## Responsible Use

Only scan endpoints you own or have explicit written authorization to assess. See [SECURITY.md](SECURITY.md).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md), the [Code of Conduct](CODE_OF_CONDUCT.md) and the [changelog](CHANGELOG.md). Please report vulnerabilities privately as described in [SECURITY.md](SECURITY.md).

## License

Licensed under the [Apache License 2.0](LICENSE).
