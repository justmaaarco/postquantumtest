# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- Bounded IPv4 and IPv6 CIDR target expansion during target loading (positional arguments, `-f` file, and stdin), including optional port suffixes (`192.0.2.0/24:8443`, `[2001:db8::/126]:8443`), automatic exclusion of IPv4 network/broadcast addresses for `/30` and wider prefixes, and a `--max-cidr-hosts` safety cap (default `65536`). `NormalizeTarget` now returns a descriptive error on unexpanded CIDR inputs instead of silently truncating `/prefix`.
- Per-probe transient retries with exponential backoff and jitter (`--retry`, default `3`, `0` to disable; `--retry-delay`, default `250ms`) for `FailureTCPUnreachable`, `FailureMiddleboxTimeout`, and `FailureMiddleboxReset`, while skipping retries on deterministic errors such as `FailureCleanTLSAlert` and aborting backoff immediately on context cancellation. `ProbeDetail` now records an optional `attempts` count (`omitempty`) while keeping JSON schema `1.1.0` compatibility.

### Fixed

- Escape all untrusted report fields in Markdown (`WriteMarkdown`) and diff Markdown (`WriteDiffMarkdown`) outputs using `mdText` and CommonMark/GFM-safe backtick fencing (`mdCode`) so values containing backticks, pipes, newlines, or HTML cannot break out of inline code spans, table cells, or headings.

### Changed

- Executive and diff HTML reports now share one accessible base shell with a skip link, `<main>` landmark, semantic KPI summary description lists, `<h3>` finding headings, table captions with `scope="col"` / `scope="row"` headers, and keyboard-focusable horizontal scroll wrappers for 320px viewport reflow.
- Documentation SVG diagrams (`docs/assets/harvest-now-decrypt-later.svg` and `docs/assets/how-it-works-cascade.svg`) now use finite CSS-only motion (`<= 5s`) with `@media (prefers-reduced-motion: reduce)` guards and static fallback coordinates instead of infinite SMIL `<animateMotion>` and CSS loops.

## [0.3.1] - 2026-12-14

### Fixed

- `scan`, `diff` and `verify` now accept flags after the other arguments. `scan example.com --quiet` used to treat `--quiet` as a second target and try to connect to it. Put `--` before an argument that starts with a hyphen.

### Changed

- The README opens with the install command, a real scan and the main uses.

## [0.3.0] - 2026-12-14

### Added

- New offline `verify` command for reviewing changes across consecutive reports. JSON schema 0.1.0 separates persistence, supplied attribution and whether to request human review. See the [research protocol](research/PROTOCOL.md).

### Research safeguards

- Replace the scheduled third-party benchmark with manual or pull-request checks of the archive and local fixtures. Describe the Go client, optional HTTP redirect requests and limits of interpreting handshake failures.

### Changed

- The CLI repository and Go module moved to `github.com/justmaaarco/postquantumtest`. The executable remains `postquantumtestio`. See [installation](README.md#installation) for the new Git remote and Go install command.

### Fixed

- `go install github.com/justmaaarco/postquantumtest/cmd/postquantumtestio@latest` works again. v0.2.0 was the latest tag, and it declared the module's old path.
- CBOM exports now validate against the CycloneDX 1.6 schema. Every export with a certificate had a `certificateState` field, which 1.6 does not define, and a `signatureAlgorithmRef` that named an algorithm instead of referring to a component. Both values are now component properties: `postquantumtestio:certificate_state` and `postquantumtestio:signature_algorithm`. Anything that reads the two old fields needs to change. CBOM files from v0.2.0 and earlier, including the archived December 10 set, keep them.
- A copy installed with `go install` now reports its release version instead of a development version. Its reports can be compared with reports from a release binary built with the same Go version.
- `diff` now marks matched endpoints as `unknown` when either observation is unreachable, missing a status or unrecognized, when a mixed offer failed or service identity is ambiguous, or when the snapshots differ in schema, vantage, methodology, scanner, Go version or ordered PQC groups. These pairs cannot count as upgrades, regressions, fixes or unchanged results.
- Diff JSON 1.1.0 adds `summary.unknown` and `comparison_note`. Aggregate score and percentage deltas are `null` unless the same nonempty endpoint set is comparable. Human-readable reports describe observed improvements. The legacy JSON label `remediated` conveys no causal attribution.

## [0.2.0] - 2026-12-10

### Added

- **Three-step preference-aware PQC probe cascade**: Probe 1 now offers browser-like hybrid ML-KEM curves (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`) ahead of classical curves (`X25519`, `P-256`, `P-384`, `P-521`); Probe 2 runs strictly PQC-only on classical TLS 1.3 responses to distinguish `pqc_forced` ("supported only when forced") from `classical_only`; Probe 3 runs a small classical-only fallback to detect ~1.2 KB hybrid `ClientHello` middlebox intolerance and legacy TLS 1.0–1.2 servers.
- **Additional standardized ML-KEM hybrid curves**: Added `SecP256r1MLKEM768` (NIST Category 3) and `SecP384r1MLKEM1024` (NIST Category 5 / CNSA 2.0) alongside `X25519MLKEM768`.
- **Remediation diff & tamper-evident evidence bundles (`postquantumtestio diff`)**: Compare baseline and current JSON scan snapshots across endpoints, track PQC upgrades, regressions, and resolved middlebox intolerance, and export JSON, Markdown, print-to-PDF HTML, and `--evidence-dir` bundles with verbatim inputs and `SHA256SUMS.txt`.
- **Same-domain redirect resolution (`-L` / `--follow-redirects`)**: Optionally resolves apex redirects within the same parent domain (e.g. `ca.gov` → `www.ca.gov`) using standard TLS verification before running the probe cascade.
- **Reproducibility metadata (`--vantage`, `methodology_version`, `go_version`, `offered_pqc_groups`)** recorded in JSON reports (schema `1.1.0`) and report headers.
- **Open methodology & independent verification harness**: Added `METHODOLOGY.md`, `verification/sample-targets.txt` (50 U.S. targets), and OpenSSL 3.5+ cross-check scripts (`crosscheck-openssl.sh` and `crosscheck-openssl.ps1`).
- **U.S. critical-sector benchmark suite & immutable baseline**: Added `benchmarks/us/` (50 U.S. states, 35 federal portals, 35 U.S. banks/credit unions, 35 U.S. health systems/insurers), `.github/workflows/us-benchmark.yml` (`github-us`), and the verified `2026-12-10` snapshot under `benchmarks/us/snapshots/2026-12-10/`.
- **U.S. operator pilot templates & citation metadata**: Added `pilot/` (`README.md`, `SCOPE-TEMPLATE.md`, `REMEDIATION-CONFIRMATION-TEMPLATE.md`), `CITATION.cff`, and plain-English animated SVG diagrams in `docs/assets/` and `README.md`.

### Changed

- Refocused finding framework mappings and report copy on U.S. & technical standards (`NIST IR 8547`, `NIST SP 800-52r2`, `CNSA 2.0`, `OMB M-23-02`, `RFC 10024`, `RFC 8446`, `PCI DSS 4.0`, `SOC 2`, `ISO 27001`).
- Reused `browserCfg.Clone()` for Probe 2 and enabled standard TLS verification on redirect discovery, eliminating unnecessary `InsecureSkipVerify` usages.

### Removed

- Removed `.github/FUNDING.yml` and commercial/tip-jar links from `README.md`.

## [0.1.1] - 2026-12-10

### Security

- Release binaries are now built with the latest supported Go release. v0.1.0 was built with Go 1.25.14, which no longer receives security fixes, and includes four standard-library vulnerabilities reachable from this tool: GO-2026-6809 (`crypto/x509`, compromised intermediates not distrusted), GO-2026-6607 (`crypto/tls`), and GO-2026-6599 / GO-2026-6600 (`html/template`). **Upgrade from v0.1.0.**
- The Markdown report now escapes text that can come from scanned servers or the command line, so certificate names cannot add links, images or HTML to a client report.
- Releases now carry a signed build provenance attestation (`gh attestation verify`).

### Fixed

- Servers that only support legacy cipher suites (RSA key exchange or 3DES, no longer offered by Go's defaults) were reported as `unreachable`. They are now measured and reported as `legacy_tls`.
- The HTML report showed a literal `&middot;` between compliance frameworks.

### Changed

- Minimum Go version for building from source is now 1.26.
- Report output directories are created with `0750` permissions instead of `0755`.

## [0.1.0] - 2026-12-10

### Added

- Initial release: two-handshake PQC cascade (`X25519MLKEM768`, then classical fallback), middlebox intolerance detection, X.509 inspection, and table, JSON, CycloneDX 1.6 CBOM, Markdown and HTML reports.

[Unreleased]: https://github.com/justmaaarco/postquantumtest/compare/v0.3.1...HEAD
[0.3.1]: https://github.com/justmaaarco/postquantumtest/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/justmaaarco/postquantumtest/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/justmaaarco/postquantumtest/compare/v0.1.1...v0.2.0
[0.1.1]: https://github.com/justmaaarco/postquantumtest/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/justmaaarco/postquantumtest/releases/tag/v0.1.0
