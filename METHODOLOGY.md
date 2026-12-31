# TLS measurement methodology v1.1

This describes the Go CLI `postquantumtestio`. A result concerns one client, endpoint, network path and time. The web service and earlier datasets use different implementations. The [research protocol](research/PROTOCOL.md) describes how to evaluate a migration decision separately.

## Scope and network activity

Use existing reports for offline comparisons. For a live measurement, [authorization](SECURITY.md#responsible-scanning) must cover every host, port and request. An archived hostname is no grant of permission.

The default port is 443. Without `-L`, the CLI makes TLS connections without requesting a web page. **On port 443, `-L` adds HTTP traffic.** Discovery starts with an HTTPS `HEAD` request to the root path and can retry with `GET` after a 403 or 405. It uses the HTTP client’s normal certificate checks and may contact additional destinations.

The redirect filter uses a limited parent-domain heuristic. It cannot establish common ownership or enforce a fixed scheme and port. Leave the option off if the full route is outside the agreed scope or uncertain. If discovery returns a different host, the TLS measurement uses that host on port 443. Otherwise it uses the original host. Keep the input and the measured address. Differences between them alone cannot establish which service visitors used.

## What the Go client measures

The scanner records TCP connectivity separately from TLS negotiation. It uses a mixed offer first and at most one of two follow-ups. Each follow-up creates a new connection, which can reach a different backend.

1. **Mixed offer.** The first client permits TLS 1.2 or newer and configures `X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024` and classical groups. The JSON field `browser_probe` is a historical name. Go controls the handshake it sends. Group configuration alone establishes neither the precise wire order nor what a browser would negotiate.
2. **Hybrid-only follow-up.** After a classical TLS 1.3 result, the client retries with the three hybrid groups and TLS 1.3. Inspect `pqc_probe` to distinguish a successful hybrid negotiation from an unsuccessful follow-up.
3. **Classical fallback.** If the mixed handshake fails after TCP connected, the client may try a classical profile with a lower TLS minimum and different cipher options. Multiple settings change, so this comparison cannot isolate packet size, a device or a server setting as the cause.

Each probe makes one attempt by default. `--retry` allows extra attempts after a timeout, a reset or early close during the handshake, or a failed TCP connection. Other handshake errors are not retried. `attempts` in the JSON report records how many were made. A probe that succeeds on a retry hides the earlier failure, so a server that sometimes drops the mixed offer can appear as `pqc_ready` instead of `intolerant`. Use the same `--retry` value for scans you intend to compare.

| Status | Observation |
|---|---|
| `pqc_ready` | The initial mixed offer negotiated a hybrid group. |
| `pqc_forced` | The initial result was classical TLS 1.3 and the hybrid-only follow-up negotiated a hybrid group. |
| `classical_only` | A classical TLS 1.3 result was observed without a confirmed hybrid result. Inspect follow-up errors before drawing conclusions about support. |
| `legacy_tls` | The selected result used TLS 1.2 or earlier, subject to the fallback priority below. |
| `intolerant` | A timeout, reset or abrupt end during the mixed attempt was followed by classical success. This label takes priority over `legacy_tls` even when fallback used TLS 1.2. |
| `unreachable` | No usable TLS observation was obtained. Input, DNS, connection and handshake failures can all produce this label. |

The historical labels `middlebox_timeout` and `middlebox_reset` describe symptoms. They do not identify a middlebox. `clean_tls_alert` can also record a first negotiation below TLS 1.3. Check the probe details before interpreting failure counts. Routing, timing, the Go version and client settings may affect results. `--vantage` records a user-supplied label and cannot verify location.

## Certificates, grades and exports

To record a negotiation even with a certificate problem, the measurement client checks the chain after the handshake using the measured hostname, scan time and trust roots. Inspect `chain_valid` separately. Leaf public-key type and certificate signature algorithm answer different questions.

The headline percentage divides `pqc_ready` by reachable records. Report the denominator and missing observations alongside it. With no reachable records, the percentage is undefined even if the software emits zero. Grades and the overall score are project heuristics. See the [scoring implementation](internal/scanner/score.go).

The CycloneDX 1.6 cryptographic bill of materials (CBOM) summarizes observed assets. For key exchange, the exporter maps ML-KEM-768 hybrids to level 3, ML-KEM-1024 hybrids to level 5 and classical exchange to 0. Forced support is recorded separately. An export cannot establish compliance, certificate security or a complete organizational inventory.

## Offline report comparison

The diff JSON schema 1.1.0, introduced in [v0.3.0](CHANGELOG.md), differs from the v0.2.0 binary. The CLI matches lowercased address, falling back to host and port or input. Duplicate or empty keys yield one unknown per ambiguous key. Changed inputs, report schema differences, recorded mixed-offer failures and fallback-only results also yield unknown. A different final address can produce an added and a removed record.

- An unreachable, unrecognized or missing status on a matched pair yields `unknown`. Differences in vantage, scanner name or version, Go version, methodology or ordered hybrid groups also yield `unknown`. These pairs are excluded from improvement and regression counts.
- If both reports omit the same metadata, the comparison may still run with a warning in `comparison_note`. Confirm comparability separately. The summary includes `unknown`. Aggregate percentage and score deltas are `null` unless the same nonempty set is matched with no unknowns.
- A legacy `remediated` label means the observed status, grade or findings improved. A two-report comparison cannot establish persistence, attribution or whether someone should close a ticket.

An evidence bundle contains the original JSON inputs, comparison reports and a SHA-256 manifest. Store hashes separately if you need an independent reference. Checksums alone cannot authenticate the source or validate the measurements.
