# Review migration evidence offline

This development command reads chronological JSON files and makes no network requests. It asks whether one client observed a sustained change for a service. A positive result is a request for human review. The [proposed protocol](PROTOCOL.md) describes a future evaluation. The bundled cases are artificial, available to the developers and ineligible for that evaluation.

## Run the examples

Use a local Go 1.26 or newer toolchain from the source root. The command is absent from v0.2.0.

```text
go test -count=1 ./internal/diff ./internal/verify ./cmd/postquantumtestio
go run ./cmd/postquantumtestio verify research/fixtures/baseline.json research/fixtures/next.json research/fixtures/day7.json research/fixtures/day30.json
go run ./cmd/postquantumtestio verify --format json --records research/fixtures/records.json research/fixtures/baseline.json research/fixtures/next.json research/fixtures/day7.json research/fixtures/day30.json
```

Only cases 01 and 06 should request review. All 12 actor fields should be unknown on the first run. Adding the optional simulated records changes the actor and reference for those two cases. It must leave every observation and decision unchanged.

| Case | What the fixture checks | Expected decision |
|---|---|---|
| 01 and 06 | Same classical-to-hybrid history, different reported actors | Review both |
| 02 and 10 | Classical again at day 30 or day 7, including recovery by day 30 | Defer both |
| 03 and 04 | Baseline or next observation unavailable | Defer both |
| 05 and 08 | Stable classical or hybrid result | Defer both, no new migration observed |
| 07 | TLS 1.2 to TLS 1.3, classical key exchange on both | Defer |
| 09 and 11 | Missing observation or unverified certificate | Defer both |
| 12 | Hybrid followed by classical at the next observation | Defer |

Dates in the year 2000 simulate elapsed time. Inputs omit unused report fields. Use these files with `verify` only. The examples do not measure operator behavior, prevalence or accuracy.

## Input contract

Supply `BASELINE NEXT [FOLLOWUP ...]` in strictly increasing completion order. The tool checks recorded fields. It cannot authenticate their origin. Retain original reports and a separate log of the planned measurement schedule, collection authority, software build and vantage.

- Expect scan schema 1.1.0 and methodology 1.1. Include start and end times, the same named client and version, Go version, nonempty vantage and ordered hybrid groups. A change of profile yields unknown. Independent documentation still needs to establish the actual instrument and vantage.
- Each row needs the original input, final host, port, matching address and observation time. Keep addresses unique within a report. Changed destination keys can produce two incomplete histories. Do not join them into one episode. Check for changes in service ownership separately.
- The historical field `browser_probe` refers to a mixed Go offer. Require success, a valid recorded chain and mutually consistent status, group and TLS version. Classical fallback after failure cannot establish what the mixed offer would have negotiated.
- Time zero is the second observation. Include **every** scheduled observation, including failures. The two windows are 7 to under 11 and 30 to under 36 elapsed 24-hour days. An intervening classical result establishes reversal. Unknown evidence or a missed window can make persistence inconclusive. An omitted file is invisible to the verifier. Log skipped observations and withhold a positive study decision if the required record is incomplete.
- The command accounts for every file supplied. For a day-35 analysis, supply only the predefined interval ending just before day 36, keep later observations separately, and wait until the cutoff before final scoring. An early review indication can change with later evidence.

## Read the output

JSON schema 0.1.0 includes the ordered SHA-256 digests of the exact file bytes. Keep the unmodified inputs. Digests show whether bytes have changed and say nothing about the accuracy of their contents.

| Output | Meaning |
|---|---|
| `observed_change` | A verified classical-to-hybrid pair produces `hybrid_observed`. Other outcomes are `hybrid_lost`, `stable_classical`, `stable_hybrid` or `unknown`. |
| `persistence` | `observed_day7_and_day30`, `reversal_observed`, `inconclusive`, `pending`, or `not_assessable` if no new transition was seen. The two windows cannot establish uninterrupted availability. |
| `observations` | Per-file times, outcomes and reasons for uncertainty. When no usable row time is available, the report completion time marks the gap. |
| `reported_actor` | Unknown by default. An optional record can supply `operator` or `provider` and a reference. |
| `review` | `review_for_closure` only for an observed transition with qualifying follow-ups. All other histories return `defer`. No ticket is updated. |

Exit code 0 means processing succeeded, including when every row was deferred. A file or data error returns 1. Invalid options or missing arguments return 2 in the compiled binary. Read the JSON decisions in automation.

## Independent assessment

Run predictions **without** `--records` and lock their output before opening the independent answer key. The [sample file](fixtures/records.json) illustrates the optional, later attribution step. Use one JSON array with exactly four fields per record. Supply `address`, `actor`, a redacted opaque `reference` and an RFC 3339 `changed_at` strictly after baseline and through the next observation. A record needs a matching observed transition. Resolve conflicting accounts separately. Retain the original evidence with its custodian.

Never put a raw ticket, credentials, names or customer details into a reference. The output echoes addresses and references. Use isolated, approved records and review release rights before distributing anything. See [methodology](../METHODOLOGY.md) and [scope template](../pilot/SCOPE-TEMPLATE.md).
