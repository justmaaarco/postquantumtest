# U.S. TLS measurement archive

The [10 December 2026 snapshot](snapshots/2026-12-10/) contains results from one run, identified by [workflow run 48609028987](https://github.com/justmaaarco/postquantumtest/actions/runs/48609028987). The four list files document historical selection. **They provide no permission to contact the listed services.**

| Selected group | Targets | Reachable | Hybrid in the mixed Go profile |
|---|---:|---:|---:|
| State portals | 50 | 49 | 32 |
| Federal portals | 35 | 35 | 31 |
| Banks and credit unions | 35 | 35 | 31 |
| Health systems and insurers | 35 | 34 | 26 |
| **Total** | **155** | **153** | **120** |

The four raw JSON reports record CLI version 0.1.1, Go 1.27.5, [methodology v1.1](../../METHODOLOGY.md) and the supplied label `github-us`. The source commit was `4b3fd93`. The complete archived files appear in `ae07bbb`. The label alone cannot verify the runner’s physical location.

The 153 reachable records include 22 classified as `legacy_tls` and one separately classified fallback that also used TLS 1.2. Historical wording about middleboxes reflects a classifier label. The data do not identify a cause, measure actual browser traffic or establish organization-wide adoption.

## Verify the files offline

From the repository root, check the 20 archived files against the included manifest on a system with GNU Coreutils.

```bash
(cd benchmarks/us/snapshots/2026-12-10 && sha256sum -c SHA256SUMS.txt)
```

The [workflow](../../.github/workflows/us-benchmark.yml) checks the archive and synthetic cases on manual dispatch and selected pull requests. It does not schedule new measurements. For evaluation with existing authorized records, see the [research guide](../../research/README.md) and [security policy](../../SECURITY.md#responsible-scanning).
