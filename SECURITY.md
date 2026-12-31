# Security Policy

## Supported Versions

Security fixes are released for the latest version only. Please upgrade before reporting an issue.

| Version | Supported |
| ------- | --------- |
| Latest release | Yes |
| Older releases | No |

Release binaries are built with a currently supported Go release, so they pick up Go's own `crypto/tls` and `crypto/x509` security fixes. If you build from source, use a supported Go version (see [go.dev/doc/devel/release](https://go.dev/doc/devel/release)).

## Reporting a Vulnerability

If you find a security vulnerability in `postquantumtestio` itself (for example, injection into generated client reports, denial of service while parsing certificates, or a wrong security verdict), please do **not** open a public issue.

Report it privately instead:

- **Preferred:** [open a private security advisory](https://github.com/justmaaarco/postquantumtest/security/advisories/new) on this repository.
- **Email:** hello@postquantumtest.io with "Security" in the subject line.

Please include:

- A clear description of the issue and its impact
- Steps to reproduce (a minimal target configuration or test case helps)
- The version (`postquantumtestio version`) and your OS
- Any suggested remediation

We aim to acknowledge reports within 48 hours and to agree on a disclosure date with you once a fix is ready. We are happy to credit reporters in the advisory.

## Verifying Release Binaries

Each release includes `checksums.txt`. Starting with v0.1.1, archives also carry a signed [build provenance attestation](https://docs.github.com/actions/security-for-github-actions/using-artifact-attestations). Set `FILE` to the downloaded archive path.

For **v0.2.0**, verify the original signing workflow, tag, and commit with the [GitHub CLI](https://cli.github.com/). The workflow identity below records the repository name at build time.

```bash
gh attestation verify "$FILE" --owner justmaaarco \
  --signer-workflow justmaaarco/postquantumtestio/.github/workflows/release.yml \
  --source-ref refs/tags/v0.2.0 \
  --source-digest 26233e0a385a87383c0684fb13529452e7d934d0
```

For **v0.1.1**, use the same command with `refs/tags/v0.1.1` and commit `169274adb63f42d22e28f28a315f3e8256b38ddd`.

For releases built **after the rename**, use the current repository name.

```bash
gh attestation verify "$FILE" --repo justmaaarco/postquantumtest
```

## Responsible Scanning

**Only contact infrastructure you own or have explicit written authorization to assess.** Historical lists, sample files and benchmark reports confer no permission.

The scanner’s default mode uses TLS handshakes. On port 443, `-L` adds an HTTPS `HEAD` request and may retry with `GET` or follow redirects. The parent-domain check does not establish ownership or constrain all destinations to the original scheme and port. Leave discovery disabled unless every request and destination is in scope.

An address range contacts every address in it, including ones you may not know are in use. Your authorization must cover the whole range. `--max-cidr-hosts` stops a scan that would expand to more than 1024 addresses unless you raise it.

The OpenSSL helpers also make live connections using addresses from input reports. Never supply untrusted or archived reports to these helpers. For offline work, use [archive checks](benchmarks/us/README.md) and [report comparisons](METHODOLOGY.md#offline-report-comparison). Keep identifying records and generated bundles private unless the owner authorizes disclosure.
