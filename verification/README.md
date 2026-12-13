# Reproducing and checking results

Start with the [archived checksum check](../benchmarks/us/README.md#verify-the-files-offline) or the [offline research guide](../research/README.md). These checks require no contact with listed services. A checksum match verifies the bytes against the manifest. Independent replication requires a separate party to perform the work and report its results.

## Scope of the OpenSSL helpers

**The shell and PowerShell scripts initiate live connections.** Do not pass an archived report, the historical sample list or untrusted input to them. Use only records for lab systems you own or whose operators have explicitly authorized the connections in writing. Review every destination, including any resolved landing host, under the [security policy](../SECURITY.md#responsible-scanning).

The helpers compare a narrow OpenSSL 3.5+ result for `X25519MLKEM768` against the CLI’s mixed-offer `pqc_ready` flag, which can include other hybrid groups. Their client settings, parsing and fallback behavior differ from the Go client. `AGREE` and `DISAGREE` describe that binary comparison. Neither confirms a browser result, the full [classification](../METHODOLOGY.md) or the cause of a failed handshake. Report skipped and unresolved cases separately.

## Report a replication or discrepancy

Record the software versions, input digests, observation dates, authorized scope, client profiles, location labels and comparison rule. State who performed the work, whether they helped develop the method, what matched and what remained unexplained. Separate offline analysis of the same files from a genuinely new measurement.

Share only a redacted summary or minimal synthetic case approved for publication. Keep raw reports, hostnames, certificate details and internal tickets private. Follow [private reporting instructions](../SECURITY.md#reporting-a-vulnerability) for possible security issues.
