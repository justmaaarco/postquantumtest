# Contributing to postquantumtestio

Thanks for your interest in contributing to **postquantumtestio** (the open-source CLI from [postquantumtest.io](https://postquantumtest.io))!

## Development Setup

`postquantumtestio` uses **Go 1.26+** (pure standard library, zero runtime dependencies) to leverage native `crypto/tls` support for `X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, and `ConnectionState().CurveID`.

```bash
git clone https://github.com/justmaaarco/postquantumtest.git
cd postquantumtest
go test ./...
go build ./cmd/postquantumtestio
```

## Coding Guidelines

- Keep the core scanner **zero-dependency** (Go standard library only) so security teams can audit and ship a single static binary.
- Never silently swallow network errors—preserve classification signals (`clean_tls_alert`, `middlebox_timeout`, `middlebox_reset`, `tcp_unreachable`) so hybrid `ClientHello` intolerance stays observable.
- Add unit tests (using local `crypto/tls` listeners) for any new handshake probe, risk rule, or report format.

## Submitting Pull Requests

1. Fork the repository and create a feature branch (`git checkout -b feat/your-feature`).
2. Run the same checks as CI:
   ```bash
   gofmt -l .            # must print nothing
   go vet ./...
   go test -race ./...
   go run golang.org/x/vuln/cmd/govulncheck@latest ./...
   ```
3. Add a line under **Unreleased** in [CHANGELOG.md](CHANGELOG.md) for user-visible changes.
4. Open a pull request describing the problem solved and any test evidence.

By contributing you agree that your contribution is licensed under the [Apache License 2.0](LICENSE) and to follow the [Code of Conduct](CODE_OF_CONDUCT.md). Please report security issues privately as described in [SECURITY.md](SECURITY.md), not in a pull request.
