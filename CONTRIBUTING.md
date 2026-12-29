# Contributing to the agent

Thanks for helping. Start with the [guide for every Busybody
repository](https://github.com/busybody-dev/.github/blob/main/CONTRIBUTING.md). It explains how to report a bug, when
to open an issue before you write code, and what the agent must keep doing. This page adds what a change to the agent needs.

**Found a security problem?** Don't open an issue or a pull request. Write to
[security@busybody.dev](mailto:security@busybody.dev), and follow the [security
policy](https://github.com/busybody-dev/.github/blob/main/SECURITY.md).

## Check your change

You need Linux and the Go version in [go.mod](go.mod). These are the same checks as in the pipeline:

```bash
gofmt -l .
go vet ./... && go vet -tags e2e ./test/e2e
.github/scripts/staticcheck.sh
go test -race -coverprofile=without.out ./...
go test -race -coverprofile=with.out -exec "$PWD/.github/scripts/with-net-raw.sh" ./...
.github/scripts/check-coverage.sh without.out with.out
```

- `gofmt` must print nothing.
- The tests run twice, because the agent must work both without and with the `NET_RAW` capability. The second time needs
  `sudo`, to give the tests that capability and no other.
- The tests of the Helm chart are skipped if you don't have Helm.

The pipeline also runs the fuzz tests, and tests the finished image, the chart and every example in the docs.

## Code

- **Use the standard library** where you can. People read this code before they run it, so give the reason for every new
  dependency in your pull request.
- **Keep each package to one job,** and say in its `doc.go` what that is. Each decoy type has its own package under
  `internal/decoy/`, and each kind of packet under `internal/packet/`.
- **Limit everything that comes from the network:** every read, connection, wait and buffer. A hostile client must never
  crash the agent or stop another decoy.
- **Never fail silently.** A decoy that doesn't work looks exactly like a quiet network, so report it.
- **Keep captured data and the token out of logs and errors.** Captures only go to the hub.

## Tests

- **Every line is tested.** The pipeline fails below 100% coverage, without exceptions. If something is hard to test,
  change the code until it isn't.
- **Test the edge cases too:** bad input, limits, timeouts, dropped connections and things that happen at the same time.
- **Start a bug fix with a test** that fails without it.
- **Add a fuzz test** for code that interprets input from outside. If one fails, commit the input it found.
- **Test decoys over real connections** on the loopback interface.

## Docs and release notes

- **The docs and the agent must match.** Change both in the same pull request. Tests compare the settings, fields and
  limits in the docs with the code, and every example needs a test in `test/e2e/docs_test.go`.
- **A new setting** also goes into the Helm chart, with the same name.
- **Add a line to [CHANGELOG.md](CHANGELOG.md),** under today's date in UTC, for the people who run the agent.
- **Don't break existing receivers.** The [protocol](docs/protocol.md) is public, and others have built on it.

## What not to include

This repository is public, so never commit real tokens, real captures or addresses from a real network. Use the
addresses that are reserved for documentation: `192.0.2.0/24`, `198.51.100.0/24` and `203.0.113.0/24`.

## What happens next

The pipeline tests every pull request, also those from forks. Once a change is on `main` and has passed, it's released
automatically as a new version, so only propose what's ready to run in someone's network.
