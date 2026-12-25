# Busybody agent

[![Pipeline](https://github.com/busybody-dev/agent/actions/workflows/pipeline.yml/badge.svg?branch=main)](https://github.com/busybody-dev/agent/actions/workflows/pipeline.yml?query=branch%3Amain)
[![Version](https://img.shields.io/github/v/release/busybody-dev/agent?label=version)](https://github.com/busybody-dev/agent/releases/latest)
[![License](https://img.shields.io/github/license/busybody-dev/agent)](LICENSE)

The open-source honeypot agent for [Busybody](https://github.com/busybody-dev). It puts decoys in your
network and reports anything that touches them. Nothing legitimate talks to a decoy, so when something
does, you want to know.

## Run it

Here is how with Docker. For Docker Compose, Helm and plain Kubernetes, see
[install](docs/install.md).

Copy the agent's token from the hub, and choose the decoys:

```bash
docker run --detach --name fake-db-01 --restart unless-stopped \
  --read-only --cap-drop ALL --cap-add NET_RAW \
  --publish 22:22 --publish 5432:5432 \
  --env BUSYBODY_TOKEN=<your token> \
  --env BUSYBODY_NAME=fake-db-01 \
  --env BUSYBODY_ADDRESS=<the address of this machine> \
  --env BUSYBODY_DECOYS=ssh:22,tcp:5432 \
  ghcr.io/busybody-dev/agent:latest
```

Through published ports like these, the agent sees only what touches those ports, and no FIN, NULL or Xmas scans. To
catch every scan of every port, give the container [an address of its
own](docs/install.md#an-address-of-its-own) in your network, for example with Docker's macvlan driver.

Every change to `main` that passes the tests becomes a new version, named after its build date and time in UTC, such
as `2026.1225.93045`. `latest` is always the newest. What changed is in the
[release notes](https://github.com/busybody-dev/agent/releases). The image works on 64-bit
Intel, AMD and ARM machines, and Docker picks the right one.

## How the image is built

It holds only the agent and a list of public certificate authorities, to check the hub's certificate. There
is no shell and no package manager. The agent isn't root in it, and works with a read-only filesystem and without
any capability. `NET_RAW` is optional, for the scans below.

Images are signed by the pipeline that tested them. Check one with [cosign](https://docs.sigstore.dev):

```bash
cosign verify ghcr.io/busybody-dev/agent:latest \
  --certificate-identity https://github.com/busybody-dev/agent/.github/workflows/pipeline.yml@refs/heads/main \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

The Helm chart is signed in the same way. It's at `ghcr.io/busybody-dev/charts/agent`, and has no `latest`, so use a
version.

The Go version and the certificate authorities update by themselves, and so does any library with a known
vulnerability: a daily job runs the new ones through the same tests, and releases them if they pass.

`cosign verify-attestation` with `--type spdxjson` and the same options shows the SBOMs, the lists of
everything inside, one for each kind of processor.

## How it works

You run one agent for each fake host. It opens decoy ports and waits:

- **SSH** refuses every login and records the usernames, passwords and keys tried.
- **HTTP** asks for a username and password, refuses every login and records each request in full.
- **TCP** and **UDP** record whatever is sent to them.

When the agent has the `NET_RAW` capability, it also catches SYN, FIN, NULL and Xmas scans on any
port, and ICMP echo requests, even if nothing ever connects to a decoy.

Hits go to the Busybody hub, which groups them and sends the alerts. To use your own receiver instead,
point the agent at it. The [protocol](docs/protocol.md) is documented.

Set it up with a config file or environment variables. See [configuration](docs/configuration.md).

## What leaves your network

Heartbeats and hits, over outbound HTTPS, to the hub you configure, directly or through your
proxy. Nothing else: no telemetry and no update checks.

- **Hits include what was sent to the decoy,** such as attempted passwords, because that's the evidence.
- **Only the decoys listen.** There is no management port.
- **UDP decoys never reply,** so nobody can use them to attack someone else.

## Help and contributing

- [Changelog](CHANGELOG.md)
- [Getting help](https://github.com/busybody-dev/.github/blob/main/SUPPORT.md)
- [Contributing](https://github.com/busybody-dev/.github/blob/main/CONTRIBUTING.md)
- Found a security problem? Please report it privately. See the
  [security policy](https://github.com/busybody-dev/.github/blob/main/SECURITY.md).

## License

[Apache-2.0](LICENSE)
