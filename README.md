# Busybody agent

[![Pipeline](https://github.com/busybody-dev/agent/actions/workflows/pipeline.yml/badge.svg?branch=main)](https://github.com/busybody-dev/agent/actions/workflows/pipeline.yml?query=branch%3Amain)
[![Version](https://img.shields.io/github/v/release/busybody-dev/agent?label=version)](https://github.com/busybody-dev/agent/releases/latest)
[![License](https://img.shields.io/github/license/busybody-dev/agent)](LICENSE)

**Know when someone is already inside your network.**

Once an attacker gets past the edge, through a phished laptop, a stolen password or a forgotten server, they start
looking around: scanning for machines, trying logins, opening whatever answers. On a busy network that's easy to miss,
because it looks a lot like normal traffic.

Busybody puts decoys in their way. A decoy looks like one more server, but nothing legitimate has a reason to talk to
it. So when something does, you want to know.

This is the open-source honeypot agent for [Busybody](https://busybody.dev). One agent is one fake host: it opens the
decoys and reports everything that touches them.

## Who it's for

Security, IT, DevOps and engineering teams who run a company's network, servers or Kubernetes clusters, and have no time
to watch them all day. You don't need a security team to use it. It's made for the inside of a network, where a single
touch means something.

- **It never plays along.** It refuses every login and runs nothing, so there is no fake system for an attacker to
  break out of. If you want to study what attackers do once they're in, you need another kind of honeypot.
- **It notices the looking, not only the logins.** It can catch port scans and pings too, including stealthy scans that
  never open a connection, without changing your firewall rules.
- **You find out when it's not working.** A broken decoy looks exactly like a quiet network. So the agent reports a
  decoy that can't start, with the reason, and any hits it had to drop. It also sends a heartbeat every
  minute, and by default the Busybody hub alerts you when three in a row don't arrive.
- **It isn't tied to our hub.** Set one variable, `BUSYBODY_HUB`, to the address of your own receiver, and everything
  goes there instead. The [protocol](docs/protocol.md) is public, and the agent works in exactly the same way.

## Why you can trust it in your network

A security tool shouldn't be a new way in, and you don't have to take our word for it:

- **It's open source.** All of the agent's code is here, under the [Apache-2.0 license](LICENSE). You can read it, build
  it yourself and change it.
- **It only talks to your hub.** Heartbeats and hits leave over outbound HTTPS, to the hub you configure, directly or
  through your proxy. Nothing else: no telemetry and no update checks.
- **Only the decoys listen.** There is no management port.
- **It has next to no privileges.** It isn't root in its image, and works with a read-only filesystem and without any
  capability. The decoys catch every connection and login attempt that way. Adding `NET_RAW` lets the agent also catch
  pings, and scans that never open a connection or that touch ports without a decoy.
- **There is little inside.** The image holds only the agent and a list of public certificate authorities, to check the
  hub's certificate. There is no shell and no package manager.
- **You can check where it came from.** Every image is [signed](#check-the-image) by the pipeline that tested it, and
  comes with a list of everything inside.
- **It can't be turned on others.** UDP decoys never reply, so nobody can use them to attack someone else.

Hits include what was sent to the decoy, such as attempted passwords, because that's the evidence.

## Run it

**The Busybody hub isn't open yet.** It's coming soon, at [busybody.dev](https://busybody.dev), and will have a [free
plan](https://busybody.dev/#pricing) that needs no card. Until then, you can send the hits to [a receiver of your
own](docs/protocol.md#writing-a-receiver).

Here is how to run the agent with Docker. For Docker Compose, Helm, plain Kubernetes and a VM of its own, see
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

## Check the image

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

The SBOMs, the lists of everything inside, are files on the page of each
[release](https://github.com/busybody-dev/agent/releases), one for each kind of processor. They're attached to the image
too, and signed: `cosign verify-attestation` with `--type spdxjson` and the same options shows those.

## How it works

You run one agent for each fake host. It opens decoy ports and waits:

- **SSH** refuses every login and records the usernames, passwords and keys tried.
- **HTTP** asks for a username and password, refuses every login and records each request in full.
- **TCP** and **UDP** record whatever is sent to them.

More types of decoys will follow. If you're missing one, [suggest
it](https://github.com/busybody-dev/agent/issues/new?template=feature.yml).

When the agent has the `NET_RAW` capability, it also catches SYN, FIN, NULL and Xmas scans on any
port, and ICMP echo requests, even if nothing ever connects to a decoy.

Hits go to the Busybody hub, which groups them and sends the alerts. To use your own receiver instead,
point the agent at it. The [protocol](docs/protocol.md) is documented.

Set it up with a config file or environment variables. See [configuration](docs/configuration.md).

## Help and contributing

- [Changelog](CHANGELOG.md)
- [Getting help](https://github.com/busybody-dev/.github/blob/main/SUPPORT.md)
- Found a bug, or missing something? [Open an issue](https://github.com/busybody-dev/agent/issues/new/choose). Only if you
  can't share the details in public, write to [support@busybody.dev](mailto:support@busybody.dev).
- [Contributing](CONTRIBUTING.md)
- Found a security problem? Please report it privately, to [security@busybody.dev](mailto:security@busybody.dev). See
  the [security policy](https://github.com/busybody-dev/.github/blob/main/SECURITY.md).

## License

[Apache-2.0](LICENSE)
