# Busybody agent

The open-source honeypot agent for [Busybody](https://github.com/busybody-dev). It puts decoys in your
network and reports anything that touches them. Nothing legitimate talks to a decoy, so when something
does, you want to know.

> [!NOTE]
> The agent is still being built, and there's no release to run yet. The rest of this page describes how
> it will work.

## How it works

You run one agent for each fake host. It opens decoy ports and waits:

- **SSH** refuses every login and records the usernames, passwords and keys tried.
- **HTTP** asks for a username and password, refuses every login and records each request in full.
- **TCP** and **UDP** record whatever is sent to them.

When the agent has the `NET_RAW` capability, it also catches SYN scans on any port and ICMP echo
requests, even if nothing ever connects to a decoy.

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
