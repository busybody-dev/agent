# Changelog

What changed, for the people who run the agent. Newest first.

## 2026-12-29

- The docs now say that more types of decoys will follow, and where to suggest one. If you wrote your own receiver, make
  sure that it accepts hits from [types it doesn't know](docs/protocol.md#writing-a-receiver). Nothing changes in how the
  agent works.
- You can now report a security problem to [security@busybody.dev](mailto:security@busybody.dev). For anything else, please
  still open an issue. Only if you can't share the details in public, write to
  [support@busybody.dev](mailto:support@busybody.dev). Nothing changes in how the agent works.

## 2026-12-28

- A change to the docs that breaks the check after a release now stops before the release. Version 2026.1228.153903
  itself is fine: only that check failed. Nothing changes in how the agent works.
- The SBOMs, the lists of everything inside the image, are now also files on the page of each
  [release](https://github.com/busybody-dev/agent/releases), so you can get them without `cosign`.
- [Install](docs/install.md#vm) now keeps the tool that converts the settings of a Flatcar VM off the network, because the
  file has your token in it.
- Fixed: when the daily update moved several libraries at once, it could move one back to an older version, and undo the
  fix of another one with it. This never happened in a release.
- The [README](README.md) now says that the hub will have a free plan. Nothing changes in how the agent works.
- The [README](README.md) and [install](docs/install.md) now link to [busybody.dev](https://busybody.dev), and say that
  the hub isn't open yet. Nothing changes in how the agent works.
- The agent is now built and released on Ubuntu 26.04. It's still tested on 24.04 too. Nothing changes in how it works.
- The [protocol](docs/protocol.md) and [configuration](docs/configuration.md) now link to
  [busybody.dev](https://busybody.dev) too. Nothing changes in how the agent works.

## 2026-12-27

- [Reporting a bug or suggesting a change](https://github.com/busybody-dev/agent/issues/new/choose) now has a form that
  asks for what we need to help. Nothing changes in how the agent works.

## 2026-12-26

- [Install](docs/install.md#vm) now says how to run the agent in a VM of its own, with an example for Flatcar.
- The [protocol](docs/protocol.md) now starts by saying that the agent reports to the hosted Busybody hub by default, so you
  only set `hub` to send hits somewhere else.
- The test in [install](docs/install.md#check-that-it-works) is simpler, and now shows that the `ssh` decoy reports both
  the keys and the passwords that someone tries.
- [Contributing](CONTRIBUTING.md) now says what a change to the agent needs, and how to check yours.
  Nothing changes in how the agent works.
- The [README](README.md) now says, with the other reasons to trust the agent, that it's open source under the
  Apache-2.0 license. Nothing changes in how the agent works.

## 2026-12-25

- The [README](README.md) now starts with what the agent is for, who it's for and why you can trust it in your network.
  Nothing changes in how the agent works.
- Fixed: with a low limit on open files, many connections at once could keep the agent from sending hits to the hub until
  some of them closed. It now always keeps some files free for itself, and shares the rest among the decoys. If the limit
  is far too low, the log and the heartbeats say so.
- [Install](docs/install.md#sizing) now says how much CPU, memory and disk an agent needs.
- [Install](docs/install.md#kubernetes-with-helm) now says how to make the Helm chart always install the same image, by
  its digest.
- Once a release is on GitHub, its version can no longer be moved to other code.
- Fixed: a heartbeat could get lost, or a hit arrive later, when the hub closed a connection just as the agent used it
  again. The log then wrongly said that the hub can't be reached.
- Fixed: a decoy that couldn't take connections, because the agent had too many open files, still counted as listening.
  The log and the heartbeats now say that it failed, and why. The same goes for packet mode, as a warning.
- Fixed: the `ssh` decoy didn't report a login with a key that it can't read, such as a DSA key. It now does, with the
  username and an empty `public_key_b64`.
- The `ssh` decoy is harder to recognise. It now offers the same algorithms as the OpenSSH version it claims to be, in
  the same order, except for a few that it doesn't have. It no longer offers old ones that use SHA-1 and that version
  doesn't have, so a very old SSH client may not get as far as a login.
- Fixed: the `http` decoy didn't recognise a login with more than one space after `Basic`, or after an `Authorization`
  header of another kind.
- Fixed: when the agent stops, it now tries for up to 5 seconds to send the hits that are left, as the docs say. It used
  to give up after the first failure.
- The [protocol](docs/protocol.md) now says that heartbeats ignore `Retry-After`, and how the agent counts pings from more
  than 10000 sources at once.
- Fixed: on a connection too slow to send a full batch of hits within 10 seconds, the agent kept sending the same batch
  and no hit got through any more. After a problem it now starts again with one hit, and sends more as they arrive.
- Fixed: one hit that the hub answers with a `5xx` error no longer holds up all others. They go first, and the agent
  keeps trying that one.
- The heartbeats now have a warning when hits have kept failing for a minute and none got through. Before, only the
  agent's log said so.
- Security: if the password in `HTTPS_PROXY` had a `#` or `?` in it, the agent could log the part before it. It now
  doesn't start with such an address, and says how to write it: `#` as `%23` and `?` as `%3F`. If yours has one, change
  it before you update, and check older logs for it.
- Packet mode now also catches FIN, NULL and Xmas scans, on any port, over IPv4 and IPv6. Their hits have a new field,
  `flags`, which is explained in the [protocol](docs/protocol.md#fin-null-and-xmas-scans). If you wrote your own
  receiver: a `packet` hit on `tcp` is a SYN only if it has no `flags`. Docker doesn't pass these scans on through
  published ports, so to catch them, give the agent [an address of its own](docs/install.md#an-address-of-its-own).
- When the agent stopped, it could sometimes send its last hits twice and log that the hub can't be reached, although
  it could. That's fixed. Hits and heartbeats now each use a connection to the hub of their own.
- The tests that every release has to pass now catch more mistakes. For example, they check that pausing the agent's
  container doesn't make it restart, and that a scan of a TCP port isn't reported as a hit on a `udp` decoy with the
  same number. Nothing changes in how the agent works.
- [Configuration](docs/configuration.md#settings) now has an example of every setting.
- [Install](docs/install.md#an-address-of-its-own) now says when to use `--network host`, and what it needs.
- If the agent shares the network of a machine that runs Docker, as with `--network host`, packet mode no longer reports
  connections from the machine to itself, such as the agent's own to a hub or proxy there.
- [Install](docs/install.md#check-that-it-works) now says how to test a login and a scan, and to do it from another
  device.
- [Configuration](docs/configuration.md#settings) now explains `address` better: it's where attackers reach the decoys.
- Every command in the docs, and every way to use a proxy, is now tried on the image itself for each release.
- When a setting is wrong, the agent no longer counts a missing config file or an unknown `BUSYBODY_` variable as
  another problem. Both are fine by themselves, so it now mentions them in a note.
- The daily check for updates to what the agent is built with now runs at 11:11 UTC.
- A library with a known vulnerability is now updated and released within a day of its fix, without anyone having to
  notice. The release notes say so when it happens.
- The [README](README.md) now shows the newest version, and whether the pipeline passes.
- After each release, the pipeline now downloads the image and the Helm chart the way you do, and tests them again.
- Added a Helm chart, `oci://ghcr.io/busybody-dev/charts/agent`. Its settings have the same names as in the config
  file, and it's released and signed together with the image, under the same version. See
  [install](docs/install.md#kubernetes-with-helm).
- A variable that starts with `BUSYBODY_` but isn't a setting no longer stops the agent. The log and the heartbeats
  warn about it instead, in case it's a typo. A wrong name in the config file still stops the agent.
- Added [install instructions](docs/install.md) for Docker, Docker Compose and Kubernetes. Every release now runs
  these examples first, so they keep working.
- The agent is now released as an image, `ghcr.io/busybody-dev/agent`. It doesn't run as root, and works with a
  read-only filesystem and without any capability. Every image is tested, signed and comes with an SBOM. See
  the [README](README.md) for how to run it. It works on 64-bit Intel, AMD and ARM machines.
- Added packet mode. If the agent has the `NET_RAW` capability, it also reports SYN scans on any port and ICMP
  echo requests, over IPv4 and IPv6. Without it, only the decoys work, and the heartbeats say so. Set
  `mode: listener` to turn it off.
- Added `busybody-agent healthcheck`, for Docker and Kubernetes. It fails only when the agent is stuck, not when
  the hub can't be reached or a decoy failed. An agent that notices it's stuck exits, so let Docker or
  Kubernetes restart it. It avoids a bug in some Ubuntu kernels (CVE-2026-99848) that can freeze the machine.
- The agent now runs: it opens the decoys and reports to the hub until it's stopped. A decoy that can't open
  its port is reported as failed, and tried again every 30 seconds.
- The agent can now send hits and heartbeats to the hub. If the hub can't be reached, up to 32 MiB of hits
  wait in memory, and heartbeats say how many were lost.
- The agent can reach the hub through a proxy. Set the standard `HTTPS_PROXY` and `NO_PROXY` variables.
- Added the `ssh` decoy. It refuses every login, and reports each username with the password or key that was
  tried. It has the same limits as the `tcp` decoy.
- Usernames and passwords are in the same `login` field whether they were tried on an `ssh` or an `http` decoy.
- Added the `http` decoy. It asks every visitor for a username and password, refuses every login, and
  reports each request in full. It has the same limits as the `tcp` decoy.
- Every change to the agent is now also tested with random and broken input.
- Added the `udp` decoy. It reports every IPv4 and IPv6 datagram, even an empty one, and never replies.

## 2026-12-24

- Added the `tcp` decoy. It reports every IPv4 and IPv6 connection, even one that sends nothing, and never
  replies. It closes connections after 60 seconds and keeps at most 256 open at once. Any more are still
  reported.
- The agent's settings are documented in [`docs/configuration.md`](docs/configuration.md). Use a config
  file, environment variables or both. The agent never shows its token in errors or logs.
- The protocol the agent uses to report hits and heartbeats is documented in
  [`docs/protocol.md`](docs/protocol.md), so you can write your own receiver.
