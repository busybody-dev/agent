# Busybody agent

The open-source (Apache-2.0) honeypot agent for Busybody. One agent is one fake host: it opens decoy
ports inside a network and reports anything that touches them to the Busybody hub. Nothing legitimate
talks to a decoy, so every touch matters.

This repo is the agent only. The hub (dashboard, rules, alert grouping, notifications, billing) is a
separate, hosted product.

## Rules that must not break

1. **Outbound HTTPS only.** The agent sends heartbeats and hits to the configured hub and nothing else,
   directly or through the proxy the operator set.
   No telemetry, update checks or third-party calls. The only listening ports are decoys: no
   management, metrics or health port.
2. **Never help an attacker.** No decoy grants a login, runs a command, proxies traffic, or reads or
   writes files on an attacker's behalf. UDP decoys never reply, so they can't be used for amplification.
3. **Everything from the network is hostile.** Bound every read, connection, duration and buffer. A
   malformed or hostile client must never crash the agent or take down another decoy.
4. **Never fail silently.** A dead decoy looks exactly like a quiet network. If a decoy can't bind,
   report it as failed with the reason (`address in use`), keep the others running, and keep sending
   heartbeats. Report dropped hits too.
5. **Captures go to the hub, not to logs.** Send bytes raw and unmodified, including attempted
   passwords, and say when they were truncated. Never write captured data or the agent token to logs,
   errors or warnings. The token is a `config.Secret`, which hides itself when printed. Only
   `internal/hubclient` may call `Reveal()`.
6. **Record, don't judge.** Report every hit. Suppression, deduplication and grouping are hub rules.

## Configuration

- Settings can come from a config file or environment variables. The options will change over time, so
  the reference belongs in `docs/configuration.md`, not here.
- Every setting has a variable named `BUSYBODY_` plus the setting's name. The variable wins over the file.
- A wrong setting, or an unknown one in the config file, stops the agent at startup, with every problem listed at
  once. An unknown `BUSYBODY_` variable is only a warning, in the log and every heartbeat, because others can add
  variables to the agent's environment. A typo must never quietly leave a decoy out.
- The Busybody hub is the default. Someone using it only sets a token; `hub` is needed only to send hits
  to a different receiver, which must work exactly the same way.
- Config lives with the agent. The hub shows what the agent reports; it doesn't push config.

## Decoys

- `ssh` refuses every login and records the usernames, passwords and keys offered.
- `tcp` accepts connections and records the raw payload.
- `udp` stays silent and records datagrams.
- `http` answers every request by asking for a login (HTTP Basic auth), refuses every login and records the
  full request.

More types will be added. Keep each one self-contained behind a shared interface, so adding a type
doesn't touch the others.

## Detection modes

- **Listener** is always on. It sees full connections to decoy ports.
- **Packet mode** is added when raw packets are available (`NET_RAW`). It catches SYN scans
  (`nmap -sS`) on any port that reaches the agent's network namespace, and records the source and SYN
  only. It catches FIN, NULL and Xmas scans (`-sF`, `-sN` and `-sX`) in the same way, and records their
  TCP flags too: any packet without SYN, ACK or RST, which no real connection sends. It also catches ICMP
  echo requests, over IPv4 and IPv6, but no other ICMP messages. The operating system answers them; the
  agent never does.
- With `mode: auto`, missing `NET_RAW` is normal (restricted Kubernetes namespaces drop it). Fall back
  to listener only and report that mode; don't exit.
- Each hit says which mode saw it. A scan followed by a connection is reported by both.
- The source address of a SYN, another scan packet or an ICMP packet can be spoofed; a completed TCP
  handshake proves it. Keep the two distinct in every hit.
- Packet hits also carry the TTL and, for TCP, the window size, which the hub uses for its source OS
  hint.

## Talking to the hub

- The ingest protocol is public, and other receivers implement it. Its spec belongs in
  `docs/protocol.md`. Don't break existing receivers.
- A hit should reach the hub within a couple of seconds.
- A slow or unreachable hub must never block a decoy. Queue hits in bounded memory, retry with backoff,
  and report anything dropped.
- If the hub is unreachable or rejects the token, log the reason clearly, keep the decoys listening and
  keep trying. Don't exit.

## Code

- Go, built as a single static binary without cgo.
- `cmd/busybody-agent` only starts the program. Everything else lives in `internal/`, one package per
  job, and each package's `doc.go` says what it's for. Each decoy type has its own package under
  `internal/decoy/`, and each kind of packet we detect has one under `internal/packet/`.
- Prefer the standard library. Users audit this code, so justify every new dependency in its pull
  request.
- Run `gofmt -l .`, `go vet ./...`, staticcheck (`.github/scripts/staticcheck.sh`) and
  `go test -race ./...` before every commit.
- **All code has 100% unit test coverage.** No exclusions: if something is hard to test, restructure it
  until it isn't.
- That includes the scripts in `.github/scripts`: `test/scripts` tests them, and fails if a line of one never ran.
- **Think through the edge cases before adding code, and test every one.** Coverage only proves a line
  ran, so cover bad input, limits, timeouts, dropped connections, failures and concurrency as well.
  Every bug fix starts with a test that fails without it.
- Test decoys over real loopback sockets.
- **Fuzz everything that interprets outside input.** Code that only records raw bytes doesn't need it.
- **Test both with and without `NET_RAW`.** With it, packet mode must catch scans. Without it, the agent
  must fall back to listener only, report that mode and still catch connections. The pipeline always
  runs both; a test may skip only on a developer's machine that can't provide `NET_RAW`.

## Image

- It must run with a read-only filesystem and no capability beyond `NET_RAW`, and still work without
  `NET_RAW`.
- Ship only the agent binary and what it needs at runtime: no shell or package manager.
- Pin base images by digest.
- The health check is a command in the agent binary, `busybody-agent healthcheck`. It opens no network
  port, needs no writable disk and never touches a decoy, because that would be a hit.
- It fails only when the agent itself is stuck. An unreachable hub, a rejected token or a failed decoy is
  still healthy: a restart fixes none of them and loses the queued hits. An agent that detects it's stuck
  exits, so that it gets restarted.

## CI/CD

**Automation is key.** Once code is pushed, GitHub Actions does everything needed to get working code to
production, with no user input: no approvals, manual triggers or hand-run steps. The automated tests
are the only gate, so they must be good enough to trust. If a change needs a new check or release step,
add it to the pipeline in the same change.

One pipeline runs on every push and every pull request. Each stage starts only if the one before it passed:

1. **Test:** lint, known vulnerabilities, unit tests, fuzz tests and any other code tests. Coverage below 100%
   fails the stage. Every fuzz test runs on random input for a short while, and new ones are picked up by
   themselves. When one fails, fix the cause and commit the input it found as a test.
2. **Build:** build the image.
3. **Test the image end to end:** run the built image read-only against a fake hub, once with `NET_RAW`
   and once without. Touch every decoy type from another container, scan it, and check that each hit and
   heartbeat arrives as `docs/protocol.md` describes. Every example in the docs is tested the
   same way: it has to work as written, and one without a test fails the stage. No image is released until this
   passes.
4. **Release:** sign that same image with cosign, attach an SBOM and publish it to
   `ghcr.io/busybody-dev/agent`. Never rebuild between testing and releasing.
5. **Check the release:** on a clean machine without a login, download the image and the chart as users do, check
   their signatures and run the end-to-end tests on them. If this fails, fix forward.

The Helm chart in `charts/agent` goes through the same stages, and is released with the image under the same version.
Its values have the same names as the agent's settings, so a new setting is added to both.

- A push to `main` releases the next version and moves `latest` to it. Every other branch stops after
  stage 3.
- An image stays inside the pipeline until it has passed every test. One that fails, or that isn't from
  `main`, is thrown away and never reaches a registry.
- Versions are the UTC build date and time, set by the pipeline: `YYYY.MMDD.HHMMSS`, without leading
  zeros in any part, so 5 January 2027 at 09:30:45 is `2027.105.93045`. That keeps them valid SemVer,
  which Helm needs, and they sort in release order. They say nothing about compatibility, so call out
  breaking changes and security fixes in the release notes.
- Pull requests from forks also stop after stage 3, and never get credentials.
- `main` accepts only changes that have already passed the pipeline.
- Only the pipeline publishes, and a released version is never overwritten. The repo has immutable releases on, so
  GitHub refuses to move the tag of one.
- **Fix forward, don't roll back.** If a bad release gets out, push a fix, with a test that would have
  caught it, and let the pipeline release a newer version.
- Pinned base images update themselves, and so does any library with a known vulnerability: a scheduled workflow
  moves them to the version that's needed, runs the whole pipeline on that, and releases it only if it passes. It fails
  if a vulnerability has no fix yet. It must never need a list of libraries.
- The same workflow moves the Go tools that check our code to their newest versions. Each has a script of its own in
  `.github/scripts`. If a new version finds a problem, the old one stays and the workflow fails, without holding up the
  other updates.
- Pin third-party actions by commit SHA, and give each job only the permissions it needs.

## Docs and release notes

- **Every change adds a release note** in the same change: a line in `CHANGELOG.md`, under today's date at
  the top, written for the people who run the agent. The pipeline publishes the lines added since the
  last release.
- **The agent and its docs always match.** Before changing how the agent behaves, read what the docs say
  about it. Then make the code match the docs, or update the docs in the same change. If it isn't clear
  which one is right, ask.
- **Tests check that they match.** A field, setting, default, value or limit that differs between the code and the
  protocol or configuration docs fails the pipeline, and so does a new one that the docs don't have.
- The docs in this repo cover the agent only: installing, configuring and running it, its decoys, and
  the protocol it speaks. Docs for the hub and the rest of Busybody live elsewhere, so link to them
  instead of copying them here.

## Working in this repo

- This repo is public. Don't commit hub internals, design files, real tokens or real captures. Use
  documentation addresses (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) in tests.
- Security reports follow the organisation's `SECURITY.md`, which this repo inherits from
  `busybody-dev/.github`. Don't add a copy here.
- User-facing words: say **agent**, **decoy**, **hit**, **hub**. Not "sensor", "trap" or "event".
- Write messages in plain language that say what happened and what to do next.
