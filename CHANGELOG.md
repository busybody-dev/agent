# Changelog

What changed, for the people who run the agent. Newest first.

## 2026-12-24

- The agent's settings are documented in [`docs/configuration.md`](docs/configuration.md). Use a config
  file, environment variables or both. The agent never shows its token in errors or logs.
- The protocol the agent uses to report hits and heartbeats is documented in
  [`docs/protocol.md`](docs/protocol.md), so you can write your own receiver.
