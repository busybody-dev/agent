# Configuration

Set up the agent with a config file, environment variables, or both. If both set the same thing, the
variable wins, so hosts can share one file and differ in a variable or two.

The agent needs a token and at least one decoy. Everything else has a default.

## Settings

| Setting   | Variable           | Default                       | Example                       | What it is |
| --------- | ------------------ | ----------------------------- | ----------------------------- | ---------- |
| `token`   | `BUSYBODY_TOKEN`   | Required                      | `bb_agt_ExampleToken1234`     | Proves to the hub which agent this is. Copy it from the [hub](https://busybody.dev) |
| `decoys`  | `BUSYBODY_DECOYS`  | Required, at least one        | `ssh:22,tcp:5432`             | The decoys to open. See [Decoys](#decoys) |
| `name`    | `BUSYBODY_NAME`    | The machine's hostname        | `fake-db-02`                  | What the hub calls this agent |
| `tags`    | `BUSYBODY_TAGS`    | None                          | `env=prod,team=data`          | Tags for hub rules to match on |
| `address` | `BUSYBODY_ADDRESS` | The agent's own IP address    | `db-02.example.com`           | The IP or FQDN where attackers reach the decoys. The hub shows it as the agent's address |
| `mode`    | `BUSYBODY_MODE`    | `auto`                        | `listener`                    | `auto` or `listener`. See [Mode](#mode) |
| `hub`     | `BUSYBODY_HUB`     | `https://ingest.busybody.dev` | `https://ingest.busybody.dev` | Where to send hits. It must use HTTPS |

The examples are for variables. In [a file](#with-a-file), tags and decoys are lists.

In Docker, set `name`, because a container's hostname is a random ID by default. With Docker's default
network, set `address` too, because the agent's own address there is an internal one that attackers don't use.

## With a file

The agent reads `/etc/busybody/busybody.yaml`:

```yaml
token: ${BUSYBODY_TOKEN}
name: fake-db-02
tags: [env=prod, team=data]
decoys:
  - { type: ssh, port: 22 }
  - { type: tcp, port: 5432 }
  - { type: udp, port: 161 }
  - { type: http, port: 8080 }
```

`${NAME}` takes the token from the environment variable `NAME`, which keeps it out of the file. It works
only for `token`.

## With environment variables

Each variable is `BUSYBODY_` and the setting's name. Separate tags and decoys with commas, and write a
decoy as `type:port`:

```sh
BUSYBODY_TOKEN=<your token>
BUSYBODY_NAME=fake-db-02
BUSYBODY_TAGS=env=prod,team=data
BUSYBODY_DECOYS=ssh:22,tcp:5432,udp:161,http:8080
```

An empty variable counts as not set. Setting `BUSYBODY_TAGS` or `BUSYBODY_DECOYS` replaces the whole list
from the file.

## Decoys

| Type   | What it does                                                             |
| ------ | ------------------------------------------------------------------------ |
| `ssh`  | Refuses every login, and records the usernames, passwords and keys tried |
| `tcp`  | Accepts connections, and records what is sent                            |
| `udp`  | Records what is sent, and never replies                                  |
| `http` | Asks for a login, refuses every one, and records every request in full   |

More types will follow. If you're missing one, [suggest
it](https://github.com/busybody-dev/agent/issues/new?template=feature.yml).

`tcp`, `http` and `ssh` decoys report every connection, even one that sends nothing. They close a connection
after 60 seconds, or once it has sent more than the 64 KiB a hit can hold. Each one keeps at most 256
connections open at once, or fewer if [the agent can open only a few files](#when-something-is-wrong). Any more are
reported, then closed straight away.

An `ssh` decoy looks like OpenSSH on Ubuntu. It gives the same version and offers the same algorithms, except for a
few that the agent doesn't have, so someone who compares them closely can still tell the difference. It reports every
login attempt as its own hit, and allows a few per connection, as a real server does. Its host keys are new each time
the agent starts.

A `tcp` decoy never replies. An `http` decoy answers every request the same way, by asking for a username
and password (HTTP Basic authentication), so every login looks wrong. It closes the connection after each
request.

A `udp` decoy reports every datagram, even an empty one. The source address of a datagram can be faked, so
treat it as a claim, not as proof.

Each decoy needs its own port, except that a `udp` decoy can share a port number with another type.

## Mode

- **`auto`** listens on the decoy ports. If the agent has the `NET_RAW` capability, it also turns on packet
  mode, which catches SYN, FIN, NULL and Xmas scans on any port, and ICMP echo requests.
- **`listener`** only listens on the decoy ports.

Without `NET_RAW`, `auto` works like `listener`. That's normal, for example in restricted Kubernetes
namespaces. The log and every heartbeat say whether packet mode is on.

Packet mode reports every new TCP connection to the machine, not only those to decoys. Give the agent a
network of its own, as Docker and Kubernetes do by default. If it shares one with real services, it reports
everyone who uses them. It ignores what the machine sends to itself, such as a connection to a proxy on the
same machine. The decoys do report those.

FIN, NULL and Xmas scans only reach an agent that has [an address of its own](install.md#an-address-of-its-own). Docker
doesn't pass them on through published ports, and a Kubernetes service may not either. Scans of the pod's own address do
arrive. ACK scans aren't reported, because their packets look like part of a normal connection.

## Behind a proxy

If the agent can only reach the hub through a proxy, set the standard variables. They aren't Busybody
settings, so they have no `BUSYBODY_` in front and don't go in the config file:

- **`HTTPS_PROXY`** is the proxy's address, such as `http://proxy.example.com:3128`. It can start with
  `http://`, `https://` or `socks5://`, and can contain a username and password. In the
  password, write `#` as `%23`, `?` as `%3F` and `/` as `%2F`.
- **`NO_PROXY`** lists the addresses to connect to directly, separated by commas.

The connection to the hub stays encrypted all the way, so the proxy can't read the token or the hits. The
exception is a proxy that decrypts traffic to inspect it. The agent refuses to connect through one, unless you
trust it by setting `SSL_CERT_FILE` to a file with your organisation's certificate.

## Health check

`busybody-agent healthcheck` asks the agent running in the same container whether it works. It exits with 0 if
so, and with 1 if the agent is stuck or doesn't answer. It opens no port, writes no files and never touches a
decoy. The image already has it as its Docker health check. In Kubernetes, use it as a liveness probe:

```yaml
livenessProbe:
  exec:
    command: [busybody-agent, healthcheck]
  periodSeconds: 30
  timeoutSeconds: 10
```

Only a stuck agent fails the check. An unreachable hub, a rejected token or a failed decoy doesn't, because a
restart fixes none of them and loses the hits that are waiting. The log and the heartbeats report those.

An agent that notices it's stuck also exits by itself, with exit code 1. Let Docker or Kubernetes restart it.

## When something is wrong

The agent checks its settings when it starts. If anything is wrong, such as a misspelled name in the config file
or two decoys on one port, it lists every problem and doesn't start. That way a typo can't quietly leave you
without a decoy. The messages never include your token or your proxy's password.

A variable that starts with `BUSYBODY_` but isn't a setting doesn't stop the agent, because something else may have
added it. The log and every heartbeat name it, so check them if a variable seems to do nothing. The variables that
Kubernetes adds for services are ignored without a warning.

If a decoy can't open its port, for example because another program uses it, the other decoys keep running.
The log and every heartbeat say which decoy failed and why, and the agent tries again every 30 seconds.

A decoy can also open its port, but then be unable to read what arrives there, for example because the machine is out of
memory. The log and every heartbeat then say that it failed, and why, until it works again.

Every open connection counts towards the number of files that the agent can open. The agent keeps some of those free, so
that hits still reach the hub during an attack. If the limit is low, each decoy keeps fewer connections open, and the log
says how many. If the limit is far too low, the log and every heartbeat have a warning. Raise it then, in Docker with
`--ulimit nofile=65536`.

If packet mode fails for another reason than a missing `NET_RAW`, the decoys keep running too. The log and
every heartbeat say why. The agent doesn't try again until you restart it.

If you can't find out what's wrong, [open an issue](https://github.com/busybody-dev/agent/issues/new/choose) with the
agent's version and its log. Everyone can read it, so leave out your token, captured data and real addresses.
