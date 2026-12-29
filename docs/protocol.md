# Ingest protocol

How the Busybody agent reports to a hub. By default, that's the hosted Busybody hub, which is coming soon at
[busybody.dev](https://busybody.dev). For that one, you only set a `token`.

Any receiver that you write can speak this protocol too. To send everything there instead, set `hub` in the agent's
[settings](configuration.md) to its address, and `token` to one that it accepts. It gets exactly the same requests.

The agent makes outbound HTTPS requests only. A hub never connects to the agent, and nothing in a
response changes how the agent behaves beyond when it sends next.

## Requests

Everything goes to one endpoint, under the configured `hub` address (`https://ingest.busybody.dev` by
default):

```http
POST /v1/events
Authorization: Bearer <agent token>
Content-Type: application/json
User-Agent: busybody-agent/<version>
```

The body is either one event (a JSON object) or a batch (a JSON array of events). Receivers must accept
both. A body is at most 1 MiB, however many events it holds.
Hits are sent as soon as they happen, so batches only form during a burst or after the hub was
unreachable.

- The agent requires HTTPS with a valid certificate and TLS 1.2 or later.
- It doesn't follow redirects, so its token is never sent to another address.
- Each request times out after 10 seconds.

## Events

Every event has these fields:

| Field   | Type   | Meaning                                                                      |
| ------- | ------ | ---------------------------------------------------------------------------- |
| `id`    | string | A UUID, unique to this event. It stays the same when the event is sent again |
| `event` | string | `hit` or `heartbeat`                                                         |
| `agent` | string | The agent's `name` setting                                                   |
| `ts`    | string | When it happened, by the agent's clock: RFC 3339, in UTC                     |

The token decides which agent an event belongs to. Treat `agent` as a label, not as proof of identity.

Fields that don't apply are left out. Names ending in `_b64` hold bytes exactly as an attacker sent
them, base64-encoded, because they may not be valid text.

## Hits

A hit is one touch of the agent: a packet, a connection, a login attempt, a web request or a datagram.

```json
{
  "id": "0b9f6c1e-6a0e-4c39-9a53-0f3f6f0f7a11",
  "event": "hit",
  "agent": "fake-db-01",
  "ts": "2026-11-25T00:07:41.208Z",
  "via": "listener",
  "decoy": { "type": "tcp", "port": 5432 },
  "source": { "ip": "192.0.2.14", "port": 51544, "claimed": false },
  "dest": { "ip": "192.0.2.40", "port": 5432, "proto": "tcp" },
  "detail": {
    "bytes_in": 71,
    "truncated": false,
    "duration_ms": 2140,
    "capture_b64": "AAAACATSFi8AAAA/AAMAAHVzZXIAcG9zdGdyZXMAZGF0YWJhc2UAcG9zdGdyZXMAYXBwbGljYXRpb25fbmFtZQBwc3FsAAA="
  }
}
```

| Field            | Meaning                                                                             |
| ---------------- | ----------------------------------------------------------------------------------- |
| `via`            | `listener` or `packet`: which detection mode saw it                                 |
| `decoy`          | The decoy on that port. Left out when a scan touches a port that has no decoy       |
| `source.ip`      | Where it came from                                                                  |
| `source.port`    | The source port. Left out for ICMP                                                  |
| `source.claimed` | `true` when the address is unproven and could be spoofed. `false` once a TCP handshake has completed |
| `dest`           | The address, port and `proto` (`tcp`, `udp` or `icmp`) that were touched, as the agent sees them. ICMP has no port |
| `detail`         | What was captured. It depends on the kind of hit                                    |

A scan followed by a connection produces a `packet` hit and a `listener` hit, each with its own `id`.

### TCP, UDP and HTTP

One hit per TCP connection, UDP datagram or HTTP request.

| Field in `detail` | Meaning                                                                        |
| ----------------- | ------------------------------------------------------------------------------ |
| `bytes_in`        | How many bytes the agent received                                              |
| `capture_b64`     | Those bytes, up to the first 64 KiB. For HTTP, the whole request with its headers |
| `truncated`       | `true` when more arrived than `capture_b64` holds                              |
| `duration_ms`     | How long the connection was open. TCP and HTTP only                            |
| `partial`         | `true` when the connection is still open. See below                            |
| `login`           | The [login](#logins) an HTTP request holds, if any                             |

The agent closes the connection after each HTTP request. A connection that closes before a whole request
arrives is still a hit, with whatever was sent.

UDP hits always have `claimed: true`, because UDP has no handshake.

**Partial hits.** A client can hold a connection open for a long time, and the alert shouldn't wait for
it. If a TCP connection is still open after 2 seconds, or an HTTP request still hasn't fully arrived, the
agent sends the hit straight away with `partial: true`. When the connection closes, it sends the complete
hit with the same `id` and without `partial`.

### SSH

One hit per login attempt, sent as it happens, with the [login](#logins) in `detail`:

```json
{
  "id": "5d0a4b52-3c0f-4a57-8a3e-7e4f0c1f2b22",
  "event": "hit",
  "agent": "fake-db-01",
  "ts": "2026-11-25T00:09:12.530Z",
  "via": "listener",
  "decoy": { "type": "ssh", "port": 22 },
  "source": { "ip": "192.0.2.77", "port": 40112, "claimed": false },
  "dest": { "ip": "192.0.2.40", "port": 22, "proto": "tcp" },
  "detail": {
    "login": { "method": "password", "user_b64": "cm9vdA==", "password_b64": "aHVudGVyMg==" }
  }
}
```

A connection without a login attempt is reported as a TCP connection, with the `ssh` decoy. If the first
attempt takes longer than 2 seconds, the partial hit for the connection has already been sent, so the
complete one follows as well.

### Logins

`login` is always in `detail` and looks the same for every type of decoy. Today, `ssh` and `http` hits can
have one. `http` logins always use the `password` method.

```json
{ "method": "password", "user_b64": "cm9vdA==", "password_b64": "aHVudGVyMg==" }
```

```json
{ "method": "publickey", "user_b64": "cm9vdA==", "public_key_b64": "AAAAC3NzaC1lZDI1NTE5AAAAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f" }
```

| Field            | Meaning                                                                             |
| ---------------- | ----------------------------------------------------------------------------------- |
| `method`         | `password` or `publickey`                                                           |
| `user_b64`       | The username                                                                        |
| `password_b64`   | The password. Only for `password`, and can be empty                                 |
| `public_key_b64` | The key that was offered, in SSH wire format. Only for `publickey`. Empty if it's a key that the agent can't read, such as a DSA key |

They're in base64 because a client can send bytes that aren't valid text. Every login is refused.

### SYN scans

One hit per TCP SYN seen in packet mode, on any port. No connection exists yet, so there is no captured
data and `claimed` is always `true`.

```json
{
  "id": "a7c3f7de-91b4-4f0c-b1de-2f8f4f6a3c33",
  "event": "hit",
  "agent": "fake-db-01",
  "ts": "2026-11-25T00:05:03.402Z",
  "via": "packet",
  "source": { "ip": "192.0.2.14", "port": 43210, "claimed": true },
  "dest": { "ip": "192.0.2.40", "port": 3389, "proto": "tcp" },
  "detail": { "bytes_in": 0, "ttl": 64, "window": 64240 }
}
```

`ttl` and `window` come from the packet and hint at the source's operating system.

### FIN, NULL and Xmas scans

Some scans never send a SYN, to stay unnoticed. Packet mode reports every TCP packet without SYN, ACK or RST, on any
port, because no real connection sends one. Each is a hit, and `claimed` is always `true`.

```json
{
  "id": "f3d9a1c4-52b7-4e08-9c6d-2a7b8e1f5d66",
  "event": "hit",
  "agent": "fake-db-01",
  "ts": "2026-11-25T00:05:09.655Z",
  "via": "packet",
  "source": { "ip": "192.0.2.14", "port": 43211, "claimed": true },
  "dest": { "ip": "192.0.2.40", "port": 3389, "proto": "tcp" },
  "detail": { "flags": ["fin", "psh", "urg"], "ttl": 52, "window": 1024 }
}
```

`flags` holds the TCP flags in the packet: `fin`, `psh`, `urg`, `ece` and `cwr`. They tell the scans apart: a FIN scan has
only `fin`, an Xmas scan has `fin`, `psh` and `urg`, and a NULL scan has none, so its list is empty. Only these hits have
`flags`. A `packet` hit on `tcp` without it is a SYN.

### ICMP

Packet mode also reports ICMP echo requests (pings), over IPv4 and IPv6. `proto` is `icmp` for both.
Other ICMP messages aren't reported.

```json
{
  "id": "c4b8d2e6-1f3a-4e59-a0c7-9d6e5f4a3b55",
  "event": "hit",
  "agent": "fake-db-01",
  "ts": "2026-11-25T00:04:58.117Z",
  "via": "packet",
  "source": { "ip": "192.0.2.14", "claimed": true },
  "dest": { "ip": "192.0.2.40", "proto": "icmp" },
  "detail": { "count": 1, "ttl": 64 }
}
```

The first echo request from a source is reported straight away. If the same source keeps sending them to the
same address, the agent counts the rest and reports them as one hit a minute. `count` is how many requests
the hit covers, and `ts` and `ttl` are those of the first of them. `claimed` is always `true`, because the source of an ICMP
packet can be spoofed.

The agent counts at most 10000 sources at once for each version of IP, because an attacker can fake any number of them.
Requests from any more are reported one by one, each with a `count` of 1.

## Heartbeats

The agent sends a heartbeat when it starts and then every 60 seconds. If they stop, treat the agent as
missing: a dead decoy looks exactly like a quiet network. The Busybody hub alerts after 3 misses by
default.

```json
{
  "id": "e1f2a9b0-77c5-4d1b-8f63-5b8d9c0e4d44",
  "event": "heartbeat",
  "agent": "fake-printer-2f",
  "ts": "2026-11-25T00:01:12Z",
  "version": "2026.1124.93045",
  "uptime_s": 570240,
  "mode": "auto",
  "packet_mode": true,
  "address": "192.0.2.50",
  "tags": ["env=office", "site=tlv"],
  "decoys": [
    { "type": "udp", "port": 161, "status": "listening" },
    { "type": "tcp", "port": 9100, "status": "failed", "error": "address in use" }
  ],
  "dropped_hits": 0,
  "warnings": []
}
```

| Field          | Meaning                                                                               |
| -------------- | ------------------------------------------------------------------------------------- |
| `version`      | The agent's version                                                                   |
| `uptime_s`     | Seconds since the agent started                                                       |
| `mode`         | The mode set in the config                                                            |
| `packet_mode`  | Whether packet mode is on. With `false`, only the decoys see anything: SYN, FIN, NULL and Xmas scans, and ICMP, aren't seen |
| `address`      | Where attackers reach the decoys: an IP or FQDN. See below                            |
| `tags`         | Tags from the config, for rules to match on                                           |
| `decoys`       | Every configured decoy, `listening` or `failed`. A failed one can't open its port, or can't read what arrives there. It says why in `error`, and the agent keeps trying |
| `dropped_hits` | Hits lost since the agent started. See below                                          |
| `warnings`     | Problems that need someone's attention, in plain language                             |

**`dropped_hits`** counts hits that never reached the hub, because the queue filled up, the hub refused them,
or datagrams or packets arrived faster than the agent could read them. In packet mode the number can be too
high, because Linux may also count packets that the agent wouldn't have reported.

**`warnings`** also says when hits have kept failing for a minute and none got through. The heartbeats may still arrive
then, so without it the agent would look healthy.

**`address`** is the agent's own IP address, the one it uses to reach the hub or the proxy in between. Behind NAT, such as Docker's default network, that's an internal address, so the `address`
setting can replace it with any IP or FQDN. The setting changes only this field: `dest` in
a hit is always what the agent saw.

Heartbeats are sent on their own, never in a batch, so waiting hits can't delay them. A heartbeat that
fails isn't sent again; the next one replaces it. They ignore `Retry-After`, and keep going out every 60 seconds.

## Responses

The agent looks only at the status code and `Retry-After`, and ignores the body.

| Status                  | Meaning                  | What the agent does                                             |
| ----------------------- | ------------------------ | --------------------------------------------------------------- |
| Any `2xx`               | Every event is stored    | Removes them from its queue                                     |
| `400`, `422`            | An event is invalid      | Splits the batch in half and tries each part, until only the invalid events are left. Drops those |
| `401`, `403`            | The token is rejected    | Keeps its hits and tries again every minute                     |
| `413`                   | The body is too large    | Splits the batch. Drops a single event that is still too large  |
| `429`, `503`            | Slow down                | Waits as long as `Retry-After` says, up to 5 minutes            |
| Anything else, or no answer | A temporary problem  | Tries again after 1 second, doubling up to 60 seconds, with some random variation |

A batch is accepted or refused as a whole. Without `Retry-After`, `429` and `503` are treated as
temporary problems. All waits are for hits only. [Heartbeats](#heartbeats) don't wait.

After a temporary problem, the agent sends one hit, and then up to twice as many each time a batch arrives. That way
hits still get through a connection that is too slow for a full batch.

If a single hit gets a temporary `5xx`, the agent sets it aside, because the hit itself may be the reason. The others go
first, and the agent keeps trying the ones set aside, one at a time and with waits of their own. So one hit that a hub
can't handle doesn't hold up the rest. To have the agent drop a hit, answer `400` or `422`.

Hits wait in a queue in memory, of at most 32 MiB. When it's full, the oldest are dropped and counted in
`dropped_hits`, those set aside first. When the agent stops, it tries for up to 5 seconds to send what's left.
In that time, it tries again about every second after a temporary problem, and gives up if it has to wait
longer than the time that's left. The rest is lost.

## Writing a receiver

1. Check the token on every request, and answer `401` if it's wrong.
2. Answer `2xx` only once the events are safely stored. Until then the agent still has them.
3. Expect repeats: if an answer gets lost, or the connection closes without one, the same event arrives again.
   Keep one event per `id`. A complete hit replaces a partial one with the same `id`, never the other way
   round.
4. Don't rely on order. Hits can arrive late, or after newer ones, so sort by `ts`.
5. Ignore fields you don't know, and answer `2xx` to `event` types you don't know. Accept hits from decoy types you don't
   know too, because more will follow.
6. Treat everything in `detail` as hostile. Never run it, render it as HTML or put it in a log
   unescaped. It can also contain real passwords, so protect it.

## Changes to this protocol

Within `/v1`, changes only add: new optional fields, new `event` types and new decoy types. Removing a
field, or changing what one means, needs a new version of the endpoint.
