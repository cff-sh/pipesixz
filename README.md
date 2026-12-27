# pipesix — IPv6 over UDP Tunnel

Connect your machine to the IPv6 internet through a VPS relay. Supports **Route64** (WireGuard) and **NetAssist** (SIT tunnel) as upstream providers.

## Architecture

```
Client (::2) → pipesix → UDP → VPS pipesix → tun0 → [wg0|netassist] → IPv6 internet
```

## Features

- Per-client pre-shared keys with a handshake that derives separate
  client-to-server and server-to-client session keys (HKDF-SHA256), so
  nonces, replay windows and sequence counters are isolated per peer
- ChaCha20-Poly1305 authenticated encryption of every frame (RFC 8439), with
  an anti-replay window
- Multiple concurrent clients per server, each with its own session and
  replay window; return traffic is routed by static per-client inner prefixes
  (`client_route`), longest match first
- Optional client-side route and DNS automation (`route_auto`,
  `route_include`, `dns_auto`, `dns_servers`), so a client can install
  split-tunnel or default routes and its resolver without a separate
  route-up script
- Client keepalives, echoed by the server for liveness
- Automatic client reconnect with DNS re-resolution and backoff when the
  peer goes silent (`peer_timeout`). A relay that shuts down tells each
  client so in its own session, so a restart on the server reconnects in
  seconds instead of waiting out the timeout
- Ordered relay failover: `remote_address` accepts a comma-separated list
  and the client moves to the next endpoint when a relay stops answering
- Automatic session renegotiation: a client re-handshakes when the server asks
  it to or after reconnecting, so a restart on either side never leaves a
  stale session blocking the tunnel
- Server client allow-list (`allow_client`, up to 64 entries)
- Per-client destination ACLs (`client_allow` / `client_deny`) and
  `client_isolation`, which stops one client from reaching another's
  return prefix even when that prefix is otherwise allowed
- Optional strict source enforcement: `strict_source` drops data whose
  inner source is outside the client's `client_route`, so a delegated
  prefix is also a security boundary
- SIGHUP reload of log level and format, timing settings, keys, remote
  endpoints, the allow-list, metrics settings, quota windows and paths on
  both ends, so most changes need no restart
- Runtime client provisioning: `--add-client` and `--remove-client` rewrite
  the configuration atomically and make a running server reload it; a
  generated client configuration can be written for hand-off
- Zero-downtime key rotation: `--stage-key` keeps the current key valid
  while a new one is distributed, then `--promote-key` makes it current.
  `--stage-all`, `--promote-all` and `--abort-all` do the same for the
  whole client table, and `--export-dir` writes the staged client configs
- Server-side key files: `client_secret_file` and `client_next_file` keep
  credentials out of the main configuration; staging writes a mode-0600
  `<path>.next` file, and promotion updates the current key file
- Client lifecycle controls: `--disable-client`, `--enable-client`,
  `--expire-client` and `--schedule-client` refuse a client without
  deleting its route, quota or history; `--usage` and `--status` report
  `state`, `expires_at` and `staged_key`
- Client version reporting: a client sends its version in an
  authenticated frame after the handshake; `--status`, `/api/status` and
  the dashboard show `version` (or `unknown` for an older client)
- Previewable configuration edits: `--dry-run` prints a line diff of an
  edit and writes nothing, while `--diff` prints the diff and then
  applies it
- Side-effect-free `--doctor` probing: verifies DNS, UDP reachability and
  authentication at every relay endpoint without opening a TUN device or
  disturbing a live session
- Optional automatic failback to the preferred relay after the client has
  moved to a later endpoint
- Append-only JSONL audit log for handshakes, ACL drops, quota exhaustion,
  reloads, key changes and administrative client changes, with the
  authenticated actor, role and request id on every record
- POSIX control-channel RBAC: a read-only viewer role, an operator role for
  kick/reload, and an administrator role for credentials, limits, lifecycle
  and accounting changes
- Per-direction rate limits with `client_rate_limit_in`/`_out`, while
  `client_rate_limit` remains the shared default
- Liveness and readiness probes: `/healthz` proves the process is running,
  while `/readyz` fails until the TUN device and socket can forward
- Prefix delegation: `--add-client <id> --delegate` hands a client a whole
  /64 from `client_prefix_pool`, so it can route a LAN instead of one address
- Completed quota periods are kept in an append-only history
  (`--usage --history`), and a client can read its own quota state through
  `--status` instead of only seeing warning notices
- Periodic statistics and on-demand dumps via SIGUSR1, plus Prometheus
  metrics, a read-only HTML dashboard and a JSON API over HTTP
  (`metrics_address`) or `--metrics`
- Path-MTU feedback: a packet larger than the relay's `tun_mtu` is answered
  with an ICMPv6 Packet Too Big instead of being dropped silently, so the
  client lowers its MTU and the retransmission fits

The wire protocol is version 5. It is not compatible with 1.x or 2.0 peers,
and there is no plaintext mode: a client cannot join without a valid
credential. After the handshake, a client sends one authenticated
`CLIENT_INFO` frame with its version. The frame fits inside version 5: an
older relay rejects it as one invalid frame and keeps the session, and an
older client simply sends nothing, so the server reports `unknown`.

## Prerequisites

- VPS with a public IPv4
- Route64 or NetAssist tunnel account
- `make`, `gcc`, `libpthread`
- macOS client: Xcode command line tools (`xcode-select --install`)
- Windows client: MinGW-w64 and `wintun.dll` (see [Windows client](#windows-client))

## 1. Build & Install

```bash
git clone <your-repo> && cd pipesix
make
sudo make install
```

## 2. Upstream Setup (on VPS)

Choose one:

### Option A — Route64 (WireGuard)

Edit `wg-route64.sh` with your Route64 keys, then:

```bash
sudo ./wg-route64.sh
```

### Option B — NetAssist (SIT tunnel)

```bash
sudo ./netassist-up.sh <your_vps_public_ipv4>
```

Example:

```bash
sudo ./netassist-up.sh 184.107.84.10
```

Verification (either option):

```bash
ping -6 2a01:d0::1           # NetAssist DNS (the documented /64 gateway
                             # address does not answer ICMP on this broker)
ping -6 2a11:6c7:f27:86::1   # Route64 gateway
```

## 3. Setup pipesix

### VPS (Server)

```bash
sudo ./setup.sh server --backend route64   # if using Route64
sudo ./setup.sh server --backend netassist # if using NetAssist
sudo pipesix -c /etc/pipesix/pipesix.conf
```

### Client Machine

```bash
sudo ./setup.sh client <vps_public_ipv4>
sudo pipesix -c /etc/pipesix/pipesix.conf
```

In another terminal, add the default route once the tunnel is up:

```bash
sudo /etc/pipesix/route-up.sh
```

## 4. Auto-Start on Boot

```bash
sudo cp pipesix.service /etc/systemd/system/
sudo systemctl enable --now pipesix
```

## 5. Verify

| Test | Command | Expected |
|---|---|---|
| Tunnel to VPS | `ping6 2a01:d0:a33f::1` | Replies from VPS |
| Upstream | `ping -6 2a01:d0::1` | Replies via NetAssist (the documented gateway address loops and never answers) |
| Internet IPv6 | `ping -6 2001:4860:4860::8888` | Replies from Google |
| Public IPv6 | `curl -6 https://ifconfig.co` | Shows your /48 address |
| Browser | Open `https://test-ipv6.com` | 10/10 |

## Files

| File | Purpose |
|---|---|
| `build.sh` | Multi-platform build and packaging (Linux binaries, Windows exe) |
| `setup.sh` | Server/client setup (config + routes + NAT) |
| `pipesix.service` | systemd unit for auto-start |
| `CHANGELOG.md` | Release notes and upgrade guidance |
| `wg-route64.sh` | Route64 WireGuard setup |
| `netassist-up.sh` | NetAssist SIT tunnel setup |
| `contrib/prometheus/pipesix-alerts.yml` | Prometheus alert rules for the exported metrics |
| `contrib/grafana/pipesix-dashboard.json` | Grafana dashboard for the exported metrics |
| `tests/fuzz_frames.c` | libFuzzer target for the frame and handshake parsers |

## Operations

```bash
sudo systemctl reload pipesix     # apply log_level/keepalive/peer_timeout/...
sudo kill -USR1 $(pidof pipesix)  # dump statistics now
sudo pipesix --rotate-all         # new client keys, printed and reloaded
sudo pipesix --stage-all          # stage a fleet-wide rolling rotation
sudo pipesix --doctor             # probe relay endpoints from a client
```

`systemctl reload` sends SIGHUP. It applies `log_level`, `log_format`,
`keepalive`, `peer_timeout`, `session_timeout`, `stats_interval`,
`strict_source`, `client_isolation`, `allow_client`, `quota_period`,
`quota_action`, `quota_grace`, `quota_throttle_kbps`, `quota_state`,
`usage_history`, `metrics_*`, `audit_log`, `endpoint_failback`,
the credentials (the `client`/`client_route` table, staged keys, disabled
and expired clients, ACLs and limits on a server; the `secret` and
`client_id` on a client), and a client's `remote_address`/`remote_port`.
A client that sees new endpoints drains its workers, reconnects and
re-handshakes; a server restarts the metrics listener if its address, port
or token changed.
Interface, `mode`, `user`/`group`, `bind_address` and the `control_*`
groups still require a restart; the control socket's group and mode are set
when it is bound.

### Control channel

While pipesix runs it also listens on a UNIX socket derived from the
absolute path of its configuration file, with mode `0600`, or `0660` when
`control_group` is configured. The socket lives in
`/run/pipesix/pipesix-<uid>-<hash>.sock`, or in `/tmp` when `/run` is not
writable, and is removed when the process exits. Windows has no
equivalent, so these commands are POSIX only.

### Administrative roles

Administration is role-based on POSIX. Without any `control_*` setting the
socket stays owner-only and root or the service owner is the
administrator, preserving existing installations. To delegate access:

```ini
control_group          = pipesix-control
control_admin_group    = pipesix-admin
control_operator_group = pipesix-operator
```

`control_group` is the socket's group and the base access grant. Root is
always an administrator. A member of `control_admin_group` is an
administrator, a member of `control_operator_group` is an operator, and
every other member of `control_group` is a viewer. Role-group members
must also be members of `control_group`, because that group controls the
socket itself. The service account is not implicitly elevated once a
`control_group` is configured; add it to `control_admin_group` if it must
administer its own instance.

| Role | Allowed |
|---|---|
| viewer | `--status`, `--usage`, `--metrics`, `--stats`, `--check`, `--doctor`, `--usage --history` |
| operator | viewer plus `--kick` and `--reload` |
| admin | operator plus `--add-client`, `--remove-client`, `--set-limit`, `--clear-limit`, key rotation/staging, enable/disable/expiry, usage adjustments and client export |

The control channel checks the peer's uid and supplementary groups with
`SO_PEERCRED` (Linux) or `getpeereid()` (macOS/BSD). Direct CLI mutations
and signal-based reloads apply the same matrix locally, so an operator
cannot rewrite the client table just because the file is writable. A
denied request is answered with `ERR permission denied` and recorded as
`admin_denied`; a permitted state-changing request is recorded as
`admin_action` with its result.

Every audit record now carries `actor`, `actor_uid`, `role` and
`request_id` alongside the existing fields. The control thread attributes
the request to the connecting account; worker threads use the service
account as their fallback actor. Changing any `control_*` setting requires
a restart, because the socket's group and mode are set when it is bound.

```bash
sudo pipesix --status -c /etc/pipesix/pipesix.conf
sudo pipesix --kick client1 -c /etc/pipesix/pipesix.conf
```

`--status` prints the mode, configuration path, uptime, the tun and
listen addresses, one line per session (client id, peer, bytes in and
out, frames, idle time, return route, and — when the client has them —
its rate limit and quota with the bytes left this period) and the
traffic counters. On a
client it reports the client id, remote endpoint and its own counters in
the same shape, so one command works on both ends.

`--kick <client-id>` drops that client's session and sends it a handshake
hint. A client that still holds the configured key reconnects at once. A
client whose key was removed from the configuration simply stops, so the
command also works as a disconnect.

The same replacement happens without the command: when a client
re-handshakes, the newest authenticated handshake for that client id
retires any session it left on an earlier address, so a restart or a NAT
rebind does not leave a dead route behind for `session_timeout` seconds.

```text
$ sudo pipesix --status
OK
mode: server
config: /etc/pipesix/pipesix.conf
uptime: 532s
tun: tun0 2a01:d0:a33f::1/64
listen: 0.0.0.0:8899
sessions: 1 of 64
  client1 from 203.0.113.5:41622 version=2.6.0 rx=1841 B tx=96 B frames=7 idle=2s route=2a01:d0:a33f::2/128
stats[server]: uptime=532s tx=7 pkts/336 B rx=9 pkts/672 B dropped=0 throttled=0 invalid=0 auth_fail=0 handshakes=1 handshake_fail=0 rekeys=0 replayed=0 errors=0 last_rx=recent
```

Add `--json` to get the same report as one JSON object. The control
channel's `OK` line is stripped, so stdout is valid JSON on its own and can
be piped straight into an agent or `jq`:

```bash
sudo pipesix --status --json -c /etc/pipesix/pipesix.conf | jq .sessions.active
```

The server report carries `mode`, `config`, `uptime_seconds`, `tun`,
`listen`, a `sessions` object (active count, capacity and one entry per
client with `client_id`, `peer`, `rx_bytes`, `tx_bytes`, `frames`,
`idle_seconds`, `route` and `limits`) and `stats`. A client reports
`client_id`, `remote`, `session` and the same `stats` object. `route` is
`null` when the client has no `client_route`, and `limits` is `null` unless
the client has a rate limit or `client_quota`; otherwise it is an object
with `rate_kbps` (the higher of the two effective direction caps),
`rate_in_kbps`, `rate_out_kbps`, `quota_mib`, `quota_period` and
`quota_remaining_bytes` (the last is the budget left for the current period,
or `0` without a quota).
Each session also carries `client_version` (the client's reported version,
or `unknown` when it has not sent one).
`--json` is only valid with `--status`.

### Relay failover

`remote_address` may name more than one relay, in the order to try them:

```ini
remote_address = relay-a.example, 2001:db8::5, relay-b.example
remote_port    = 8899
```

All endpoints use the same `remote_port`, and up to eight are accepted. The
client resolves and tries them at startup; when a relay stops answering, or
answers the handshake but never completes it, the client moves on to the
next one. Every reconnect attempt re-resolves DNS. `--status` reports the
endpoint currently in use. Editing the list and sending SIGHUP makes a
running client reconnect to the new list without restarting.

Set `endpoint_failback = on` to probe the first endpoint in the background
while a later one is carrying traffic. The probe is authenticated but does
not create a session, so a live tunnel is unaffected; after a successful
reply the client reconnects to the preferred endpoint. The interval is
`endpoint_failback_interval` seconds (default 60). Failback is off by
default so an ordered, metered relay list is never reordered unexpectedly.

```ini
endpoint_failback = on
endpoint_failback_interval = 60
```

`pipesix --doctor -c /etc/pipesix/pipesix.conf` performs the same probe
against every endpoint and prints the selected endpoint, round-trip time and
authentication result. It needs no root, does not open the TUN device, and
is safe to run while the client is connected.

### Prometheus metrics

Set `metrics_address` (and optionally `metrics_port`, default 9100) to serve
`GET /metrics` over HTTP, in the Prometheus text format:

```ini
metrics_address = 127.0.0.1
metrics_port    = 9100
```

The endpoint is off by default and, unlike the control socket, needs a port of
its own. It exposes client ids and traffic counters, so bind it to localhost or
a private interface, or set `metrics_token` and scrape with a bearer token:

```ini
metrics_token = <a long random string>
```

```bash
curl -s -H "Authorization: Bearer $TOKEN" http://127.0.0.1:9100/metrics
```

Without the header, or with the wrong token, the scrape gets
`401 Unauthorized` (the same answer for both, so a probe cannot tell a missing
header from a bad one). Two probes need no token, so a load balancer or
systemd never has to hold the scrape secret:

- `GET /healthz` answers `200 ok` whenever the process is alive.
- `GET /readyz` answers `200 ready` only when the TUN device and socket are
  usable; otherwise it returns `503` with a reason such as `tun closed` or
  `socket closed`. Use it to gate traffic, and `/healthz` to decide whether
  to restart the process.

```bash
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:9100/healthz
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:9100/readyz
```

#### Dashboard and JSON API

The same endpoint also serves a read-only HTML dashboard at `GET /` (or
`/dashboard`) and two JSON endpoints: `/api/status` and, on a server,
`/api/usage`. Open `http://127.0.0.1:9100/` in a browser. The page asks
for `metrics_token` once and keeps it in the tab's session storage; the
shell itself carries no data, so it loads without the token and the API
calls return `401` until the token is entered. The JSON is the same body
as `--status --json` and `--usage --json`, so the endpoints work for an
automation tool as well:

```bash
curl -s -H "Authorization: Bearer $TOKEN" http://127.0.0.1:9100/api/status | jq .sessions
curl -s -H "Authorization: Bearer $TOKEN" http://127.0.0.1:9100/api/usage  | jq .clients
```

The API is read-only: it never adds, removes or changes a client. A
client instance serves `/api/status` only; `/api/usage` and other paths
answer `404`.

#### Alert rules and dashboard

Example monitoring files live in `contrib/`: `prometheus/pipesix-alerts.yml`
has alert rules for a down target, handshake and authentication failure
spikes, ACL drops, throttling, low or empty quotas, a nearly full session
table, a stalled tunnel and error counters. `grafana/pipesix-dashboard.json`
has panels for uptime, sessions, handshake failures, traffic, drops,
throttling, quota use and session idle time. Import the JSON in Grafana
and select your Prometheus data source; point Prometheus at `/metrics` with
the bearer token if `metrics_token` is set.

```bash
curl -s http://127.0.0.1:9100/metrics | grep pipesix_
```

```text
pipesix_uptime_seconds{mode="server"} 532
pipesix_tx_packets_total{mode="server"} 7
pipesix_rx_bytes_total{mode="server"} 672
pipesix_handshakes_total{mode="server"} 3
pipesix_last_handshake_timestamp_seconds{mode="server"} 1762600012
pipesix_last_rx_timestamp_seconds{mode="server"} 1762600000
pipesix_sessions_active 1
pipesix_sessions_capacity 64
pipesix_session_rx_bytes{client="mac1"} 35651
```

Both roles export the shared counters (`tx`/`rx` packets and bytes, `dropped`,
`throttled`, `policy_denied`, `invalid`, `auth_failures`, `handshakes`,
`handshake_failures`, `rekeys`, `replayed`, `errors`, `uptime_seconds`,
`last_rx_timestamp_seconds`, `last_handshake_timestamp_seconds` and
`last_handshake_age_seconds`) with a `mode` label. `policy_denied` counts
packets dropped by a per-client ACL or by `client_isolation`. A server adds
`pipesix_sessions_active`, `pipesix_sessions_capacity`
and per-client `pipesix_session_rx_bytes`, `_tx_bytes`, `_frames`,
`_idle_seconds` and `pipesix_session_throttled` (packets dropped by that
client's limits since it connected). For a client with a `client_quota` the
scrape also carries `pipesix_session_quota_limit_bytes` and
`pipesix_session_quota_remaining_bytes`; both are gauges, and the remaining
figure is the budget for the current period. A client adds
`pipesix_session_open`.

The scrape also carries a packet-size histogram for both directions
(`pipesix_packet_size_bytes_bucket{mode,direction,le}` plus `_sum` and
`_count`) and a handshake-latency histogram
(`pipesix_handshake_latency_seconds_bucket{mode,le}`, `_sum`, `_count`). A
server additionally exports per-client average throughput
(`pipesix_session_rx_bps`, `pipesix_session_tx_bps`), session age
(`pipesix_session_age_seconds`) and the bytes used so far in the current
quota period (`pipesix_session_quota_used_bytes`, for clients with a
quota). JSON status includes `handshake_latency_last_ms` and
`handshake_latency_avg_ms`.

`pipesix_handshakes_total` counts handshakes that produced a session,
`pipesix_handshake_failures_total` the attempts that did not (bad key,
unknown client, malformed request, no answer), and `pipesix_rekeys_total` the
successful handshakes that replaced a session that already existed — a
renegotiation, a reconnect, or a restart from a new address. A relay restart
therefore shows up as a rekey, while a client that never gets in only moves
`handshake_failures_total`.

`pipesix --metrics -c /etc/pipesix/pipesix.conf` prints the same body over the
control channel, without a listening port:

```bash
sudo pipesix --metrics -c /etc/pipesix/pipesix.conf | grep pipesix_sessions
```

Changing `metrics_address`, `metrics_port` or `metrics_token` is applied on
SIGHUP: the listener is closed and reopened with the new settings. If the new
address cannot be bound, the old listener is gone and the warning in the log
says why; fix the setting and reload again.

### Structured logs

`log_format = json` makes every log line one JSON object, with `time`,
`level`, `file`, `line`, `func` and `msg` fields. It is reloadable with
SIGHUP, so a temporary debug session can switch to readable text and back:

```bash
pipesix --status --json -c /etc/pipesix/pipesix.conf | jq .sessions.active
```

A JSON line looks like:

```json
{"time":"2026-11-18T12:00:00Z","level":"info","file":"server.c","line":1234,"func":"receiver_loop","msg":"Client 'alice' handshake from 203.0.113.5:41622"}
```

### Audit log

Set `audit_log` to keep a separate append-only JSONL record of security
and lifecycle events:

```ini
audit_log = /var/log/pipesix/audit.jsonl
```

Each line is one object with `time`, `event`, `client`, `peer`, `actor`,
`actor_uid`, `role`, `request_id` and `msg`. Recorded events include
`handshake`, `handshake_failed`, `client_refused`, `acl_denied` (once per
session), `quota_exhausted`, `reload`, `key_staged`, `key_promoted`,
`key_changed`, `key_rotated`, `client_added`, `client_removed`,
`client_exported`, `limits_set`, `limits_cleared`, `client_disabled`,
`client_enabled`, `client_expiry_set`, `admin_action`, `admin_denied`,
`session_blocked`, `startup` and `shutdown`. The file is created with mode
`0600` and is safe for a running
server and a provisioning command to append to concurrently. Changing
`audit_log` takes effect on SIGHUP; the old file is left untouched. Audit
writing is best-effort: a full disk disables auditing rather than
recursing through the normal logger.

Audit records are separate from `log_format = json`, so log rotation and
retention can be managed independently.

### Per-client limits

A server can cap what one client may use without touching the others. The
limits are optional, apply in both directions, and are reloaded on SIGHUP:

```ini
quota_period        = monthly     # daily (default), weekly, monthly or custom
#quota_period_days  = 14          # with quota_period = custom
quota_action        = drop        # or throttle
quota_grace         = 0           # extra MiB before the action
quota_throttle_kbps = 64          # over-quota rate when throttling
client_rate_limit   = mac1 50000  # shared default: 50 Mbit/s
client_rate_limit_in  = mac1 20000 # client -> relay: 20 Mbit/s
client_rate_limit_out = mac1 50000 # relay -> client: 50 Mbit/s
client_quota        = mac1 10240  # 10 GiB per period
client_quota_warn   = mac1 90     # tell the client at 90% of the quota
```

`client_rate_limit` is in **kilobits per second** and sets both directions;
`client_rate_limit_in` and `client_rate_limit_out` override one direction.
An explicit `0` in a directional line means unlimited even when the shared
rate is set. The same split is available as `--rate-in`/`--rate-out` with
`--add-client` or `--set-limit`. Each cap uses a token bucket that allows a
one-second burst (or one full packet, when the cap is slower than that). `client_quota` is in **MiB per UTC period**, where
`quota_period` selects a UTC day (the default), UTC calendar week, UTC
calendar month, or a custom number of UTC days (`quota_period = custom` plus
`quota_period_days`, 1-365). It counts the bytes the client sent and
received. The quota is tracked per client id, so a reconnect or a key
rotation does not clear it. `0` means unlimited in both keys, and a client
without either line is unlimited. The period is reloadable, but use one
consistent kind across restarts when `quota_state` is enabled: the state
file records the period kind and resets counters when it does not match.
All period counters are UTC, so local time changes do not move a boundary.

With the default `quota_action = drop`, over-limit traffic is dropped. With
`quota_action = throttle`, it is instead shaped to `quota_throttle_kbps` in
each direction, so the session, DNS and keepalives stay alive. `quota_grace`
adds that many MiB on top of every client's quota before the action starts;
usage is still counted, so `--usage` and the history show the overage. The
defaults are drop, no grace and 64 kbit/s. All three settings are reloaded
on SIGHUP. The grace applies server-side: the client's quota line and
`--usage` report the configured quota, so `left` can read zero while the
throttled session still passes a trickle of traffic.

Traffic that has to be dropped is counted as `throttled` in `--status` and
`pipesix_throttled_total` in the metrics. The first drop in a session is
logged with the configured numbers, so a client that suddenly stops passing
traffic explains itself. Keepalives bypass the limits.

When a client reaches `client_quota_warn` percent of its quota, and again on
the first packet rejected because the quota and grace are used up, the
server sends an authenticated notice inside that session. The client logs it, so a tunnel
that goes quiet at the end of the month says why instead of looking dead.
Each notice is sent once per session, state and period. A client from an
older release drops the notice as an unknown frame and keeps working; the
visible warning needs both ends updated.

A current client asks for its quota state once per session with an
authenticated request, and the server answers with the limit, the bytes
counted for the current period and the period bounds. The server also
pushes a fresh state when a period ends, and a warning or exhaustion
notice makes the client ask again. `--status` shows it:

```text
quota: used=734003200 B limit=10737418240 B left=10003415040 B period=2026-11-01..2026-12-01 UTC
```

The same numbers appear as a `quota` object in `--status --json`. An older
server rejects the single request as an unknown frame and keeps the
session; the client simply prints no quota line, so neither side needs a
flag day. The request and the reply are authenticated with the session
key, so an off-path attacker cannot fake either.

Limits follow the `client` line that names them, like `client_route`, and
`--remove-client` removes them along with the client.

A reload applies the limits to the live session table: a changed or removed
rate resets that client's bucket, and a changed or removed quota applies to
the current period's counter immediately, so raising a cap takes effect
without a disconnect. `--status` shows the values a session is running with.

Changing a limit means editing the file and reloading, or using the CLI,
which rewrites the file atomically and reloads it:

```bash
sudo pipesix --set-limit mac1 --rate 100000 --quota 51200 --quota-warn 90 \
    -c /etc/pipesix/pipesix.conf
sudo pipesix --clear-limit mac1 -c /etc/pipesix/pipesix.conf
```

`--set-limit` replaces the limits it is given and leaves the others alone
(an omitted `--rate` keeps the current rate). `0` means unlimited.
`--clear-limit` removes all three lines. `--add-client` accepts the same
options, so a metered client can be provisioned in one step:

```bash
sudo pipesix --add-client bob --route 2a01:d0:a33f::3/128 \
    --rate 50000 --quota 10240 --quota-warn 90 \
    -c /etc/pipesix/pipesix.conf
```

Usage is counted for every configured client, with or without a quota, and it
survives a restart when `quota_state` names a file:

```ini
quota_state = /var/lib/pipesix/quota.state
```

The server restores the current period's counters at startup and rewrites
the file atomically every 30 seconds and on shutdown; the file records the
period kind, so switching `quota_period` starts the new period at zero
instead of misreading the old numbers. The directory must exist and be
writable by the server; the file is created with mode `0600`. Changing the
path takes effect on SIGHUP: the new file is used from then on, and the old
one is left untouched. Without it the counters stay in memory and start at
zero with each process.

Usage can be adjusted without editing the file. This is useful after a
billing correction, when granting a credit, or to clear a test session:

```bash
sudo pipesix --reset-usage mac1 -c /etc/pipesix/pipesix.conf
sudo pipesix --credit-usage mac1 --mib 512 -c /etc/pipesix/pipesix.conf
sudo pipesix --add-usage mac1 --mib 100 -c /etc/pipesix/pipesix.conf
```

`--reset-usage` restores the full quota. `--credit-usage` subtracts from the
current usage (the quota goes up by that much), while `--add-usage` counts
more usage; both need `--mib` and refuse to take the counter below zero.
The change is applied to the live table and persisted with the next
`quota_state` write.

### Usage report

```bash
sudo pipesix --usage -c /etc/pipesix/pipesix.conf
sudo pipesix --usage --json -c /etc/pipesix/pipesix.conf | jq .clients
sudo pipesix --usage --csv -c /etc/pipesix/pipesix.conf > usage.csv
```

`--usage` walks the configured clients, not the session table, so a client
that is offline still shows the bytes it moved today and what is left of its
quota. `connected` says whether a session is live right now.

```text
$ sudo pipesix --usage
OK
mode: server
config: /etc/pipesix/pipesix.conf
period: monthly 2026-11-01..2026-12-01 UTC
usage: 2 client(s)
  alice used=734003200 B quota=10737418240 B left=10003415040 B rate=50000 kbit/s connected=yes state=enabled expires_at=0 staged_key=no
  bob used=131072 B quota=unlimited rate=unlimited connected=no state=disabled expires_at=0 staged_key=yes
```

`state` is `enabled`, `disabled`, `expired` or `unknown`; `expires_at` is
Unix seconds (0 when unset), and `staged_key` says whether a rollout is in
progress. `--status` prints the same fields per live session, and its JSON
objects include `state`, `expires_at` and `staged_key`.

`--json` emits one object with a `period` object (`kind`, `start_unix`,
`end_unix`) and a `clients` array (`client_id`, `used_bytes`, `quota_bytes`,
`quota_remaining_bytes`, `rate_kbps`, `connected`, `state`, `expires_at`,
`staged_key`); `--csv` emits the same table with the header
`client_id,period_start,period_end,used_bytes,quota_bytes,quota_remaining_bytes,rate_kbps,connected,state,expires_at,staged_key`.
Both strip the `OK` line, so the output pipes straight into `jq` or a
spreadsheet.

#### Period history

Set `usage_history` to keep completed periods, not just the current one:

```ini
usage_history = /var/lib/pipesix/usage.csv
```

The server appends one row per client when the configured day, week, month
or custom period ends, and also at startup when it was down across a
boundary and the state file still holds the old period. Records are never rewritten, so a restart cannot
lose or duplicate an earlier period. The file is created with mode `0600`,
and its directory must exist.

```bash
sudo pipesix --usage --history -c /etc/pipesix/pipesix.conf
sudo pipesix --usage --history --json -c /etc/pipesix/pipesix.conf | jq .history
sudo pipesix --usage --history --csv -c /etc/pipesix/pipesix.conf > history.csv
```

```text
$ sudo pipesix --usage --history
mode: server
config: /etc/pipesix/pipesix.conf
history: /var/lib/pipesix/usage.csv (3 record(s))
  alice 2026-09-01..2026-10-01 (monthly) used=536870912 B
  bob 2026-09-01..2026-10-01 (monthly) used=1048576 B
  alice 2026-10-01..2026-11-01 (monthly) used=734003200 B
```

The history is read directly from the file, so the command works while the
server is stopped and does not need the control socket. `--json` emits
`{"mode","config","history":[{"client_id","period_start_unix",
"period_end_unix","period","used_bytes"}]}`; `--csv` emits
`client_id,period_start,period_end,period,used_bytes`. At most 8192 records
are loaded; the text report says how many older rows were not shown.
Rotate the file yourself when it grows; changing `usage_history` takes
SIGHUP, like `quota_state`.

### Previewing an edit

`--dry-run` and `--diff` work with the client and limit commands that
edit the configuration: `--add-client` (without `--export-dir` or
`--write-client-config`), `--remove-client`, `--set-limit`,
`--clear-limit`, `--disable-client`, `--enable-client`, `--expire-client`
and `--schedule-client`. The edit runs against a sibling copy, so the
real file is not touched during the check:

```bash
sudo pipesix --set-limit alice --rate 50000 --diff \
    -c /etc/pipesix/pipesix.conf
sudo pipesix --add-client bob --route 2a01:d0:a33f::3/128 --dry-run \
    -c /etc/pipesix/pipesix.conf
```

`--diff` prints the line diff and then writes the change and asks a
running instance to reload. `--dry-run` prints the diff, leaves every
file as it was, suppresses audit writes and does not signal a running
instance. A key generated by `--add-client --dry-run` is shown but not
saved, so run again without `--dry-run` to keep it. Key rotation,
staging, export and backup commands do not accept these flags.

### Provisioning clients

```bash
sudo pipesix --add-client bob --route 2a01:d0:a33f::3/128 \
    -c /etc/pipesix/pipesix.conf
sudo pipesix --remove-client bob -c /etc/pipesix/pipesix.conf
```

`--add-client` generates a key, appends the `client` and `client_route`
lines, re-parses the whole file and only then replaces it, so a rejected
route, a duplicate id or a duplicate prefix leaves the file untouched. It
prints the key once, for the client's `secret` line. A running server is
asked to reload over the control channel, so the new client can connect
immediately; without a running instance the change applies when it starts.
`--remove-client` drops both lines and the running server disconnects the
session on the same reload; removing the last client is refused, because a
server needs at least one credential.

Without `--route` the client is admitted but only receives return traffic
while it is the single connected session.

### Exporting a client configuration

Writing the server entry is only half of provisioning. To hand the client a
ready-to-run file, ask for it while adding the client:

```bash
sudo mkdir -p /root/pipesix-clients
sudo chmod 700 /root/pipesix-clients
sudo pipesix --add-client bob --delegate \
    --server-address relay.example.net --export-dir /root/pipesix-clients \
    -c /etc/pipesix/pipesix.conf
```

That writes `/root/pipesix-clients/bob.conf`, containing `mode = client`,
`client_id`, the generated `secret`, the relay address and port, a
`tun_address` inside the client's route (`.::1` for a delegated /64), and
comments about routing the prefix and matching `tun_mtu`. The file is created
with mode `0600` on POSIX. `--server-address` defaults to the server's
`bind_address` (or its `tun_address` when bound to `0.0.0.0`), and the
client-side `tun_name`, `tun_mtu` and `log_level` are copied from the server
configuration. If the server uses `metrics_*`, those settings are not copied.

Existing clients can be exported at any time without rotating their keys:

```bash
sudo pipesix --export-client bob --server-address relay.example.net \
    --write-client-config /root/pipesix-clients/bob.conf \
    -c /etc/pipesix/pipesix.conf
sudo pipesix --rotate-all --export-dir /root/pipesix-clients \
    -c /etc/pipesix/pipesix.conf
```

`--rotate-all --export-dir` writes one bundle per client after rotating the
whole table, which is the easiest way to refresh every client file. The
exported files contain secrets: move them over a secure channel, keep the
directory mode `0700`, and remove them from the server once delivered.
Exporting does not change the server configuration.

### Delegated prefixes

A client that routes a LAN needs a /64 of its own, not a single /128.
Configure a pool on the server and let provisioning carve a prefix from it:

```ini
client_prefix_pool = 2a01:d0:a33f:100::/56
```

```bash
sudo pipesix --add-client mac1 --delegate -c /etc/pipesix/pipesix.conf
```

The command takes the lowest /64 in the pool that no `client_route` covers
and that does not contain the relay's own `tun_address`, writes
`client_route = mac1 <prefix>/64`, and prints the prefix plus a suggested
client address:

```text
  client_route = mac1 2a01:d0:a33f:101::/64

Delegated 2a01:d0:a33f:101::/64 from 'client_prefix_pool'.
  on the client: tun_address = 2a01:d0:a33f:101::1/64 (and route the /64 on its LAN)
```

`--delegate` and `--route` are mutually exclusive, and `--delegate` needs a
`client_prefix_pool`. A full pool is an error rather than a reused prefix.
The allocation is a provisioning step: the chosen route is written to the
file like any other `client_route`, so it survives restarts and reloads,
and explicit routes always win. A host route carved out of a delegated /64
therefore stays with its own client, and the delegating client sees that
block as unavailable.

Two things must hold outside pipesix:

- The upstream must route the whole pool to the relay's `tun0`, not only
  the relay's own /64. A /56 pool needs a /56 (or larger) allocated to the
  VPS; Route64's /48 is large enough for 65,536 delegated /64s. The relay
  can
  only forward packets that reach its TUN device.
- The client must put `tun_address` inside its delegated /64, enable IPv6
  forwarding, and route or advertise that /64 on its LAN. On Linux that
  means `net.ipv6.conf.all.forwarding=1` plus a static route on the LAN
  router or Router Advertisements from the client itself.

By default the server does not verify inner source addresses, so a client
may use any address in its delegated /64. Set `strict_source = on` to drop
packets whose source is outside the `client_route` instead; the first drop
per session is logged and counted in `dropped`. Only clients with a route
can be checked, so give every client a `client_route` (or delegated /64)
before enabling it. Rate limits and quotas count the whole session, LAN
traffic included.

### Zero-downtime key rotation

`--rotate-all` changes every current key immediately, which is the right
tool when a key leaked but leaves old clients unable to connect until
they are updated. For a planned rotation, stage one client's replacement
first:

```bash
sudo pipesix --stage-key alice -c /etc/pipesix/pipesix.conf
```

This writes a `client_next` line and reloads the server. The old key keeps
working, so clients that have not been updated yet stay connected. Put the
new key on Alice's host, confirm `pipesix --status` shows her new session,
then make it current:

```bash
sudo pipesix --promote-key alice -c /etc/pipesix/pipesix.conf
```

Promotion removes the staged line and asks the live session to
re-handshake with the new key. If the rollout cannot continue, discard the
staged key and keep the current one:

```bash
sudo pipesix --abort-key alice -c /etc/pipesix/pipesix.conf
```

A client has one staged key at a time. `--rotate-all` retires any staged
keys, so it remains the emergency path rather than the normal rollout.

For a fleet-wide rollout, stage every client that does not already have a
staged key, then promote or abort the whole set:

```bash
sudo pipesix --stage-all --export-dir /root/pipesix-rollout \
    --server-address 203.0.113.10 -c /etc/pipesix/pipesix.conf
sudo pipesix --promote-all -c /etc/pipesix/pipesix.conf
sudo pipesix --abort-all  -c /etc/pipesix/pipesix.conf
```

`--stage-all` prints one new key per client and, with `--export-dir`, writes
a complete client config that already contains the staged key. Promotion and
abort skip clients that have no staged key, so re-running after a partial
failure is safe.

#### Server-side key files

A server can keep each current key out of the main configuration:

```ini
client_secret_file = alice /etc/pipesix/keys/alice.key
client_route = alice 2001:db8:1::/64
```

The file must contain one key on its first non-empty, non-comment line and
must be mode `0600`. `--stage-key` writes `/etc/pipesix/keys/alice.key.next`
and a `client_next_file` line; `--promote-key` copies the staged key over the
current file and removes the line. If the configuration is split with
`include`, the path is resolved relative to the file that names it, and the
staged path line is appended to the main file by the CLI. `--rotate-all`
updates file-backed and inline clients together, restoring the key files if
the configuration rewrite fails.

### Client expiry and disabling

A client can be refused without deleting its route, quota or usage
history. `--disable-client` adds a `client_disabled` line and drops a live
session on reload; `--enable-client` is the reverse:

```bash
sudo pipesix --disable-client alice -c /etc/pipesix/pipesix.conf
sudo pipesix --enable-client alice  -c /etc/pipesix/pipesix.conf
```

An expiry is a UTC date or Unix timestamp. The date means the first second
of that day. A live session is closed when the server notices the expiry,
and later handshakes are refused:

```bash
sudo pipesix --expire-client alice 2027-01-01 -c /etc/pipesix/pipesix.conf
sudo pipesix --expire-client alice never      -c /etc/pipesix/pipesix.conf
```

The equivalent configuration is:

```ini
client_disabled = alice
client_expires = alice 2027-01-01
```

Both states are reloadable and are recorded in the audit log.

### Time-of-day schedule

`client_schedule` allows a client only during a daily UTC window
`HH:MM-HH:MM`. A window may cross midnight, so `22:00-06:00` is valid;
an end equal to the start means the whole day. Outside the window a
handshake is refused, and a live session is closed on the next scan:

```ini
client_schedule = alice 08:00-22:00
```

```bash
sudo pipesix --schedule-client alice 08:00-22:00 -c /etc/pipesix/pipesix.conf
sudo pipesix --schedule-client alice none       -c /etc/pipesix/pipesix.conf
```

The window is checked in UTC, like expiry and quota periods. `--status`
and `--usage` show `state=off-schedule` while a client is outside it. The
route, quota and usage history are kept, and the client reconnects on its
own once the window opens.

### Rotating a key

On the server, a changed `client` line only disturbs the client whose key
changed: its session is dropped, it is asked to handshake again, and every
other client keeps its tunnel. On the client, a changed `secret` makes it
re-handshake on the existing socket:

```bash
NEWKEY=$(pipesix --genkey)
# Server: rotate alice's credential
sudo sed -i "s|^client = alice:.*|client = alice: ${NEWKEY}|" \
    /etc/pipesix/pipesix.conf
sudo systemctl reload pipesix
# Then on alice's machine: adopt the same key
sudo sed -i "s|^secret = .*|secret = ${NEWKEY}|" /etc/pipesix/pipesix.conf
sudo systemctl reload pipesix
```

Doing the server first means the client's next handshake succeeds immediately;
in the other order its attempts are rejected and it retries with backoff, so
the tunnel closes until both ends agree. Until the client has the new key all
of its handshakes fail, which is what makes the same procedure work as
revocation. Removing a `client` line and reloading disconnects that client
immediately. Changing only a `client_route` updates routing for the live
session without a re-handshake.

To rotate every client at once, `--rotate-all` generates a key per `client`
line, writes them into the file — comments, ordering and spacing are left
alone, and the rewritten file is parsed and checked before it replaces the
original — then prints them:

```bash
sudo pipesix --rotate-all -c /etc/pipesix/pipesix.conf
```

On Linux the command then sends SIGHUP to every running pipesix whose command
line names that configuration file, so the server adopts the keys immediately;
an instance started without `-c` counts when the default path is the one being
rotated, and a client or a second server on another file is left alone. Where
`/proc` is not available it prints a reminder to reload by hand instead.

The keys still have to reach the clients; nothing pushes them there. A client
whose key was not updated cannot handshake again — which is the point when you
rotate because a key leaked.

On a server, `SIGUSR1` also lists every connected client with its id, peer
address, frame count and idle time, so you can see who is actually online
without restarting the relay:

```text
[INFO] Sessions: 2 connected (of 64 slots)
[INFO]   client 'alice' from 203.0.113.5:41622: 1841 frame(s), idle 2s
[INFO]   client 'bob' from [2001:db8::7]:51820: 97 frame(s), idle 41s
```

### Client route and DNS automation

A client can install its routes and resolver settings on startup and undo
them on shutdown, instead of running `route-up.sh` by hand:

```ini
route_auto    = on
route_include = 2001:db8:100::/48, 2001:db8:200::/48
dns_auto      = on
dns_servers   = 2a01:d0::1, 2001:4860:4860::8888
```

With `route_auto = on`, every prefix in `route_include` is added through
the client's TUN interface (omitting it adds the default `::/0`), which
makes split tunneling a list of prefixes instead of a full table: only
those destinations enter the tunnel. `route_include` accepts bare
addresses as `/128`. `dns_auto = on` points the host resolver at
`dns_servers` for the tunnel interface; on Linux it uses `resolvectl`
(systemd-resolved) with a `resolvconf` fallback, on Windows it uses
`netsh`, and on macOS routes are automated while DNS must still be set
manually. Both settings need the same privileges as opening the TUN
device, run before `user`/`group` drops privileges, and require a restart
rather than SIGHUP. If a host lacks the tools or permissions, the client
logs a warning and keeps the tunnel running. Because cleanup runs at
shutdown after privileges have already been dropped, a client configured
with `user` or `group` may not be able to remove its routes; remove them
manually if that happens.

### MTU and Packet Too Big

`tun_mtu` is the largest packet the relay's TUN device can carry upstream.
When a client sends something larger, the relay does not drop it silently: it
returns an ICMPv6 Packet Too Big (RFC 4443) that quotes the packet and carries
the relay's MTU, so the client's kernel lowers the path MTU for that
destination and resends at a size that fits.

The reply is sent inside the client's own session and logged once per session:

```text
[WARN] Client 'mac1' sent a 1500-byte packet but tun_mtu is 1400; returned
ICMPv6 Packet Too Big so its kernel lowers the path MTU
```

That is why a client with `tun_mtu = 1500` in front of a 1400-byte relay path
degrades (`dropped` grows, the transfer slows down) instead of black-holing.
Setting the client's `tun_mtu` to the path MTU still avoids the extra round
trip; the feedback only guarantees the tunnel recovers on its own.

## Security

Every client has its own pre-shared key. No key is shared between peers, so
compromising one client does not expose another client's traffic.

A client can keep its key out of the main file with `secret_file`, and a
server can split its configuration with `include`:

```ini
# client
secret_file = /etc/pipesix/client.secret

# server
include = /etc/pipesix/clients.conf
```

Set `user` (and optionally `group`) to drop root after the TUN device and
sockets are open. The TUN file descriptor and bound ports keep working after
the switch, while the data path, control socket and metrics endpoint run as
the unprivileged account:

```ini
user  = pipesix
group = pipesix
```

The included file and the secret files are re-read with the rest of the
configuration on SIGHUP. `--add-client` still appends an inline `client`
line to the main file; use `client_secret_file` when a server credential
must stay in its own file, and `--stage-key`/`--promote-key` will maintain
that file rather than putting the key in the main configuration. The
systemd unit also sets `NoNewPrivileges`, a private `/tmp`, a read-only
system and a restricted address-family set.

### Client isolation and destination ACLs

`strict_source` protects the relay from a client forging another client's
source address. `client_allow` and `client_deny` protect the other
direction: which destinations one client may reach through the relay. They
are optional and only apply to server mode:

```ini
client = alice: <alice's key>
client = bob:   <bob's key>
client_route = alice 2001:db8:1::/64
client_route = bob   2001:db8:2::/64

# Alice may reach only the documentation network and the DNS resolver.
client_allow = alice 2001:db8:100::/48
client_allow = alice 2001:db8:53::/128
# A deny always wins, including inside an allowed prefix.
client_deny  = alice 2001:db8:100:dead::/48

# Optional: block every other configured client's return prefix.
client_isolation = on
```

A client with at least one `client_allow` entry is closed: traffic to any
destination not covered by its allow list is dropped. A client with no allow
entries is open except for its deny entries. `client_deny` is checked first,
so it can carve a management or sensitive prefix out of a broad allow.
`client_isolation = on` additionally drops every destination inside another
configured client's `client_route`; the isolation rule is checked after the
allow list, so it cannot be overridden by naming that prefix in
`client_allow`. The rules are checked after authentication and before the
packet reaches `tun0`, apply in the client-to-server direction only, and
count in `pipesix_policy_denied_total`; each drop is logged.

ACLs and isolation are reloadable, like the credential table. Keep ACL lines
after the `client` line they refer to. `client_allow`/`client_deny` are not
propagated to clients: a blocked packet is dropped at the relay, and the
client sees the same timeout it would see for any filtered destination.

1. Generate a key per client: `pipesix --genkey`
2. On the server, add one line per client:

   ```
   client = alice: <alice's key>
   client = bob:   <bob's key>
   ```

3. On each client, set its identity and key:

   ```
   client_id = alice
   secret    = <alice's key>
   ```

4. On the server, give each client the inner prefix it owns, so return
   traffic can be routed back to it:

   ```
   client = alice: <alice's key>
   client_route = alice 2001:db8:1::/64
   ```

   `client_route` must follow its `client` line. A bare address means a
   `/128` host route, and the most specific prefix wins, so a host route can
   be carved out of a client's broader prefix. Two clients may not claim the
   same prefix. Without a route a client only receives return traffic while
   it is the single connected client.

On first contact the client sends its id and a random nonce, authenticated
with its key. The server looks the id up, verifies the MAC, and replies with
its own nonce and a MAC. Both sides then derive two independent session keys:

```
client-to-server = HKDF-SHA256(psk, salt = cnonce || snonce,
                               info = "pipesix-v5-client-to-server")
server-to-client = HKDF-SHA256(psk, salt = cnonce || snonce,
                               info = "pipesix-v5-server-to-client")
```

Because the keys are per session and per direction, two clients can never
reuse a keystream even if they were mistakenly given the same key, and a
restarted session never repeats a nonce. Handshake frames are the only
plaintext frames; they carry an HMAC and exist purely to bootstrap the keys.

Server side notes:

- A server refuses to start without at least one `client` or
  `client_secret_file` entry.
- Up to 64 clients are tracked at once, each with its own keys and replay
  window. Sessions idle for longer than `session_timeout` are dropped, and
  the least recently used session is evicted when the table is full.
- A session is bound to the client's current UDP endpoint. A valid
  re-handshake for a client id retires the session that id held on another
  endpoint, so a restarted or re-homed client cannot be shadowed by its
  own stale entry.
- Unknown client ids and bad handshake MACs are logged and counted as
  authentication failures.
- Handshake-required hints are rate limited, so the server cannot be used as
  a UDP amplifier.

## macOS client

The client also runs on macOS through the kernel's `utun` driver; server mode
stays on the VPS. Build it on the Mac with the command line tools:

```bash
xcode-select --install     # once, if clang is not installed yet
git clone <your-repo> && cd pipesix
make
sudo make install          # optional; ./pipesix works without it
```

Creating a `utun` interface needs root, so run pipesix with `sudo`. The
configuration is the same as on Linux; `tun_name` is ignored because the
kernel hands out the next free `utunN`. Copy the tunnel prefix from the
server's `tun_address` / `route-up.sh` rather than from
`pipesix.conf.example`: `tun_address` must sit inside the prefix the relay
routes to its `tun0`, or replies are dropped on the VPS and the client sees
silent packet loss.

```ini
mode = client
client_id = mac1
remote_address = 184.107.84.10
remote_port = 8899
tun_address = 2a01:d0:a33f::3
tun_prefixlen = 64
tun_mtu = 1400
secret = <the key the server printed for mac1>
log_level = info
```

On the VPS, create the matching client and give it its own inner address:

```bash
sudo pipesix --add-client mac1 --route 2a01:d0:a33f::3/128 \
    -c /etc/pipesix/pipesix.conf
```

Start the client and note the interface name in the log:

```bash
sudo pipesix -c /etc/pipesix/pipesix.conf
# [INFO] TUN device 'utun4' created (fd=5)
```

In a second terminal, send the default route through that interface, using the
name from the log:

```bash
sudo route add -inet6 default -interface utun4
```

macOS may keep preferring the router-advertised default on `en0`. Check with
`netstat -rn -f inet6 | head`; if traffic still leaves through `en0`, replace
the default:

```bash
sudo route change -inet6 default -interface utun4
```

After stopping pipesix, remove the route so normal connectivity returns:

```bash
sudo route delete -inet6 default -interface utun4
```

Verify with `ping6 2001:4860:4860::8888` and `curl -6 https://ifconfig.co`.
Signals behave as on Linux: `sudo killall -HUP pipesix` reloads the
configuration (for example after rotating `secret`) and
`sudo killall -USR1 pipesix` dumps the statistics. `sudo pipesix --status
-c <config>` works too; on macOS the control socket lives in `/tmp`, since
there is no `/run`.

`setup.sh`, `pipesix.service` and the `ip`/`route` scripts target Linux, so on
macOS the configuration and route are set by hand as shown above.

## Windows client

The client also runs on Windows, through Wintun — the Layer 3 driver the
WireGuard project publishes. Server mode stays on the VPS.

Build with MinGW-w64, either cross-compiling from Linux or inside MSYS2:

```bash
make windows          # produces pipesix.exe
```

Install `wintun.dll` from <https://www.wintun.net/> next to `pipesix.exe`. The
DLL is loaded at run time and never linked, so building needs no extra SDK and
the binary still starts (and says what is missing) when it is absent.

A Windows client uses the same configuration file as everywhere else; only the
device name differs, because it names the Wintun adapter rather than a `tunX`:

```ini
mode = client
client_id = client1
remote_address = 184.107.84.10
remote_port = 8899
tun_name = pipesix
tun_address = 2a01:d0:a33f::2
tun_prefixlen = 64
tun_mtu = 1400
secret = <the key setup.sh printed>
log_level = info
```

Run it from a console started as Administrator: pipesix creates (or reuses) the
`pipesix` adapter and configures its IPv6 address and MTU. The default
configuration path on Windows is `pipesix.conf` in the current directory, or
pass `-c`.

Add the default route yourself once the tunnel is up. Windows otherwise keeps
using its own router-advertised IPv6 default, so traffic would leave through
the local ISP instead of the tunnel:

```powershell
netsh interface ipv6 add route ::/0 "pipesix" 2a01:d0:a33f::1
```

Windows has no signals, so the two runtime controls are command line options
that reach the running instance through a per-configuration named event:

```powershell
pipesix.exe --reload -c pipesix.conf    # instead of SIGHUP
pipesix.exe --stats  -c pipesix.conf    # instead of SIGUSR1
```

Stop the tunnel with Ctrl+C. `setup.sh`, `pipesix.service` and the `ip`/`route`
scripts are POSIX-only, but the configuration format and the wire protocol are
shared, so a Windows client talks to an unchanged Linux server.

## Release builds

See [CHANGELOG.md](CHANGELOG.md) for the changes and upgrade notes in this
release. `build.sh` produces self-contained artifacts for the platforms pipesix runs
on. It stages each target under `dist/`, writes `SHA256SUMS`, and skips a
target whose toolchain is not installed (so `--all` works on a machine with
only the native compiler):

| Target | Toolchain | Artifacts |
|---|---|---|
| `linux-amd64` | `gcc` | `pipesix-<ver>-linux-amd64.tar.gz`, `pipesix_<ver>_amd64.deb` |
| `linux-arm64` | `aarch64-linux-gnu-gcc` | `pipesix-<ver>-linux-arm64.tar.gz`, `pipesix_<ver>_arm64.deb` |
| `windows-amd64` | `x86_64-w64-mingw32-gcc` | `pipesix-<ver>-windows-amd64.zip` (`pipesix.exe`) |

```bash
./build.sh                          # host platform
./build.sh --all                    # every target whose toolchain exists
./build.sh --target windows-amd64 --version 2.6.0
make dist                           # same as ./build.sh --all
```

The tarball carries the binary, example configuration, systemd unit, setup
scripts and documentation. The `.deb` installs the binary to
`/usr/local/sbin`, the example config to `/etc/pipesix` and the unit to
`/lib/systemd/system`. The Windows zip carries `pipesix.exe`; download
`wintun.dll` separately from <https://www.wintun.net/> and place it next to
the executable.

`.github/workflows/ci.yml` builds and tests every push and pull request with
gcc, clang, the address/UB sanitizers and a root network-namespace suite,
cross-builds all three targets,
and on a `v*` tag publishes the archives and checksums as a release.

## Testing

```bash
make check
```

Runs the unit tests for cryptography (against RFC known-answer vectors),
the frame codec, the replay window and the configuration parser. No root
privileges are required.

The real-TUN integration suite runs in network namespaces and therefore
needs root and Linux `iproute2`:

```bash
sudo make check-netns
```

It brings up a relay and client namespace connected by a veth, then checks
inner traffic, ACL drops, authenticated `--doctor` probing, file-backed
staged rotation, expiry teardown/re-admission and failback to the preferred
relay. CI runs it on every push; `make check` deliberately does not, so the
unit suite stays usable without privileges.
