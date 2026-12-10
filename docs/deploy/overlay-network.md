# Overlay and private-network deployments

How to run a Palisade server and fleet that reach each other only through a private overlay
network: a WireGuard-based mesh VPN, a site-to-site VPN or a cloud private network
([#239](https://github.com/jusso-dev/palisade/issues/239)). Agents behind NAT, on home networks
or on hypervisor NAT bridges enrol, check in, receive policy pushes and upload events, and admins
open the console from any device on the overlay. No Palisade port is exposed to the internet.

Palisade does not embed, configure or manage an overlay client. It only has to behave correctly
when one is present. Provisioning the overlay is out of scope.

**The overlay is transport only.** It never replaces Palisade authentication. Agents still verify
the pinned Palisade CA and the server name, the agent listener still requires a device
certificate, and the console still requires sign-in and MFA. Treat every overlay peer as
untrusted (threats T-api-13 to T-api-15 in the [threat model](../security/threat-model.md)).

## Placement

```mermaid
flowchart LR
    admin["Admin device<br/>(overlay member)"] -- "HTTPS :8443<br/>console and API" --> server
    vm1["Windows VM behind NAT<br/>(overlay member)"] -- "mTLS :8444<br/>check-in, push, events" --> server
    vm2["Windows VM behind NAT<br/>(overlay member)"] -- "mTLS :8444" --> server
    server["palisade-server<br/>bound to overlay0 only"]
```

- Put the server on the overlay with a stable overlay address, from the RFC 6598 shared space
  `100.64.0.0/10` or an IPv6 unique local address (`fd00::/8`), and an overlay DNS name such as
  `palisade-server.<overlay-domain>`.
- Join each managed Windows machine or VM to the overlay. They need outbound access to the
  overlay only; no inbound port is needed on any device.
- Join each admin device that opens the console or runs `pal` against the server.

## Server configuration

Bind the admin and agent listeners to the overlay interface or address, keep metrics on loopback,
and set the overlay profile. The full key reference is in the
[server README](../../crates/palisade-server/README.md#overlay-deployments).

```toml
[deployment]
profile = "overlay"

[listen.admin]
bind = "overlay0"              # interface name, or the overlay address, e.g. "100.64.0.7"
port = 8443
public_url = "https://palisade-server.overlay.example:8443"

[listen.agent]
bind = "overlay0"
port = 8444
public_url = "https://palisade-server.overlay.example:8444"
client_ca_file = "tls/agent-ca.crt"

[listen.metrics]
bind = "127.0.0.1"
```

- A named interface is resolved when the server starts and again on every supervisor tick. If
  the overlay comes up after the server, the server retries binding with backoff and readiness
  reports `degraded` with `listener_unbound:<name>` until every address is bound.
- Under `deployment.profile = "overlay"`, `check-config` and `serve` warn when a listener binds
  every interface, is reachable on a public address, or (for metrics) is not on loopback. A
  running server also reports `public_exposure:<name>` in readiness.
- Absolute URLs in the console come from `public_url`, so the console works when opened through
  the overlay name. Console cookies stay `__Host-` and `Secure`, so HTTPS with a certificate for
  the overlay name is required.

### Certificate names

The server certificate must name every host clients use: the overlay DNS name, and the overlay
IP addresses if anyone connects by address. `palisade-server check-config` fails when a
`public_url` host is not a subject alternative name of the certificate. The agent verifies the
pinned CA and the host name on every connection; nothing in the overlay setup relaxes that.

### DNS

The agent resolves names through the operating system resolver, never a hard-coded public
resolver, so overlay split DNS works. With debug logging, each connection logs
`comms.connected` with the resolved peer address, its address family and whether it is an
overlay address.

## Enrolment

Use the overlay URL as the server address in the installer, enrolment bundle or command line:

```bat
msiexec /i Palisade-0.1.0-x64.msi /qn /norestart ^
  /l*v "%WINDIR%\Temp\PalisadeAgentInstall.log" ^
  SERVER_URL=https://palisade-server.overlay.example:8444 ^
  GROUP_KEY=lab-vms ^
  ENROLL_TOKEN=<token>
```

```bat
palisade-agent --enrol --server https://palisade-server.overlay.example:8443 ^
  --ca-pin sha256/<hex> --code-file C:\ProgramData\Palisade\registration-code
```

Registration codes can be limited to source networks with `allowed_sources`. The presets
`overlay-cgnat` (`100.64.0.0/10`) and `overlay-ula` (`fc00::/7`) stand for the common overlay
ranges:

```json
{"group": "<group-uuid>", "allowed_sources": ["overlay-cgnat", "overlay-ula"]}
```

The same presets work in a tenant's console allowlist (`ip_allowlist` and `ip_blocklist`).

**A CIDR allowlist is coarse on an overlay.** Every node on the overlay shares the range, so the
allowlist only keeps out machines that are not on the overlay at all. mTLS for devices and
sign-in with MFA for admins remain the real controls.

### Clones and duplicate detection

Overlay addresses can be the same across clones, and a real device moves between overlay,
relay and direct routes. Duplicate detection therefore relies on the SMBIOS UUID, the MAC
addresses and the device key. A change of source address only counts when both addresses are on
the same kind of route (two overlay addresses, or two direct addresses) within the detection
window.

## Agent endpoints and failover

`comms.endpoints` in policy can list overlay endpoints alongside direct and relay endpoints,
with priorities. For example, the overlay first, then a relay, then offline:

```yaml
settings:
  comms:
    endpoints:
      - url: https://palisade-server.overlay.example:8444
        priority: 0
      - url: http://relay.branch.example:3128
        priority: 1
```

If every endpoint fails, the agent keeps enforcing from its cached policy and reports `Offline`.
Events stay in the local spool and replay when a route returns; the server deduplicates them by
device and sequence number, so nothing is lost or counted twice.

### Boot ordering on Windows

The overlay link often comes up after the Palisade service starts. The agent does not fail
permanently when the overlay name or route is missing at start-up:

- it enforces from its cached policy and stays `Offline`;
- it retries enrolment and start-up on the backoff timer **and** on every interface change
  (`NotifyIpInterfaceChange`), so it connects as soon as the overlay adapter is up;
- once running, an interface change (the overlay re-keys, or the device roams) triggers an
  immediate check-in, and the push channel reconnects.

No service dependency on the overlay client is needed.

### MTU

WireGuard-based overlays usually run at an MTU between 1280 and 1420. TCP negotiates its segment
size from the path, so HTTP/2 frames and event batches are split into segments that fit; the
agent does not need tuning for a 1280-byte path. If a path drops large packets without sending
ICMP "packet too big" (a black hole), set the overlay interface MTU explicitly and allow ICMP on
the overlay. `pal agent diag connectivity` shows the path MTU the connection uses.

## Access control on the overlay

Deny by default on the overlay, then allow only what each role needs:

| Source | Destination | Port | Allow |
|---|---|---|---|
| Admin devices | Server | Console and API (`listen.admin.port`) | Yes |
| Managed devices | Server | Agent (`listen.agent.port`) | Yes |
| Managed devices | Server | Console and API, for first enrolment only | Only while enrolling |
| Anything | Server | Metrics | No (metrics binds to loopback) |
| Everything else | Server | Any | No |

Enrolment (`POST /v1/enrol`) is served on the admin listener, so devices that still need to
enrol must reach it. Remove that rule once the fleet is enrolled, or use a short-lived rule while
you enrol new machines.

## The Computers view

`GET /api/v1/devices` shows, for each device (the Computers page reads the same fields as it
moves onto the device API):

| Field | Meaning |
|---|---|
| `via` | `overlay` or `direct`, from the source address of the last authenticated connection |
| `source_address` | That source address |
| `last_seen` | Last check-in |
| `connectivity` | `online` (push channel up), `polling` (check-ins on schedule, no push channel), `offline` (no check-in for three intervals), `stale` (marked by the cleanup policy) |

A relayed connection arrives from the relay's address, so the server shows it as `direct` or
`overlay`; the agent's own diagnostics show `relay`. Remote actions (check-in now, rescan, set
mode, collect diagnostics) use the same push channel and work over the overlay.

The CLI `pal` and the REST API work the same way against the overlay URL: pass `--server` with the
overlay URL and the CA pin.

## Troubleshooting

Run on the device, as an administrator:

```text
pal agent diag connectivity
```

For each endpoint, in route order, it prints the DNS result, the TCP connect, the TLS handshake
with the pin check, whether the server accepted the device certificate, one authenticated
request round trip and the path MTU estimate:

```text
https://palisade-server.overlay.example:8444 (via overlay)
  dns  ok   3 ms  100.64.0.7
  tcp  ok   21 ms  100.64.0.7:8444
  tls  ok   35 ms  TLSv1_3, pin ok
  mtls ok   18 ms  device certificate accepted
  rpc  ok   18 ms  /v1/trust 200
  mtu  1280 (estimate)
```

It exits 0 when the first endpoint works, 1 when only a fallback works, and 3 when none does.
`--json` prints the same as JSON.

| Symptom | Likely cause | What to check |
|---|---|---|
| `dns FAIL` | The overlay DNS is not the resolver for the name yet, or the overlay is down | The overlay client is connected; its split DNS covers the domain |
| `tcp FAIL` | No route, or an overlay ACL blocks the port | The overlay ACLs in [Access control](#access-control-on-the-overlay); the server listener is bound (`/readyz` has no `listener_unbound`) |
| `tls FAIL transport.pin_mismatch` | The server presented a certificate from another CA: a man in the middle, a re-routed name, or the wrong server | Do not change the pin to make it pass. Check what answers on that name and address. No data was exchanged |
| `tls FAIL` with a name error | The certificate does not name the host the agent used | Add the overlay name or address as a SAN; run `palisade-server check-config` |
| `mtls FAIL` | The device certificate was refused: revoked, quarantined, or from another deployment | The device in the Computers view; re-enrol if it was revoked |
| `rpc` slow or stalls on large transfers | A path MTU black hole | Set the overlay interface MTU explicitly; allow ICMP on the overlay |
