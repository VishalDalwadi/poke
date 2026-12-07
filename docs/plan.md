# poke: plan

Status: agreed 2026-12-06; milestones 1 to 10 are implemented and released as v0.1.0 (2026-12-07). Known gaps are listed in [CHANGELOG.md](../CHANGELOG.md).

**poke is EXPLAIN ANALYZE for networks.** It explains why traffic to a destination is or isn't getting through, one hop at a time. You give it a target, it works out what to send and how, walks the path from your own machine outwards, and tells you where and why it stops. Where it can't know, it says so. Run in listen mode on a forwarding or destination machine, it tells you whether that traffic is arriving there and what happens to it next.

## 1. Goals and non-goals

**Goals**
- One command, two input styles: `poke 10.0.0.5:5432`, `poke --proto udp vpn.example.com:51820`, `poke https://api.internal/health`, `poke dns://1.1.1.1`.
- A verdict with a cause, backed by evidence: "Dropped locally by nftables rule `inet filter output` handle 42 (`ip daddr 10.0.0.0/8 tcp dport 5432 drop`)".
- Opinionated about the best insight: poke uses kernel tracing (nftables trace, eBPF) rather than guessing from configuration.
- Tunnels are first-class, WireGuard only for now, behind an interface so others can be added.
- Virtual interfaces (bridges, veth, Docker networks) and NAT are understood well enough to explain container traffic.
- Listen mode for the machines in the middle and at the end of the path.
- Honest ambiguity: every finding carries a confidence, and "dropped beyond hop 4, no data" is a valid answer.
- Console output for people (richer with `--verbose`), versioned JSON with everything for machines.
- **v1 is Linux only.** macOS and Windows come later through the same platform interfaces, unless one turns out to be very easy.

**Non-goals**
- Not a port scanner: one target, one service per run.
- Not a continuous monitor or an mtr replacement: one diagnosis per run, no live graphs.

## 2. Commands

```
poke [flags] <target>     diagnose egress to a target (the main command)
poke listen [flags]       watch for matching traffic arriving at, or passing through, this machine
poke doctor               check privileges, kernel features and dependencies; say what detail is lost without them
poke version
```

Shared flags for `poke <target>`:

| Flag | Meaning |
|---|---|
| `--proto tcp\|udp\|icmp` | protocol for `host[:port]` targets (default tcp with a port, icmp without) |
| `-4`, `-6` | prefer IPv4 or IPv6 when resolving a name (default: follow the system's address order) |
| `--timeout 5s` | overall run timeout, Go duration syntax; per-probe timeouts derive from it |
| `-v`, `--verbose` | show evidence for each finding on the console |
| `--json` | print the full report as JSON |
| `--remote-cmd` | print the `poke listen` command to run on the forwarding or destination machine for this target |
| `--no-trace` | don't touch the firewall or load eBPF; less detail |
| `--no-path` | don't send the hop-by-hop path probe |
| `--dry-run` | explain what poke would check without sending anything (EXPLAIN without ANALYZE) |

## 3. Targets and checks

**Accepted inputs** (nothing else):

| Input | Example | Becomes |
|---|---|---|
| IP or name | `10.0.0.5`, `db.internal` | `--proto` (default icmp) |
| IP or name with port | `db.internal:5432`, `[fd00::5]:53` | `--proto` (default tcp) |
| URI | `https://api.internal/health` | protocol, port and application check from the scheme |

**Supported schemes** for v1:

| Scheme | Transport | Success means |
|---|---|---|
| `tcp://host:port` | TCP | SYN answered by SYN-ACK |
| `udp://host:port` | UDP | any UDP reply; silence without an ICMP error is "unknown", not failure |
| `icmp://host` | ICMP echo | echo reply |
| `dns://server[:port][/name]` | UDP/53, TCP fallback | answer with rcode NOERROR (name defaults to `.`) |
| `http://`, `https://` | TCP/80, 443 | TLS handshake OK (https), then a 2xx status. A 3xx is reported as **failed: redirected to <Location>**, never followed |
| `ssh://host[:port]` | TCP/22 | SSH version banner received |

**Templates are an internal concept, not an input.** A `Template` (named so in code) is what a scheme or a `--proto` resolves to: transport, port, how to build the probe payload, how long to wait, and how to judge the reply (success, failure with reason, or unknown). Adding a scheme means adding one template.

## 4. How a run works

A run is a fixed pipeline of stages. Each stage produces **findings**. The first stage that finds a blocking cause decides the verdict, but later stages still run where they add evidence.

1. **Parse** the target into a `Probe` (address or name, family preference, transport, port, template, timeout).
2. **Resolve** (names only): resolver used, answers, rcode, time taken, all addresses, which one we picked and why.
3. **Local path**: route lookup including policy rules (`ip rule`) and VRFs, selected source address, egress interface, link and oper state, MTU, next hop and its ARP/NDP state, rp_filter.
4. **Interface kind**: if the egress interface is a tunnel, run its tunnel inspector (section 6). If it's a bridge, veth or Docker network, run the virtual interface checks (section 7).
5. **Local firewall and kernel drops** (section 8).
6. **Path probe**: the real protocol to the real port with increasing TTL (section 9).
7. **Application check**: the template's success criterion.
8. **Explain**: findings become a verdict, a one-line cause, a hint, and (when it went dark beyond us) the `poke listen` command to run next.

## 5. Findings, confidence and verdicts

Every finding has:

- `stage`: resolve, route, interface, tunnel, virtual, firewall, kernel, path, app
- `status`: ok, warn, fail, unknown, skipped
- `confidence`: **certain** (observed directly, e.g. a traced verdict), **likely** (strong inference, e.g. last hop before silence), **unknown**
- `summary`: one sentence
- `evidence`: structured data (rule text and handle, route entry, ICMP type and code and sender, handshake age, kernel drop reason)

**Verdicts**: `reachable`, `blocked` (cause located), `unreachable-unknown` (we know where it goes dark, not why), `error` (poke couldn't run a check).

**Exit codes**: 0 reachable, 1 blocked, 2 unreachable-unknown, 3 usage error, 4 missing privileges or dependencies.

## 6. Tunnels

A `TunnelInspector` interface, registered by interface kind. v1 ships only the WireGuard inspector; others (IPsec, GRE, VXLAN, OpenVPN) plug in later without touching the pipeline. An interface poke can't inspect gets a "tunnel of kind X, not inspected" finding with unknown confidence.

**WireGuard** (via `wgctrl`):
- Interface up, has a private key.
- **Cryptokey routing**: some peer's AllowedIPs covers the destination. A route into `wg0` with no matching peer is a certain, local drop.
- Peer endpoint present, last handshake age (older than about 3 minutes is stale), rx/tx counters moving.
- **Outer path**: recursively poke the peer's endpoint over UDP using the underlying route, so "tunnel down" becomes "outer path to 203.0.113.7:51820 is blocked at hop 3".
- **MTU**: tunnel MTU against the outer path MTU; flag black-holing of large packets.
- Routing loop: the endpoint itself routed into the tunnel.

## 7. Virtual interfaces and NAT (Docker and similar)

- Recognise bridges, veth pairs and macvlan/ipvlan from the kernel alone.
- A `WorkloadResolver` interface names what's behind an interface or socket: process ID and executable always (from `/proc`), cgroup-derived container ID, and optionally a friendly name from the Docker API when its socket is present. Docker is one resolver among possible others (containerd, podman, systemd units), not a dependency.
- For traffic leaving through a bridge: bridge port state, `br_netfilter` (whether bridged traffic hits iptables), and `ip_forward`.
- NAT: read the conntrack entry for the probe to show the translated source or destination (MASQUERADE, DNAT for published ports), so "your packet left as 192.168.1.10:41000" is part of the explanation.
- Scope is diagnosis from the host; running poke inside a container works but sees only that namespace. `--netns` to enter a named network namespace is a later addition.

## 8. Local firewall and kernel drops

poke asks the kernel instead of simulating rules:

- **nftables trace** (also covers iptables-nft): a temporary rule sets `nftrace` on packets matching the probe's 5-tuple; trace events over netlink name the table, chain, rule handle and verdict, including "policy drop" for a chain's default policy. Removed on exit, including on Ctrl-C.
- **iptables-legacy**: detected and reported; a drop by a legacy rule shows up through the eBPF drop reason (NETFILTER_DROP) without naming the rule. Tracing legacy rules with the `TRACE` target is left for later, since current distributions use iptables-nft, which the nftables trace already covers.
- **eBPF drop reasons**: attach to the `skb:kfree_skb` tracepoint (kernel 5.17+) filtered to the probe's flow, which reports *why* the kernel freed the packet: netfilter drop, no route, rp_filter, no socket, and so on. This catches drops that aren't firewall rules.
- **conntrack**: the flow's state and NAT.
- Inbound replies are traced the same way, so "the SYN-ACK came back and INPUT dropped it" is a possible answer.
- `--no-trace` skips all of this; findings say "not checked".

## 9. Path probe

- Send the real protocol to the real port with TTL 1, 2, 3, ... so middleboxes treat it like the real traffic. Use ICMP echo only to add hop detail, and say when we did.
- Interpret replies: time-exceeded (a hop), destination-unreachable codes (net, host, port, admin-prohibited, and who sent it), TCP RST, SYN-ACK, silence.
- On silence: "last responding hop N (addr), no replies beyond it. Dropped elsewhere, no data." plus the `poke listen` command for the next machine.
- Path MTU discovery when the egress is a tunnel.
- Same source address and interface as the route stage, so the probe follows the route we explained.
- Every probe carries the **poke marker** (section 10.1) so listen mode can tell it apart from other traffic.

## 10. Listen mode

The workflow: start `poke listen` on the forwarding or destination machine, then run `poke <target>` on the source. `poke listen` runs on a machine further along the path, either one that forwards the traffic (router, WireGuard hub, container host) or the destination itself.

- Filter by flow: `poke listen --proto tcp --port 5432 [--from 10.99.0.2]`. By default only packets carrying the poke marker are reported; `--all` also shows unmarked packets matching the flow, labelled as such.
- `poke <target> --remote-cmd` prints the matching listen command, and the egress report includes it when the path goes dark.
- For each marked packet it reports:
  - **arrived**: ingress interface, source as seen here (after any NAT on the way), TTL left.
  - **destination machine**: is something listening on that port, and which process (PID and executable, plus container or unit name when a workload resolver can tell); did the local firewall or kernel drop it (same tracing as section 8); did we send a reply, and where did the reply route to.
  - **forwarding machine**: `ip_forward`, the FORWARD chain verdict, the route out, and the egress interface (including WireGuard AllowedIPs if it goes back into a tunnel).
- Output is the same Report format and JSON schema, with `mode: listen`.
- Runs until the timeout, a packet count, or Ctrl-C.

### 10.1 The poke marker

There is no per-run ID: the listener can't know it in advance. Instead every poke packet carries a fixed, versioned marker, the network equivalent of a User-Agent. Each template decides how to encode it, choosing a field that is visible in cleartext on the wire, survives NAT, and doesn't change how the target treats the packet.

| Protocol | Marker | Notes |
|---|---|---|
| TCP SYN (`tcp://`, and the SYN of every TCP-based scheme) | Initial sequence number with a fixed 16-bit prefix, plus the TCP timestamp option's TSval set to a fixed 32-bit value | 48 bits of signature, no payload, no unusual options. NAT doesn't touch either field. Some firewalls (e.g. sequence randomisation on Cisco ASA) rewrite the ISN; listen then reports "matching SYN, marker partly stripped" as likely rather than certain. |
| HTTP | `User-Agent: poke/<version>` | Plain, as you suggested. |
| HTTPS | TLS ClientHello: the legacy session ID field carries a marker prefix, and the ALPN list includes `poke/1` after `h2` and `http/1.1` | The ClientHello is cleartext, so a forwarder can see it. The HTTP User-Agent inside is also set, for the destination's logs. Encrypted Client Hello would hide it; we don't use ECH. |
| SSH | Client version string `SSH-2.0-poke_<version>` | Cleartext and logged by sshd. |
| DNS | EDNS0 option with a code from the local/experimental range (65001 to 65534) carrying `poke/<version>` | Servers ignore unknown options, and the query itself is unchanged. |
| UDP (`udp://`) | Payload starts with a fixed magic (`POKE` + version byte), unless the user supplies a payload | With a user payload, listen falls back to matching the flow and labels it unmarked. |
| ICMP echo | Payload starts with the same magic | |
| TTL-limited path probes | Same packets, same markers | |

Open idea: the IPv6 flow label (20 bits) could carry a marker too, but some load balancers hash on it, so leave it alone unless a protocol has nothing better.

## 11. doctor

`poke doctor` checks: running as root or with `CAP_NET_RAW`, `CAP_NET_ADMIN` and `CAP_BPF`; kernel version and BTF for eBPF; nftables or iptables-legacy present; WireGuard module; Docker socket; later, Npcap on Windows. For each missing piece it says which findings degrade. The main command runs the same checks quietly and continues with less detail, marking skipped findings as such.

## 12. Architecture

```
cmd/poke/              CLI: subcommands, flags, output selection
internal/target/       input parsing -> Probe; Template registry
internal/report/       Report, Finding, Hop, Verdict; console + JSON renderers; JSON schema
internal/stage/        one package per stage, depending only on platform interfaces
internal/explain/      findings -> verdict, cause, hint, next command
internal/listen/       listen mode
internal/doctor/       capability checks
internal/workload/     WorkloadResolver: PID/exe, cgroup, optional Docker
internal/tunnel/       TunnelInspector interface + registry; wireguard/
internal/platform/     interfaces + per-OS implementations (linux/ now; darwin/, windows/ later)
```

Platform interfaces (the seam for other OSes):

- `Router`: route lookup with policy rules, source address, next hop.
- `Links`: interface state, kind, MTU, neighbour state.
- `FirewallTracer`: start a trace for a flow, stream verdict events, clean up.
- `DropWatcher`: kernel drop reasons for a flow (eBPF on Linux).
- `Conntrack`: flow state and NAT.
- `Prober`: send a probe with a given TTL, collect replies.
- `Capturer`: receive matching packets for listen mode.
- `Sockets`: which process owns a listening socket.

Stages are unit tested with fakes; Linux integration tests build topologies in network namespaces (veth pairs, a WireGuard pair, a bridge with NAT, nftables rules) and run in CI as root.

Expected libraries: `golang.org/x/net`, `github.com/vishvananda/netlink`, `github.com/google/nftables`, `github.com/ti-mo/conntrack`, `github.com/cilium/ebpf`, `golang.zx2c4.com/wireguard/wgctrl`, `github.com/miekg/dns`. CLI on the standard library unless subcommands get unwieldy.

## 13. Milestones (Linux)

1. **Skeleton**: layout, `Probe`, `Template`, `Report`/`Finding` types, input parsing for all forms and flags, console and JSON renderers, exit codes. `poke` prints what it would probe.
2. **End-to-end checks**: resolve stage and every template's application check. Reachable or not with the app-level reason.
3. **doctor** and the capability checks the main command reuses.
4. **Local path**: routes, policy rules, source address, interface and neighbour state, rp_filter.
5. **Firewall and kernel drops**: nftables trace (covers iptables-nft), eBPF drop reasons, conntrack, reverse path filter prediction. Done; iptables-legacy rules are detected but not attributed.
6. **Path probe**: TTL-stepped real-protocol probes with probe IDs, ICMP interpretation, PMTU.
7. **WireGuard**: inspector and outer-path recursion.
8. **Listen mode** and `--remote-cmd`.
9. **Virtual interfaces and NAT**: bridges, veth, Docker networks.
10. **Release v0.1.0**: JSON schema frozen ([json.md](json.md)), docs, release builds and install script.

After v0.1.0: macOS and Windows (Npcap required there, doctor reports it), more tunnel inspectors, `--netns`.

## 14. Open questions

1. **Markers** (section 10.1): are the per-protocol encodings right, especially TCP (ISN prefix plus timestamp)?
