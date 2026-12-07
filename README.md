# poke

**EXPLAIN ANALYZE for networks.** poke explains why traffic to a destination is or isn't getting through, one hop at a time.

Give it a target and it works out what to send and how, walks the path from your machine outwards (DNS, route, interface, WireGuard tunnel, local firewall, each hop, the application), and tells you where and why traffic stops. When it can't know, it says so.

> Status: v0.1.0, the first release. Every stage runs on Linux. The macOS and Windows builds resolve the target and run the end-to-end protocol check; the local path, firewall, tunnel and path stages say they are not supported there yet.

## What it checks

1. **Resolve**: which resolver answered, what, and which address poke picked.
2. **Local path**: the route after policy rules, source address, egress interface and its state, the next hop's ARP/NDP entry, reverse path filtering.
3. **WireGuard**: which peer's AllowedIPs carry the traffic, the endpoint and handshake, the outer path to the endpoint hop by hop from WireGuard's own port and fwmark, and the tunnel MTU against the outer path MTU. Kernel and userspace WireGuard.
4. **Bridges, veth and macvlan** (Docker and other containers): the bridge port and its STP state, the container's namespace and processes (with the Docker name when the Docker socket is readable), a container interface that is down, a macvlan child its parent cannot reach.
5. **Firewall and kernel**: the nftables or iptables-nft rule or chain policy that dropped the traffic, the kernel's own drop reason (via eBPF), conntrack state and NAT.
6. **Path**: the real protocol to the real port with increasing TTL. It names the hop that rejected the traffic, or the last hop that answered before it went dark.
7. **Application**: TCP handshake, UDP reply, ICMP echo, DNS NOERROR, HTTP 2xx, SSH banner.

When the traffic goes dark past this machine, poke prints the `poke listen` command to run on the next machine. `poke listen --proto tcp --port 5432` on a router or the destination watches for poke's marked packets and says what that machine did with them: forwarded them (and how NAT rewrote them), answered them and which process listens, or dropped them and which rule or kernel check did it.

poke needs root, or on Linux the capabilities `poke install` grants (CAP_NET_RAW, CAP_NET_ADMIN, CAP_BPF, CAP_PERFMON). `poke doctor` lists what poke can and cannot see on this machine, and what you lose without it.

## Usage

```
poke [flags] <target>     diagnose traffic from this machine to a target
poke listen [flags]       report poke traffic arriving at, or passing through, this machine
poke doctor               check privileges and dependencies
poke install              install this binary on your PATH
poke uninstall            undo poke install
poke version
```

Targets:

| Input | Probe |
|---|---|
| `10.0.0.5`, `db.internal` | ICMP echo, or `--proto` |
| `db.internal:5432`, `[fd00::5]:53` | TCP, or `--proto udp` |
| `tcp://host:port`, `udp://host:port`, `icmp://host` | that transport |
| `dns://server[:port][/name]` | DNS query, success on NOERROR |
| `http://...`, `https://...` | HTTP GET, success on 2xx; redirects are reported, not followed |
| `ssh://host[:port]` | SSH banner |

Example: a WireGuard tunnel whose handshakes are dropped on the way to the peer.

```
$ poke 10.99.0.2:9000
poke 10.99.0.2:9000 · tcp · timeout 4s

  ✓ resolve    10.99.0.2 is an IP address
  ✓ route      10.99.0.2 dev wgc2 src 10.99.0.1, on-link (10.99.0.0/24 in table
               main)
  ✓ interface  wgc2 is up (tun/tap, mtu 1420)
  ✗ tunnel
               ✓ WireGuard wgc2 sends 10.99.0.2 to peer bbg6685r…
                 (10.2.0.2:51820) (AllowedIPs 10.99.0.2/32)
               ✓ outer path: 10.2.0.2 via 10.1.0.2 dev a0 src 10.1.0.1
                 (0.0.0.0/0 in table main)
               ✗ WireGuard wgc2 sent handshake initiations to peer bbg6685r…
                 (10.2.0.2:51820) and got no answer (last handshake: never)
               ✓ full-size outer packets (1480 bytes for MTU 1420) pass as far
                 as the outer path answers
  ✓ firewall   nothing here filtered it: no nftables chain saw the traffic
  ✓ kernel     no kernel drops on this machine
  · path       path not probed: the tunnel has no working session, so nothing
               went through it (see the tunnel findings)
  · app        no answer from tcp 10.99.0.2:9000 within 3.973s (expected after
               the failure above)

UNREACHABLE  WireGuard wgc2 sent handshake initiations to peer bbg6685r…
             (10.2.0.2:51820) and got no answer (last handshake: never). Outer
             path: goes dark after hop 1 (10.1.0.2): it is dropped on 10.1.0.2
             or beyond; dropped elsewhere, no data. If the handshakes do reach
             the peer, a key mismatch looks the same: WireGuard stays silent to
             handshakes it can't authenticate
  hint: run poke listen --proto udp --port 51820 on 10.2.0.2 to see whether the
        handshakes arrive
  run:  poke listen --proto udp --port 51820
```

Flags: `--proto tcp|udp|icmp`, `-4` / `-6`, `--timeout 5s`, `-v` / `--verbose`, `--json`, `--remote-cmd`, `--no-trace`, `--no-path`, `--dry-run`.

Exit codes: 0 reachable, 1 blocked, 2 unreachable (cause unknown), 3 usage error, 4 missing privileges or not supported.

`--json` prints the full report for scripts. The format is versioned and frozen for 0.x; see [docs/json.md](docs/json.md) and the JSON Schema in [docs/schema](docs/schema).

## Install

Linux and macOS (without `sudo` it installs for your user; with `sudo`, system-wide, and on Linux it also grants the capabilities poke needs so later runs don't need sudo):

```
curl -fsSL https://raw.githubusercontent.com/VishalDalwadi/poke/main/install.sh | sh
curl -fsSL https://raw.githubusercontent.com/VishalDalwadi/poke/main/install.sh | sudo sh
```

The script picks the build for your OS and CPU, checks it against the release's `checksums.txt`, and runs `poke install`. Pin a version with `POKE_VERSION=v0.1.0`, and pass `poke install` flags after `sh -s --`, for example `| sh -s -- --dir /opt/bin`. It also works in Git Bash on Windows.

Windows (PowerShell; `curl.exe` ships with Windows 10 and 11). Use `poke-windows-arm64.exe` on ARM:

```
curl.exe -fLo poke.exe https://github.com/VishalDalwadi/poke/releases/latest/download/poke-windows-amd64.exe
.\poke.exe install
Remove-Item .\poke.exe
```

To check the download first, compare `(Get-FileHash .\poke.exe).Hash` with its line in the release's `checksums.txt`. poke on Windows needs [Npcap](https://npcap.com) for its packet checks.

## Build from source

```
make               # bin/poke for this machine
make cross         # bin/poke-<os>-<arch> for Linux, macOS and Windows (amd64, arm64)
make release       # cross, plus bin/checksums.txt
make test
make clean

bin/poke install   # or: sudo bin/poke install
poke uninstall
```

`poke install` copies the binary to `~/.local/bin` (`/usr/local/bin` as root, `%LOCALAPPDATA%\Programs\poke` on Windows, or `--dir`). If that directory isn't on your PATH, it adds a marked line to your shell's startup file, or the directory to your user PATH on Windows. Run as root on Linux, it also grants the capabilities poke uses, so later runs don't need sudo. It records what it changed, and `poke uninstall` undoes exactly that.

## Releasing

The `VERSION` file holds the version of the next release, such as `0.1.0`. One workflow does both steps. It runs the tests on every pull request into `main` and again on the merge. After the tests pass on `main`, if `VERSION` has no release yet, it tags the merge commit `v<VERSION>`, builds the binaries and `checksums.txt`, and publishes the release with that version's section of [CHANGELOG.md](CHANGELOG.md) as notes. To release, bump `VERSION` and add the changelog section in the same pull request.

## Design

[docs/plan.md](docs/plan.md) has the design: pipeline, markers, listen mode and what each stage can and cannot know. Changes are listed in [CHANGELOG.md](CHANGELOG.md).

## License

GPLv3, see [LICENSE](LICENSE).
