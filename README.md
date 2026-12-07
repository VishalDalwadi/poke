# poke

**EXPLAIN ANALYZE for networks.** poke explains why traffic to a destination is or isn't getting through, one hop at a time.

Give it a target and it works out what to send and how, walks the path from your machine outwards (DNS, route, interface, WireGuard tunnel, local firewall, each hop, the application), and tells you where and why traffic stops. When it can't know, it says so.

> Status: early development, Linux first. Today poke resolves the target and runs the end-to-end check for each protocol (TCP connect, UDP reply, ICMP echo, DNS NOERROR, HTTP 2xx, SSH banner), checks the local path on Linux (route after policy rules, source address, egress interface, next-hop ARP/NDP, reverse path filter), and traces the probe through this machine's firewall and kernel: the nftables or iptables-nft rule or chain policy that dropped it, the kernel's own drop reason (via eBPF), and conntrack state and NAT. A hop-by-hop path probe sends the real protocol to the real port with increasing TTL and names the hop that rejected the traffic, or the last hop that answered before it went dark. When the traffic leaves through WireGuard (kernel or userspace), poke checks which peer's AllowedIPs carry it, the endpoint and handshake, probes the outer path to the endpoint hop by hop from WireGuard's own port and fwmark, and compares the tunnel MTU with the outer path MTU. `poke listen --proto tcp --port 5432` on a router or the destination watches for poke's marked packets and says what that machine did with them: forwarded them (and how NAT rewrote them), answered them and which process listens, or dropped them and which rule or kernel check did it. When the next hop sits behind a bridge, veth or macvlan (Docker and other containers), poke names the bridge port and the container's namespace and processes (with the Docker container name when the Docker socket is readable), and reports a port in a non-forwarding STP state, a container interface that is down, or a macvlan child the parent cannot reach. `--dry-run` explains what the later stages will check. `poke doctor` lists what poke can and cannot see on this machine. See [docs/plan.md](docs/plan.md).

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

Flags: `--proto tcp|udp|icmp`, `-4` / `-6`, `--timeout 5s`, `-v` / `--verbose`, `--json`, `--remote-cmd`, `--no-trace`, `--no-path`, `--dry-run`.

Exit codes: 0 reachable, 1 blocked, 2 unreachable (cause unknown), 3 usage error, 4 missing privileges or not supported.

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

## License

GPLv3, see [LICENSE](LICENSE).
