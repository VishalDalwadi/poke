# Changelog

## v0.1.0 (2026-12-07)

First release. Linux has every stage; macOS and Windows builds run the resolve and application checks only.

- `poke <target>`: host, IP, host:port with `--proto`, or `tcp://`, `udp://`, `icmp://`, `dns://`, `http://`, `https://`, `ssh://`. Verdict, cause, hint and the evidence behind each finding.
- Stages: resolve, local path (policy routing, source, interface, neighbor, rp_filter), WireGuard (AllowedIPs, endpoint, handshake, outer path, MTU), bridges/veth/macvlan with container names, firewall (nftables and iptables-nft rule or policy via trace), kernel drop reasons (eBPF), conntrack and NAT, hop-by-hop path probe with the real protocol, application check.
- `poke listen`: on a router or the destination, reports what happened to poke's marked packets: forwarded (with NAT), answered (with the listening process and container), or dropped (with the rule or kernel reason).
- `poke doctor`, `poke install`, `poke uninstall`, `poke version`.
- `--json` output, schema version 1, frozen: [docs/json.md](docs/json.md).
- Install with `install.sh` (Linux, macOS, Git Bash) or `curl.exe` on Windows; release binaries come with `checksums.txt`.

Known gaps:

- Only the path probe's TCP SYNs carry the poke marker; the application check's own connect does not.
- iptables-legacy rules are detected but not attributed to a rule.
- The HTTPS marker is in the TLS ALPN only.
- `poke listen` does not yet check WireGuard AllowedIPs on forward egress, and sees DNAT to a different port only for marked packets.
- The WireGuard outer path probe adds about 2 to 3 seconds, because WireGuard never answers non-handshake packets.
- ipvlan, kernel WireGuard, macOS and Windows are untested.
