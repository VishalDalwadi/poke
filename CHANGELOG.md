# Changelog

## v0.2.0 (unreleased)

Cleaner console output. The JSON output is unchanged (schema version 1).

- One header line, then one line per stage with a mark: ✓ ok, ! warn, ✗ fail, ? unknown, · skipped or only a consequence of the failure.
- Several findings of one stage are listed under it instead of repeating the stage name; a stage with mixed results gives each finding its own mark.
- Hops are listed under the path stage, and runs of silent hops fold into one line (`2-4  *  no answer`).
- Findings that only follow from the deciding failure (an application check that timed out behind a firewall drop, say) are dimmed instead of looking like new problems.
- The verdict stands in its own block, with `hint:` and `run:` lines under it; a hint that only says where to run a command puts the command on its own line instead of repeating it.
- On a terminal, long lines wrap to its width with a hanging indent, and marks and the verdict are coloured. `NO_COLOR` turns colour off; piped output is neither wrapped nor coloured.
- `--verbose` prints evidence as `key=value` pairs and confidence only when it is not certain.
- `poke listen` no longer repeats how each packet was marked on every line.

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
