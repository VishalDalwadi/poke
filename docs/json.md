# JSON output

`poke <target> --json`, `poke listen --json` and `poke doctor --json` print one JSON document on stdout. The format is versioned by `schema_version` and described by JSON Schema (draft 2020-12):

- [schema/report-v1.schema.json](schema/report-v1.schema.json): `poke <target>` (`"mode": "probe"`) and `poke listen` (`"mode": "listen"`)
- [schema/doctor-v1.schema.json](schema/doctor-v1.schema.json): `poke doctor`

## Stability

Schema version 1 is frozen as of poke 0.1.0.

- **Allowed without a version bump:** new optional fields, new values of `reply`, new `requirement` names, new keys inside a finding's `evidence`.
- **Bumps `schema_version`:** removing or renaming a field, changing a field's type or meaning, adding a value to `verdict`, `stage`, `status` or `confidence`.

`evidence` holds the structured data behind each finding. Its keys are snake_case and useful for display and debugging, but they are not part of the frozen schema: match on `stage`, `status`, `confidence` and `verdict`, not on evidence keys. Arrays are always present, never `null`.

The exit code carries the verdict too: 0 reachable, 1 blocked, 2 unreachable-unknown (or error), 3 usage error, 4 missing privileges or not supported.

## Report

| Field | Type | Meaning |
|---|---|---|
| `schema_version` | integer | Always 1 for this format. |
| `mode` | `probe` or `listen` | Which side of the path produced the report. |
| `poke_version` | string | e.g. `v0.1.0`. |
| `probe` | object | What was sent (probe) or watched for (listen); see below. |
| `verdict` | string | `reachable`, `blocked` (cause located), `unreachable-unknown` (poke knows where it went dark, not why), `error` (poke could not run its checks), `not-run` (`--dry-run`). |
| `cause` | string | One sentence explaining the verdict. |
| `hint` | string, optional | What to do next. |
| `next_command` | string, optional | A command to run elsewhere, usually `poke listen ...` on the next machine. |
| `findings` | array | Every fact poke established, in pipeline order. |
| `hops` | array | What the hop-by-hop path probe saw. |
| `environment` | array | What poke had to work with on this machine (same entries as `poke doctor`). |
| `started_at` | RFC 3339 time | When the run started. |
| `duration_ms` | number | How long it took. |

### probe

`input` (as typed), `template` (`tcp`, `udp`, `icmp`, `dns`, `http`, `https`, `ssh`), `transport` (`tcp`, `udp`, `icmp`), `host`, `port` (absent for ICMP), `family` (`any`, `ipv4`, `ipv6`), `resolve` (true when `host` is a name), `timeout` (Go duration), `success` (what counts as success, in words) and `options` (template settings such as the HTTP path or DNS query name).

### findings

| Field | Values |
|---|---|
| `stage` | `parse`, `resolve`, `route`, `interface`, `tunnel`, `virtual`, `firewall`, `kernel`, `path`, `app` |
| `status` | `ok`, `warn`, `fail`, `unknown`, `skipped` |
| `confidence` | `certain` (observed directly, such as a traced firewall verdict), `likely` (strong inference, such as the last hop before silence), `unknown` |
| `summary` | One sentence. |
| `evidence` | Object, optional; see Stability. |

### hops

`ttl`, `addr` (absent when nothing answered), `reply` (`none`, `time-exceeded`, `syn-ack`, `rst`, `udp-reply`, `echo-reply`, `port-unreachable`, `net-unreachable`, `host-unreachable`, `protocol-unreachable`, `admin-prohibited`, `packet-too-big`, `unreachable`; more may be added) and `rtt_ms`.

### environment and doctor requirements

`name` (stable id such as `cap_net_raw`, `ebpf_btf`, `nftables`, `wireguard`), `status`, `summary`, and when something is missing `degrades` (what poke loses) and `fix`.

## Example

```
$ poke --json --timeout 2s 127.0.0.1:5432
{
  "schema_version": 1,
  "mode": "probe",
  "poke_version": "v0.1.0",
  "probe": {
    "input": "127.0.0.1:5432",
    "template": "tcp",
    "transport": "tcp",
    "host": "127.0.0.1",
    "port": 5432,
    "family": "any",
    "resolve": false,
    "timeout": "2s",
    "success": "the SYN is answered with a SYN-ACK"
  },
  "verdict": "blocked",
  "cause": "the firewall on this machine drops the outgoing packets to 127.0.0.1:5432: rule `ip daddr 127.0.0.1 tcp dport 5432 drop` (table inet pokedemo, chain output, handle 2)",
  "hint": "change or remove it; see it with: nft -a list chain inet pokedemo output",
  "findings": [
    {
      "stage": "firewall",
      "status": "fail",
      "confidence": "certain",
      "summary": "nftables dropped the outgoing packets to 127.0.0.1:5432: rule `ip daddr 127.0.0.1 tcp dport 5432 drop` (table inet pokedemo, chain output, handle 2)",
      "evidence": {
        "backend": "nftables",
        "chain": "output",
        "direction": "out",
        "family": "inet",
        "handle": 2,
        "kind": "rule",
        "rule": "ip daddr 127.0.0.1 tcp dport 5432 drop",
        "table": "pokedemo",
        "verdict": "drop"
      }
    }
  ],
  "hops": [],
  "environment": [
    {
      "name": "cap_net_raw",
      "status": "ok",
      "summary": "running as root with CAP_NET_RAW"
    }
  ],
  "started_at": "2026-12-07T05:00:00Z",
  "duration_ms": 2222.609
}
```

(Shortened: a real report has a finding for every stage and the full environment.)
