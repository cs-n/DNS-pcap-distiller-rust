# Deployment Runbook — `dpd`

How to install, run, upgrade, and roll back the Rust `dpd` binary.
Configuration keys are documented in [CONFIGURATION.md](CONFIGURATION.md);
build instructions in [BUILD.md](BUILD.md).

## 1. What dpd is (and is not)

- `dpd` is a **passive sniffer**: it does **not listen on any port**. It opens a
  live capture on one interface with the BPF filter `port 53`, reconstructs DNS
  queries/responses from UDP and TCP, and writes DNSAuth log files.
- It needs `CAP_NET_RAW` (open capture + filter) and `CAP_NET_ADMIN` for
  promiscuous mode. It never binds `:53`, so it can run next to DNSAuth.
- It writes `SZC_<FQDN-host>_<UTC-start-of-bucket>.dmp[.gz]` files into the
  data directory. DNSAuth watches that directory (or a shipper copies files).
- There is no HTTP/metrics endpoint. Health = process alive, files advancing
  each bucket, trailer counts, journald logs.

## 2. Prerequisites

| Item | Requirement |
|---|---|
| OS | Linux, systemd as PID 1 |
| Privileges | `CAP_NET_RAW`; add `CAP_NET_ADMIN` if `promiscuous: true` |
| Filesystem | `directory.temp` and `directory.data` on the **same** filesystem (avoid tmpfs temp dirs) |
| Time | Host clock NTP-synced; filenames are UTC regardless of `TZ` |
| Hostname | Resolve to an FQDN (`hostname -f`); override with `distiller.hostname` if needed. For DNSAuth ingest the filename must match the upstream parser's expectation `mon-<NN>.<pop>.<domain>.net`: DNSAuth takes the pop from after `mon-` and the timestamp from after the last `net_` in the full path, and silently skips files whose timestamp does not parse |
| Downstream | DNSAuth watch/ingest directory for `*.dmp.gz`, or a shipper |

## 3. Install

```bash
# 1. Binary (built per docs/BUILD.md)
sudo install -o root -g root -m 0755 rust/target/release/dpd /usr/local/bin/dpd
/usr/local/bin/dpd --version        # dpd <version> (<commit>) [rust]

# 2. Service account and directories (temp and data MUST share a filesystem)
sudo useradd --system --home /var/lib/dpd --shell /usr/sbin/nologin dpd
sudo install -d -m 0750 -o dpd -g dpd /var/lib/dpd /var/lib/dpd/tmp /var/lib/dpd/data

# 3. Configuration
sudo install -d -m 0755 /etc/dpd
sudo install -m 0644 deploy/dpd.example.yaml /etc/dpd/dpd.yaml
sudoedit /etc/dpd/dpd.yaml          # set intf, hostname, directories

# 4. Validate, then install the unit and documentation
sudo -u dpd /usr/local/bin/dpd --config /etc/dpd/dpd.yaml --check-config
sudo install -d -m 0755 /usr/local/share/doc/dpd
sudo install -m 0644 docs/BUILD.md docs/CONFIGURATION.md docs/DEPLOYMENT.md /usr/local/share/doc/dpd/
sudo install -m 0644 deploy/dpd.service /etc/systemd/system/dpd.service

# 5. Enable and start
sudo systemctl daemon-reload
sudo systemctl enable --now dpd
```

Point DNSAuth's watch directory at `distiller.directory.data`
(`/var/lib/dpd/data` by default).

Verify:

```bash
systemctl status dpd
journalctl -u dpd -n 50 --no-pager
sudo ls -lt /var/lib/dpd/data | head        # new .dmp.gz per traffic bucket
zcat /var/lib/dpd/data/<newest>.dmp.gz | head -20
```

Idle buckets produce no file; the next DNS event opens a fresh file lazily.

## 4. Output files and rotation

One file per bucket (`distiller.rotation`, 60s in production), named from the
**start** of the bucket in UTC:

```
# DNSSimpleCollector
# Version: 1.0
# Host: <host>
# Start: <YYYY-MM-DD.HH-mm>
Q <querier> <server> <proto> <opcode> <qtype> <qname> <size>
R <querier> <server> <proto> <opcode> <qtype> <qname> <size> <rcode>
# End: <YYYY-MM-DD.HH-mm>
# Queue avg: <avg>, max: <max>
# Memory usage <used>M of <total>M max(<max>)M
# Packets: <good> good, <bad> bad
```

- LF endings, single spaces; `<qname>` is the lowercased name with trailing
  dot (`www.example.com.`, root = `.`).
- In `R` lines the second column is the querier (source/destination swapped);
  `<size>` is the DNS message size excluding the TCP length prefix.
- Files are written to `<temp>/SZC_<host>_<bucket>.tmp`, then finalized in
  order: trailer → flush → fsync → gzip finish/fsync → close → rename into the
  data directory. On cross-device rename (`EXDEV`) the file is copied into the
  data directory, fsynced, renamed there, and the temp copy unlinked.
- Name collisions get a `.1`, `.2`, … suffix instead of overwriting.
- On SIGTERM the open file is drained and finalized; no `.tmp` remains after
  a clean exit.

## 5. Upgrade

```bash
sudo install -o root -g root -m 0755 <new-dpd> /usr/local/bin/dpd
sudo systemctl restart dpd
systemctl status dpd && journalctl -u dpd -n 50 --no-pager
/usr/local/bin/dpd --version
```

Change the config and restart the same way (`--check-config` first for
config-only changes).

## 6. Rollback

```bash
sudo systemctl disable --now dpd
sudo install -o root -g root -m 0755 <previous-dpd> /usr/local/bin/dpd
# restore the previous /etc/dpd/dpd.yaml if it changed
sudo systemctl enable --now dpd
```

To stop distillation entirely, leave the service disabled; the data directory
keeps already-finalized files for DNSAuth to ingest.

## 7. Service hardening notes

`deploy/dpd.service` runs as user `dpd` with ambient
`CAP_NET_RAW CAP_NET_ADMIN`, `NoNewPrivileges`, `ProtectSystem=strict`,
`ProtectHome`, `PrivateTmp`, and `ReadWritePaths=/var/lib/dpd` only. Keep
`directory.temp` and `directory.data` under `/var/lib/dpd` (same filesystem);
moving them elsewhere requires adjusting `ReadWritePaths` in the unit.
`TimeoutStopSec=15s` comfortably covers `distiller.shutdownDrain` (default 2s).

## 8. Troubleshooting

| Symptom | Likely cause / fix |
|---|---|
| Service fails at startup | `journalctl -u dpd`; run `--check-config` as user `dpd` to surface the exact validation error |
| `permission denied` opening capture | Missing caps: check `systemctl show dpd -p AmbientCapabilities`; the unit must be the installed one |
| No new files | No DNS traffic on the interface (idle buckets make no file), wrong `intf`, or BPF-visible traffic absent — try a query with `dig @<server> example.test A` on the capture host path |
| Files advance but DNSAuth skips them | Hostname/filename does not match the `mon-<NN>.<pop>.<domain>.net` expectation, or watch-dir differs from `directory.data` (§2) |
| Every rotation is slow | temp/data on different devices (EXDEV copy fallback); move both under one filesystem (§2, §7) |
| Queue drops in logs | Capture burst exceeds `queue.maxSize`/`maxBytes`; raise them or reduce `tcp` flow budgets; fix the downstream disk speed first |
| `.tmp` file remains | Previous run was killed (SIGKILL/power loss); safe to delete — only finalized `.dmp[.gz]` files are ingested |
