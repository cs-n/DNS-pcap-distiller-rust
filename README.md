# DNS-pcap-distiller (`dpd`)

`dpd` is a passive DNS traffic distiller: it captures DNS queries and responses
on a network interface and writes them as log files in the
[DNSAuth](https://github.com/Packet-Clearing-House/DNSAuth#logs) log format,
one file per rotation bucket (one minute in production), optionally gzipped.

This branch contains the Rust implementation. The Rust/Go sibling implementation
lives on the `go` branch; the original Java implementation is preserved on
the `cs-porting` branch and is not part of this branch.

## Features

- Live capture on one interface (BPF `port 53`), UDP and TCP payloads,
  TCP stream reassembly (`tcp.reassemble`, configurable flow limits)
- Bounded in-memory queue with drop accounting — never blocks the capture path
- Per-bucket rotation with header/trailer, fsync-checked writes, atomic
  temp-to-data rename (with cross-device copy fallback), collision suffixes
  instead of overwriting
- DNSAuth-compatible output (see [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) §4):
  `SZC_<FQDN host>_<UTC bucket start>.dmp[.gz]`
- Graceful shutdown: SIGTERM drains the queue and finalizes the open file
- Offline mode: `--read <pcap>` processes a capture file and exits at EOF
- Hardened systemd unit (`deploy/dpd.service`): dedicated `dpd` user,
  ambient `CAP_NET_RAW`/`CAP_NET_ADMIN`, read-only system, writable data dir only

`dpd` does **not listen on any port**. Status is reported via journald logs and
the file trailers.

## Quick start

```bash
# build (see docs/BUILD.md for prerequisites)
cd rust && cargo build --locked --release

# install and run (see docs/DEPLOYMENT.md for the full runbook)
sudo install -m 0755 rust/target/release/dpd /usr/local/bin/dpd
sudo install -d -m 0755 /etc/dpd
sudo install -m 0644 deploy/dpd.example.yaml /etc/dpd/dpd.yaml   # then edit it
sudo -u dpd /usr/local/bin/dpd --config /etc/dpd/dpd.yaml --check-config
sudo install -m 0644 deploy/dpd.service /etc/systemd/system/dpd.service
sudo systemctl daemon-reload && sudo systemctl enable --now dpd
```

Then point DNSAuth's watch directory (or your shipper) at the configured
`distiller.directory.data` directory.

## Configuration

YAML config (`/etc/dpd/dpd.yaml` in production) with camelCase keys.
Precedence: **CLI flags > `DPD_*` environment variables > YAML > defaults**.
Full key and flag reference: [docs/CONFIGURATION.md](docs/CONFIGURATION.md).
Production example: [`deploy/dpd.example.yaml`](deploy/dpd.example.yaml).

## Documentation

| Document | Contents |
|---|---|
| [docs/BUILD.md](docs/BUILD.md) | Build prerequisites, commands, artifacts |
| [docs/CONFIGURATION.md](docs/CONFIGURATION.md) | Config keys, defaults, CLI flags, startup validation |
| [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) | Install, systemd operations, output format, upgrade/rollback, troubleshooting |

## License

MIT — see [LICENSE](LICENSE).
