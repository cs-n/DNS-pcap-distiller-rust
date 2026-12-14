# AGENTS.md

Instructions for AI agents and human contributors working in this repository.

## What this repository is

`dpd` (DNS-pcap-distiller): a passive sniffer that captures DNS traffic on an
interface and writes log files in the
[DNSAuth](https://github.com/Packet-Clearing-House/DNSAuth#logs) format.

This branch (`rust`) is the Rust production implementation. The sibling
`go` branch carries the Go implementation; the original Java
implementation lives on `cs-porting` and is not part of this branch — do not
reintroduce it here.

## Non-negotiable rules

1. **The DNSAuth output format is a contract.** `Q`/`R` field order, spacing,
   lowercased trailing-dot qnames, and the header/trailer comment strings must
   not change without a DNSAuth compatibility review. See the output format in
   `docs/DEPLOYMENT.md` §4.
2. **Filenames are UTC, start-of-bucket, FQDN host**:
   `SZC_<host>_<YYYY-MM-DD.HH-mm>.dmp[.gz]`. Production granularity is one
   minute; the seconds granularity is for diagnostics only.
3. **Runtime dirs must be on the same filesystem.** `directory.temp` and
   `directory.data` both live under `/var/lib/dpd` in production; never pair a
   tmpfs temp dir with an on-disk data dir.
4. **No silent data loss.** Every write, flush, fsync, rename, and gzip close
   must be error-checked and propagated.
5. **Every behavior change needs a test** in the implementation's own test
   suite (`go test ./...` / `cargo test --locked`). Do not weaken or delete
   checks (`go vet` / `gofmt`, clippy `-D warnings`, `cargo fmt --check`) to
   make a build pass.
6. **No secrets or build artifacts in git.**
7. **Never pull from or push to a git remote without explicit approval.**
   Local commits are encouraged at milestone boundaries.

## Repository layout

```
AGENTS.md               # this file
README.md               # overview and quick start
LICENSE                 # MIT
rust/                  # Rust implementation (binary dpd)
deploy/
  dpd.service           # production systemd unit (hardened, ambient capture caps)
  dpd.example.yaml      # production example config
docs/
  BUILD.md              # build prerequisites and commands
  CONFIGURATION.md      # config keys, defaults, CLI flags
  DEPLOYMENT.md         # install, operations, output format, rollback
```

## Conventions

- **Rust**: crate under `rust/`, package/bin `dpd`, `anyhow`, `tracing`,
  `clippy -D warnings`. `rust/Cargo.lock` is
  committed and builds always use `--locked` (MSRV 1.85 pinning).
- **Config**: camelCase keys (`queue.maxSize`); CLI flags override env
  (`DPD_*`) override YAML. See `docs/CONFIGURATION.md`.
- **Commits**: small, conventional (`feat: ...`, `fix: ...`, `docs: ...`).
- **Docs**: update the relevant `docs/` file in the same change as the behavior.
