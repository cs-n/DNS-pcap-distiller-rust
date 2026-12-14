# Build Guide — Rust `dpd`

## 1. Prerequisites

- Rust / Cargo 1.85.1 (`rustc`, `cargo`, `rustfmt`, `rust-clippy`),
  `build-essential`, `libpcap-dev`, `pkg-config`, `git`
- `rust/Cargo.lock` is committed; always build with `--locked` so the
  MSRV-1.85-compatible dependency set is used.

Expected versions: Rust/Cargo 1.85.1, libpcap 1.10.5 (`libpcap-dev`)

## 2. Build and test

```bash
cd rust
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
cargo build --locked --release
```

Build artifacts are git-ignored (`rust/target/`).

## 3. Version output

The version comes from the crate version (`env!("CARGO_PKG_VERSION")`);
the commit is stamped at compile time via `DPD_COMMIT` and can be
overridden at runtime with `DPD_BUILD`:

`dpd <version> (<commit>) [rust]`
Un-stamped builds print `dev`/`unknown` for the version/commit fields.

## 4. Install

```bash
sudo install -o root -g root -m 0755 rust/target/release/dpd /usr/local/bin/dpd
/usr/local/bin/dpd --version
```

Then follow [docs/DEPLOYMENT.md](DEPLOYMENT.md) to install the config and
systemd unit.
