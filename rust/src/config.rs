//! Configuration surface for the Rust implementation.
//!
//! YAML, `DPD_*` environment variables, and CLI flags share the same schema as
//! the Go implementation. Precedence is flag > env > YAML > defaults. See
//! `docs/CONFIGURATION.md`.

use std::fs;
use std::io;
use std::path::Path;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Config {
    pub distiller: Distiller,
    pub logging: Logging,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", default)]
pub struct Distiller {
    pub intf: String,
    pub snaplen: i32,
    pub promiscuous: bool,
    pub hostname: String,
    pub legacy_short_host: bool,
    pub utc: bool,
    pub tz: String,
    pub gzip: bool,
    pub rotation: String,
    pub shutdown_drain: String,
    pub filename: Filename,
    pub directory: Directory,
    pub queue: Queue,
    pub tcp: Tcp,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Filename {
    pub granularity: String, // minute | second
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Directory {
    pub temp: String,
    pub data: String,
    pub create: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", default)]
pub struct Queue {
    pub max_size: usize,
    pub max_bytes: u64,
    pub stats_interval: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", default)]
pub struct Tcp {
    pub reassemble: bool,
    pub max_flows: usize,
    pub max_bytes_per_flow: usize,
    pub max_pending_per_flow: usize,
    pub idle_timeout: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Logging {
    pub level: String,
    pub format: String,
}

impl Default for Distiller {
    fn default() -> Self {
        Self {
            intf: "eth0".into(),
            snaplen: 65535,
            promiscuous: true,
            hostname: String::new(),
            legacy_short_host: false,
            utc: true,
            tz: "UTC".into(),
            gzip: true,
            rotation: "60s".into(),
            shutdown_drain: "2s".into(),
            filename: Filename::default(),
            directory: Directory::default(),
            queue: Queue::default(),
            tcp: Tcp::default(),
        }
    }
}

impl Default for Filename {
    fn default() -> Self {
        Self {
            granularity: "minute".into(),
        }
    }
}

impl Default for Directory {
    fn default() -> Self {
        Self {
            temp: "/var/lib/dpd/tmp".into(),
            data: "/var/lib/dpd/data".into(),
            create: false,
        }
    }
}

impl Default for Queue {
    fn default() -> Self {
        Self {
            max_size: 20_000,
            max_bytes: 128 << 20,
            stats_interval: "1s".into(),
        }
    }
}

impl Default for Tcp {
    fn default() -> Self {
        Self {
            reassemble: true,
            max_flows: 4096,
            max_bytes_per_flow: 128 << 10,
            max_pending_per_flow: 64 << 10,
            idle_timeout: "60s".into(),
        }
    }
}

impl Default for Logging {
    fn default() -> Self {
        Self {
            level: "info".into(),
            format: "text".into(),
        }
    }
}

impl Config {
    /// Read a YAML file over the defaults, then apply `DPD_*` overrides.
    pub fn load(path: &Path) -> Result<(Config, Vec<String>)> {
        let data = fs::read(path).with_context(|| format!("read {}", path.display()))?;
        let mut cfg: Config =
            serde_yaml::from_slice(&data).with_context(|| format!("parse {}", path.display()))?;
        let warnings = unknown_keys(&data);
        cfg.apply_env()?;
        Ok((cfg, warnings))
    }

    /// Defaults plus `DPD_*` overrides (used when `--read` has no config file).
    pub fn defaults_with_env() -> Result<Config> {
        let mut cfg = Config::default();
        cfg.apply_env()?;
        Ok(cfg)
    }

    /// Apply CLI overrides; `None` means the flag was not set.
    pub fn apply_overrides(&mut self, o: Overrides) {
        let d = &mut self.distiller;
        if let Some(v) = o.intf {
            d.intf = v;
        }
        if let Some(v) = o.hostname {
            d.hostname = v;
        }
        if let Some(v) = o.legacy_short_host {
            d.legacy_short_host = v;
        }
        if let Some(v) = o.utc {
            d.utc = v;
        }
        if let Some(v) = o.tz {
            d.tz = v;
        }
        if let Some(v) = o.gzip {
            d.gzip = v;
        }
        if let Some(v) = o.rotation {
            d.rotation = v;
        }
        if let Some(v) = o.granularity {
            d.filename.granularity = v;
        }
        if let Some(v) = o.out_dir {
            d.directory.temp = v.clone();
            d.directory.data = v;
            d.directory.create = true;
        }
        if let Some(v) = o.temp {
            d.directory.temp = v;
        }
        if let Some(v) = o.data {
            d.directory.data = v;
        }
        if let Some(v) = o.create {
            d.directory.create = v;
        }
        if let Some(v) = o.tcp_reassemble {
            d.tcp.reassemble = v;
        }
        if let Some(v) = o.log_level {
            self.logging.level = v;
        }
    }

    /// Apply `DPD_*` environment variables. Invalid values are hard errors.
    pub fn apply_env(&mut self) -> Result<()> {
        let d = &mut self.distiller;
        env_string("DPD_INTF", &mut d.intf);
        env_i32("DPD_SNAPLEN", &mut d.snaplen)?;
        env_bool("DPD_PROMISCUOUS", &mut d.promiscuous)?;
        env_string("DPD_HOSTNAME", &mut d.hostname);
        env_bool("DPD_LEGACY_SHORT_HOST", &mut d.legacy_short_host)?;
        env_bool("DPD_UTC", &mut d.utc)?;
        env_string("DPD_TZ", &mut d.tz);
        env_bool("DPD_GZIP", &mut d.gzip)?;
        env_string("DPD_ROTATION", &mut d.rotation);
        env_string("DPD_SHUTDOWN_DRAIN", &mut d.shutdown_drain);
        env_string("DPD_FILENAME_GRANULARITY", &mut d.filename.granularity);
        env_string("DPD_TEMP_DIR", &mut d.directory.temp);
        env_string("DPD_DATA_DIR", &mut d.directory.data);
        env_bool("DPD_DIR_CREATE", &mut d.directory.create)?;
        env_usize("DPD_QUEUE_MAX_SIZE", &mut d.queue.max_size)?;
        env_u64("DPD_QUEUE_MAX_BYTES", &mut d.queue.max_bytes)?;
        env_string("DPD_QUEUE_STATS_INTERVAL", &mut d.queue.stats_interval);
        env_bool("DPD_TCP_REASSEMBLE", &mut d.tcp.reassemble)?;
        env_usize("DPD_TCP_MAX_FLOWS", &mut d.tcp.max_flows)?;
        env_usize("DPD_TCP_MAX_BYTES_PER_FLOW", &mut d.tcp.max_bytes_per_flow)?;
        env_usize(
            "DPD_TCP_MAX_PENDING_PER_FLOW",
            &mut d.tcp.max_pending_per_flow,
        )?;
        env_string("DPD_TCP_IDLE_TIMEOUT", &mut d.tcp.idle_timeout);
        env_string("DPD_LOG_LEVEL", &mut self.logging.level);
        env_string("DPD_LOG_FORMAT", &mut self.logging.format);
        Ok(())
    }

    pub fn validate(&self, opt: &ValidateOptions) -> Result<Vec<String>> {
        let d = &self.distiller;
        if d.snaplen <= 0 {
            bail!("distiller.snaplen must be > 0");
        }
        if d.rotation_duration()?.is_zero() {
            bail!("distiller.rotation must be > 0");
        }
        let _ = d.shutdown_drain_duration()?;
        match d.filename.granularity.as_str() {
            "minute" | "second" => {}
            other => bail!(
                "distiller.filename.granularity must be \"minute\" or \"second\", got {other:?}"
            ),
        }
        if d.queue.max_size == 0 {
            bail!("distiller.queue.maxSize must be > 0");
        }
        if d.queue.max_bytes == 0 {
            bail!("distiller.queue.maxBytes must be > 0");
        }
        if d.queue.stats_interval_duration()?.is_zero() {
            bail!("distiller.queue.statsInterval must be > 0");
        }
        if d.tcp.max_flows == 0 {
            bail!("distiller.tcp.maxFlows must be > 0");
        }
        if d.tcp.max_bytes_per_flow == 0 {
            bail!("distiller.tcp.maxBytesPerFlow must be > 0");
        }
        if d.tcp.max_pending_per_flow == 0 {
            bail!("distiller.tcp.maxPendingPerFlow must be > 0");
        }
        if d.tcp.idle_timeout_duration()?.is_zero() {
            bail!("distiller.tcp.idleTimeout must be > 0");
        }
        if d.hostname.contains('/') || d.hostname.contains('\0') {
            bail!("distiller.hostname must not contain '/' or NUL");
        }
        match self.logging.level.to_ascii_lowercase().as_str() {
            "debug" | "info" | "warn" | "warning" | "error" => {}
            other => bail!("logging.level must be debug, info, warn, or error, got {other:?}"),
        }
        match self.logging.format.to_ascii_lowercase().as_str() {
            "text" | "json" => {}
            other => bail!("logging.format must be text or json, got {other:?}"),
        }
        let _ = self.location()?;

        if let Some(path) = &opt.read_path {
            let p = Path::new(path);
            let md = fs::metadata(p).with_context(|| format!("read {}", p.display()))?;
            if md.is_dir() {
                bail!("read {}: is a directory", p.display());
            }
        }

        if opt.live {
            if d.intf.is_empty() {
                bail!("distiller.intf is required for live capture");
            }
            if d.intf != "any" && !interface_exists(&d.intf) {
                bail!("distiller.intf {:?}: no such network interface", d.intf);
            }
        }

        let mut warnings = Vec::new();
        if opt.need_output {
            if d.directory.temp.is_empty() {
                bail!("distiller.directory.temp is required");
            }
            if d.directory.data.is_empty() {
                bail!("distiller.directory.data is required");
            }
            for dir in [&d.directory.temp, &d.directory.data] {
                if d.directory.create {
                    fs::create_dir_all(dir).with_context(|| format!("create {dir}"))?;
                }
                check_writable_dir(dir)?;
            }
            if different_device(&d.directory.temp, &d.directory.data)? {
                warnings.push(
                    "distiller.directory.temp and data are on different filesystems; \
                     finalize will use the EXDEV copy fallback"
                        .to_string(),
                );
            }
        }
        Ok(warnings)
    }

    /// Resolve the configured host, falling back to the OS hostname.
    pub fn hostname(&self) -> Result<String> {
        let mut h = self.distiller.hostname.trim().to_string();
        if h.is_empty() {
            h = os_hostname()?;
        }
        if h.is_empty() {
            h = "localhost".into();
        }
        if self.distiller.legacy_short_host {
            if let Some(i) = h.find('.') {
                if i > 0 {
                    h.truncate(i);
                }
            }
        }
        if h.contains('/') || h.contains('\0') {
            bail!("hostname {h:?} contains an unsafe character");
        }
        Ok(h)
    }

    /// Resolve the filename timezone.
    pub fn location(&self) -> Result<Location> {
        if self.distiller.utc {
            return Ok(Location::Utc);
        }
        let tz = self.distiller.tz.trim();
        if tz.is_empty() || tz.eq_ignore_ascii_case("local") {
            return Ok(Location::Local);
        }
        if tz.eq_ignore_ascii_case("utc") {
            return Ok(Location::Utc);
        }
        let parsed: chrono_tz::Tz = tz
            .parse()
            .map_err(|_| anyhow::anyhow!("invalid distiller.tz {tz:?}"))?;
        Ok(Location::Named(parsed))
    }
}

impl Distiller {
    pub fn rotation_duration(&self) -> Result<Duration> {
        parse_duration(&self.rotation)
            .with_context(|| format!("distiller.rotation {:?}", self.rotation))
    }

    pub fn shutdown_drain_duration(&self) -> Result<Duration> {
        parse_duration(&self.shutdown_drain)
            .with_context(|| format!("distiller.shutdownDrain {:?}", self.shutdown_drain))
    }
}

impl Queue {
    pub fn stats_interval_duration(&self) -> Result<Duration> {
        parse_duration(&self.stats_interval)
            .with_context(|| format!("distiller.queue.statsInterval {:?}", self.stats_interval))
    }
}

impl Tcp {
    pub fn idle_timeout_duration(&self) -> Result<Duration> {
        parse_duration(&self.idle_timeout)
            .with_context(|| format!("distiller.tcp.idleTimeout {:?}", self.idle_timeout))
    }
}

/// `Opt.utc` is false and `tz` empty: local time; otherwise a named zone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Location {
    Utc,
    Local,
    Named(chrono_tz::Tz),
}

/// CLI overrides; `None` means "not set".
#[derive(Debug, Default, Clone)]
pub struct Overrides {
    pub intf: Option<String>,
    pub hostname: Option<String>,
    pub legacy_short_host: Option<bool>,
    pub utc: Option<bool>,
    pub tz: Option<String>,
    pub gzip: Option<bool>,
    pub rotation: Option<String>,
    pub granularity: Option<String>,
    pub out_dir: Option<String>,
    pub temp: Option<String>,
    pub data: Option<String>,
    pub create: Option<bool>,
    pub tcp_reassemble: Option<bool>,
    pub log_level: Option<String>,
}

#[derive(Debug, Default)]
pub struct ValidateOptions {
    pub need_output: bool,
    pub live: bool,
    pub read_path: Option<String>,
}

/// Parse the Go-style duration strings used in the config (`60s`, `1m30s`,
/// `1.5s`, `250ms`). A bare `0` is accepted; every other value needs a unit.
pub fn parse_duration(s: &str) -> Result<Duration> {
    let s = s.trim();
    if s.is_empty() {
        bail!("empty duration");
    }
    let (sign, mut rest) = match s.as_bytes()[0] {
        b'-' => (-1i128, &s[1..]),
        b'+' => (1, &s[1..]),
        _ => (1, s),
    };
    if rest == "0" {
        return Ok(Duration::ZERO);
    }
    let mut total: i128 = 0;
    let mut seen = false;
    while !rest.is_empty() {
        let num_end = rest
            .find(|c: char| !(c.is_ascii_digit() || c == '.'))
            .unwrap_or(rest.len());
        if num_end == 0 {
            bail!("invalid duration {s:?}");
        }
        let value: f64 = rest[..num_end]
            .parse()
            .with_context(|| format!("invalid duration {s:?}"))?;
        let unit_end = rest[num_end..]
            .find(|c: char| c.is_ascii_digit() || c == '.')
            .map(|i| num_end + i)
            .unwrap_or(rest.len());
        let unit = &rest[num_end..unit_end];
        let factor: f64 = match unit {
            "ns" => 1.0,
            "us" | "µs" => 1_000.0,
            "ms" => 1_000_000.0,
            "s" => 1_000_000_000.0,
            "m" => 60.0 * 1_000_000_000.0,
            "h" => 3_600.0 * 1_000_000_000.0,
            "" => bail!("missing unit in duration {s:?}"),
            _ => bail!("unknown unit {unit:?} in duration {s:?}"),
        };
        total += (value * factor).round() as i128;
        seen = true;
        rest = &rest[unit_end..];
    }
    if !seen {
        bail!("invalid duration {s:?}");
    }
    let nanos = sign * total;
    if nanos < 0 {
        bail!("negative duration {s:?}");
    }
    Ok(Duration::from_nanos(nanos as u64))
}

fn env_string(name: &str, dst: &mut String) {
    if let Ok(v) = std::env::var(name) {
        *dst = v;
    }
}

fn env_bool(name: &str, dst: &mut bool) -> Result<()> {
    if let Ok(v) = std::env::var(name) {
        *dst = v
            .parse()
            .with_context(|| format!("{name}={v:?}: must be true or false"))?;
    }
    Ok(())
}

fn env_i32(name: &str, dst: &mut i32) -> Result<()> {
    if let Ok(v) = std::env::var(name) {
        *dst = v
            .parse()
            .with_context(|| format!("{name}={v:?}: must be an integer"))?;
    }
    Ok(())
}

fn env_usize(name: &str, dst: &mut usize) -> Result<()> {
    if let Ok(v) = std::env::var(name) {
        *dst = v
            .parse()
            .with_context(|| format!("{name}={v:?}: must be an integer"))?;
    }
    Ok(())
}

fn env_u64(name: &str, dst: &mut u64) -> Result<()> {
    if let Ok(v) = std::env::var(name) {
        *dst = v
            .parse()
            .with_context(|| format!("{name}={v:?}: must be an integer"))?;
    }
    Ok(())
}

fn interface_exists(name: &str) -> bool {
    let Ok(cname) = std::ffi::CString::new(name) else {
        return false;
    };
    unsafe { libc::if_nametoindex(cname.as_ptr()) != 0 }
}

fn os_hostname() -> Result<String> {
    let mut buf = [0u8; 256];
    let rc = unsafe { libc::gethostname(buf.as_mut_ptr() as *mut libc::c_char, buf.len()) };
    if rc != 0 {
        return Err(io::Error::last_os_error()).context("hostname");
    }
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    Ok(String::from_utf8_lossy(&buf[..end]).into_owned())
}

fn check_writable_dir(dir: &str) -> Result<()> {
    let md = fs::metadata(dir).with_context(|| format!("directory {dir}"))?;
    if !md.is_dir() {
        bail!("directory {dir}: not a directory");
    }
    let probe = Path::new(dir).join(format!(".dpd-write-check-{}", std::process::id()));
    fs::write(&probe, b"").with_context(|| format!("directory {dir}: not writable"))?;
    let _ = fs::remove_file(&probe);
    Ok(())
}

fn different_device(a: &str, b: &str) -> Result<bool> {
    use std::os::unix::fs::MetadataExt;
    let ma = fs::metadata(a)?;
    let mb = fs::metadata(b)?;
    Ok(ma.dev() != mb.dev())
}

/// Walk the YAML mapping and report dotted paths for keys outside the schema.
fn unknown_keys(data: &[u8]) -> Vec<String> {
    let Ok(value) = serde_yaml::from_slice::<serde_yaml::Value>(data) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    walk_value(&value, "", &schema(), &mut out);
    out
}

#[derive(Clone, Copy)]
enum Schema {
    Section(&'static [(&'static str, Schema)]),
    Leaf,
}

fn schema() -> Schema {
    Schema::Section(&[
        (
            "distiller",
            Schema::Section(&[
                ("intf", Schema::Leaf),
                ("snaplen", Schema::Leaf),
                ("promiscuous", Schema::Leaf),
                ("hostname", Schema::Leaf),
                ("legacyShortHost", Schema::Leaf),
                ("utc", Schema::Leaf),
                ("tz", Schema::Leaf),
                ("gzip", Schema::Leaf),
                ("rotation", Schema::Leaf),
                ("shutdownDrain", Schema::Leaf),
                (
                    "filename",
                    Schema::Section(&[("granularity", Schema::Leaf)]),
                ),
                (
                    "directory",
                    Schema::Section(&[
                        ("temp", Schema::Leaf),
                        ("data", Schema::Leaf),
                        ("create", Schema::Leaf),
                    ]),
                ),
                (
                    "queue",
                    Schema::Section(&[
                        ("maxSize", Schema::Leaf),
                        ("maxBytes", Schema::Leaf),
                        ("statsInterval", Schema::Leaf),
                    ]),
                ),
                (
                    "tcp",
                    Schema::Section(&[
                        ("reassemble", Schema::Leaf),
                        ("maxFlows", Schema::Leaf),
                        ("maxBytesPerFlow", Schema::Leaf),
                        ("maxPendingPerFlow", Schema::Leaf),
                        ("idleTimeout", Schema::Leaf),
                    ]),
                ),
            ]),
        ),
        (
            "logging",
            Schema::Section(&[("level", Schema::Leaf), ("format", Schema::Leaf)]),
        ),
    ])
}

fn walk_value(value: &serde_yaml::Value, prefix: &str, schema: &Schema, out: &mut Vec<String>) {
    let Schema::Section(fields) = schema else {
        return;
    };
    let serde_yaml::Value::Mapping(map) = value else {
        return;
    };
    for (k, v) in map {
        let Some(key) = k.as_str() else {
            continue;
        };
        let path = if prefix.is_empty() {
            key.to_string()
        } else {
            format!("{prefix}.{key}")
        };
        match fields.iter().find(|(name, _)| *name == key) {
            Some((_, Schema::Section(_))) => {
                let child = fields
                    .iter()
                    .find(|(name, _)| *name == key)
                    .map(|(_, s)| *s)
                    .unwrap();
                walk_value(v, &path, &child, out);
            }
            Some(_) => {}
            None => out.push(path),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn set_env(vars: &[(&str, &str)]) {
        for (k, v) in vars {
            std::env::set_var(k, v);
        }
    }

    fn clear_env() {
        for (k, _) in DPD_VARS {
            std::env::remove_var(k);
        }
    }

    const DPD_VARS: &[(&str, &str)] = &[
        ("DPD_INTF", ""),
        ("DPD_SNAPLEN", ""),
        ("DPD_PROMISCUOUS", ""),
        ("DPD_HOSTNAME", ""),
        ("DPD_LEGACY_SHORT_HOST", ""),
        ("DPD_UTC", ""),
        ("DPD_TZ", ""),
        ("DPD_GZIP", ""),
        ("DPD_ROTATION", ""),
        ("DPD_SHUTDOWN_DRAIN", ""),
        ("DPD_FILENAME_GRANULARITY", ""),
        ("DPD_TEMP_DIR", ""),
        ("DPD_DATA_DIR", ""),
        ("DPD_DIR_CREATE", ""),
        ("DPD_QUEUE_MAX_SIZE", ""),
        ("DPD_QUEUE_MAX_BYTES", ""),
        ("DPD_QUEUE_STATS_INTERVAL", ""),
        ("DPD_TCP_REASSEMBLE", ""),
        ("DPD_TCP_MAX_FLOWS", ""),
        ("DPD_TCP_MAX_BYTES_PER_FLOW", ""),
        ("DPD_TCP_MAX_PENDING_PER_FLOW", ""),
        ("DPD_TCP_IDLE_TIMEOUT", ""),
        ("DPD_LOG_LEVEL", ""),
        ("DPD_LOG_FORMAT", ""),
    ];

    #[test]
    fn defaults_match_spec() {
        let c = Config::default();
        assert_eq!(c.distiller.rotation, "60s");
        assert_eq!(c.distiller.filename.granularity, "minute");
        assert_eq!(c.distiller.queue.max_size, 20_000);
        assert_eq!(c.distiller.queue.max_bytes, 128 << 20);
        assert!(c.distiller.tcp.reassemble);
        assert!(c.distiller.utc);
        assert_eq!(c.distiller.tz, "UTC");
        assert!(c.distiller.gzip);
    }

    #[test]
    fn deserializes_camel_case_keys() {
        let yaml = r#"
distiller:
  legacyShortHost: true
  filename:
    granularity: second
  queue:
    maxSize: 10
    maxBytes: 2048
    statsInterval: 2s
  tcp:
    reassemble: false
    maxFlows: 7
    maxBytesPerFlow: 1024
    maxPendingPerFlow: 512
    idleTimeout: 30s
"#;
        let c: Config = serde_yaml::from_str(yaml).unwrap();
        assert!(c.distiller.legacy_short_host);
        assert_eq!(c.distiller.filename.granularity, "second");
        assert_eq!(c.distiller.queue.max_size, 10);
        assert_eq!(c.distiller.queue.max_bytes, 2048);
        assert_eq!(c.distiller.queue.stats_interval, "2s");
        assert!(!c.distiller.tcp.reassemble);
        assert_eq!(c.distiller.tcp.max_flows, 7);
        assert_eq!(c.distiller.tcp.idle_timeout, "30s");
        // Omitted sections keep defaults.
        assert_eq!(c.distiller.intf, "eth0");
        assert_eq!(c.logging.level, "info");
    }

    #[test]
    fn duration_parser_accepts_go_syntax() {
        assert_eq!(parse_duration("60s").unwrap(), Duration::from_secs(60));
        assert_eq!(parse_duration("1m30s").unwrap(), Duration::from_secs(90));
        assert_eq!(parse_duration("250ms").unwrap(), Duration::from_millis(250));
        assert_eq!(parse_duration("1.5s").unwrap(), Duration::from_millis(1500));
        assert_eq!(parse_duration("0").unwrap(), Duration::ZERO);
        assert!(parse_duration("10").is_err());
        assert!(parse_duration("-1s").is_err());
        assert!(parse_duration("1x").is_err());
    }

    #[test]
    fn env_and_flags_precedence() {
        clear_env();
        set_env(&[
            ("DPD_INTF", "lo"),
            ("DPD_HOSTNAME", "env.example.com"),
            ("DPD_ROTATION", "2s"),
            ("DPD_QUEUE_MAX_SIZE", "77"),
        ]);
        let dir = std::env::temp_dir().join(format!("dpd-cfg-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("dpd.yaml");
        fs::write(
            &path,
            r#"
distiller:
  intf: eth9
  hostname: yaml.example.com
  rotation: 90s
  filename:
    granularity: second
logging:
  level: debug
"#,
        )
        .unwrap();
        let (mut c, warnings) = Config::load(&path).unwrap();
        assert!(warnings.is_empty(), "{warnings:?}");
        assert_eq!(c.distiller.intf, "lo");
        assert_eq!(c.distiller.hostname, "env.example.com");
        assert_eq!(c.distiller.rotation, "2s");
        assert_eq!(c.distiller.queue.max_size, 77);
        assert_eq!(c.distiller.filename.granularity, "second");
        assert_eq!(c.logging.level, "debug");
        assert_eq!(c.distiller.snaplen, 65535);

        let host = "flag.example.com".to_string();
        let rotate = "5s".to_string();
        let utc = false;
        c.apply_overrides(Overrides {
            hostname: Some(host.clone()),
            rotation: Some(rotate.clone()),
            utc: Some(utc),
            gzip: Some(false),
            ..Default::default()
        });
        assert_eq!(c.distiller.hostname, host);
        assert_eq!(c.distiller.rotation, rotate);
        assert!(!c.distiller.utc);
        assert!(!c.distiller.gzip);
        let _ = fs::remove_dir_all(&dir);
        clear_env();
    }

    #[test]
    fn unknown_keys_warn() {
        let yaml = br#"
distiller:
  intf: lo
  mystery: 1
  queue:
    maxSize: 10
    oops: true
logging:
  level: info
  extra: nope
"#;
        let got = unknown_keys(yaml);
        let got = got.join(",");
        for want in ["distiller.mystery", "distiller.queue.oops", "logging.extra"] {
            assert!(got.contains(want), "warnings {got:?} missing {want:?}");
        }
    }

    #[test]
    fn validate_rejects_bad_values() {
        type Case = (&'static str, fn(&mut Config), &'static str);
        let cases: Vec<Case> = vec![
            (
                "granularity",
                |c: &mut Config| c.distiller.filename.granularity = "hour".into(),
                "granularity",
            ),
            (
                "rotation",
                |c: &mut Config| c.distiller.rotation = "0".into(),
                "rotation",
            ),
            (
                "queue",
                |c: &mut Config| c.distiller.queue.max_size = 0,
                "maxSize",
            ),
            (
                "tcp",
                |c: &mut Config| c.distiller.tcp.max_flows = 0,
                "maxFlows",
            ),
            (
                "level",
                |c: &mut Config| c.logging.level = "verbose".into(),
                "logging.level",
            ),
            (
                "format",
                |c: &mut Config| c.logging.format = "xml".into(),
                "logging.format",
            ),
            (
                "tz",
                |c: &mut Config| {
                    c.distiller.utc = false;
                    c.distiller.tz = "Nowhere/Nope".into();
                },
                "tz",
            ),
        ];
        for (name, mutate, want) in cases {
            let mut c = Config::default();
            mutate(&mut c);
            let err = c.validate(&ValidateOptions::default()).unwrap_err();
            assert!(
                err.to_string().contains(want),
                "{name}: error {err:?} missing {want:?}"
            );
        }
    }

    #[test]
    fn validate_output_dirs() {
        let root = std::env::temp_dir().join(format!("dpd-dirs-{}", std::process::id()));
        let mut c = Config::default();
        c.distiller.directory.temp = root.join("tmp").to_string_lossy().into_owned();
        c.distiller.directory.data = root.join("data").to_string_lossy().into_owned();
        c.distiller.directory.create = true;
        let warnings = c
            .validate(&ValidateOptions {
                need_output: true,
                ..Default::default()
            })
            .unwrap();
        assert!(warnings.is_empty());
        assert!(Path::new(&c.distiller.directory.temp).is_dir());
        assert!(Path::new(&c.distiller.directory.data).is_dir());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn hostname_legacy_short() {
        let mut c = Config::default();
        c.distiller.hostname = "mon-01.lga.example.com".into();
        assert_eq!(c.hostname().unwrap(), "mon-01.lga.example.com");
        c.distiller.legacy_short_host = true;
        assert_eq!(c.hostname().unwrap(), "mon-01");
    }

    #[test]
    fn location_resolution() {
        let mut c = Config::default();
        assert_eq!(c.location().unwrap(), Location::Utc);
        c.distiller.utc = false;
        c.distiller.tz = "America/New_York".into();
        match c.location().unwrap() {
            Location::Named(tz) => assert_eq!(tz.name(), "America/New_York"),
            other => panic!("unexpected {other:?}"),
        }
        c.distiller.tz = String::new();
        assert_eq!(c.location().unwrap(), Location::Local);
    }

    #[allow(dead_code)]
    fn map_len(m: &HashMap<String, String>) -> usize {
        m.len()
    }
}
