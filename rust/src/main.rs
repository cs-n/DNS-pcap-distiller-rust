//! `dpd` — Rust implementation of the DNS pcap distiller.

mod capture;
mod config;
mod decode;
mod model;
mod output;
mod pipeline;
mod stats;

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use clap::Parser;
use tracing_subscriber::EnvFilter;

use crate::capture::{Next, Source};
use crate::config::{Config, Overrides, ValidateOptions};
use crate::decode::{Decoder, Options as DecodeOptions};
use crate::output::{
    FileOptions, FileWriter, Granularity, SharedFileWriter, StdoutWriter, TimeLocation,
};
use crate::pipeline::{BoundedQueue, Processor, QueueSink, Sink};
use crate::stats::Counters;

#[derive(Debug, Parser)]
#[command(name = "dpd", about = "DNS pcap distiller")]
struct Cli {
    /// Path to YAML config.
    #[arg(long, default_value = "/etc/dpd/dpd.yaml")]
    config: String,

    /// Read a pcap file instead of live capture.
    #[arg(long)]
    read: Option<String>,

    /// Emit only Q/R lines to stdout.
    #[arg(long)]
    stdout: bool,

    /// Stable header/trailer for tests.
    #[arg(long)]
    deterministic: bool,

    /// Override temp and data directories.
    #[arg(long)]
    out_dir: Option<String>,

    /// Override hostname used in filenames.
    #[arg(long)]
    host: Option<String>,

    /// Truncate host at first dot.
    #[arg(long)]
    legacy_short_host: bool,

    /// Use UTC timestamps in filenames.
    #[arg(long)]
    utc: bool,
    /// Use local/configured timezone in filenames.
    #[arg(long = "no-utc")]
    no_utc: bool,

    /// Timezone when --no-utc is set.
    #[arg(long)]
    tz: Option<String>,

    /// Gzip finalized files.
    #[arg(long)]
    gzip: bool,
    /// Do not gzip finalized files.
    #[arg(long = "no-gzip")]
    no_gzip: bool,

    /// Rotation interval override (e.g. 60s).
    #[arg(long)]
    rotate: Option<String>,

    /// Filename granularity: minute | second (second is test-only).
    #[arg(long)]
    filename_granularity: Option<String>,

    /// Capture interface override.
    #[arg(long)]
    intf: Option<String>,

    /// Reassemble DNS over TCP.
    #[arg(long)]
    tcp_reassemble: bool,
    /// One message per segment (Java-like).
    #[arg(long = "no-tcp-reassemble")]
    no_tcp_reassemble: bool,

    /// Override logging level.
    #[arg(long)]
    log_level: Option<String>,

    /// Validate config and exit.
    #[arg(long)]
    check_config: bool,

    /// List capture interfaces and exit.
    #[arg(long)]
    list_interfaces: bool,

    /// Print version and exit.
    #[arg(long)]
    version: bool,
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => code,
        Err(err) => {
            eprintln!("dpd: {err:#}");
            ExitCode::from(1)
        }
    }
}

/// `dpd <version> (<commit>) [rust]` (docs/BUILD.md §7); `DPD_BUILD`
/// overrides compile-time version/commit when set.
fn version_string() -> String {
    match std::env::var("DPD_BUILD") {
        Ok(v) if !v.is_empty() => format!("dpd {v} [rust]"),
        _ => format!(
            "dpd {} ({}) [rust]",
            env!("CARGO_PKG_VERSION"),
            option_env!("DPD_COMMIT").unwrap_or("unknown")
        ),
    }
}

fn run() -> Result<ExitCode> {
    let cli = Cli::parse();

    if cli.version {
        println!("{}", version_string());
        return Ok(ExitCode::SUCCESS);
    }
    if cli.list_interfaces {
        return list_interfaces();
    }

    let config_path = PathBuf::from(&cli.config);
    let explicit_config = std::env::args().any(|a| a == "--config" || a.starts_with("--config="));
    let mut cfg = load_config(&config_path, explicit_config, cli.read.is_some())?;
    apply_flags(&mut cfg, &cli);

    init_logging(&cfg.logging.level, &cfg.logging.format)?;

    for warning in &cfg_warnings(&config_path, explicit_config, cli.read.is_some())? {
        tracing::warn!("{warning}");
    }

    let live = cli.read.is_none();
    let need_output = !cli.stdout;
    let warnings = cfg.validate(&ValidateOptions {
        need_output,
        live,
        read_path: cli.read.clone(),
    })?;
    for warning in warnings {
        tracing::warn!("{warning}");
    }
    if cli.check_config {
        tracing::info!("configuration ok");
        return Ok(ExitCode::SUCCESS);
    }

    let host = cfg.hostname()?;
    let location = match cfg.location()? {
        config::Location::Utc => TimeLocation::Utc,
        config::Location::Local => TimeLocation::Local,
        config::Location::Named(tz) => TimeLocation::Named(tz),
    };

    let counters = Arc::new(Counters::default());
    let decoder = Decoder::new(DecodeOptions {
        tcp_reassemble: cfg.distiller.tcp.reassemble,
        max_flows: cfg.distiller.tcp.max_flows,
        max_bytes_per_flow: cfg.distiller.tcp.max_bytes_per_flow,
        max_pending_per_flow: cfg.distiller.tcp.max_pending_per_flow,
        idle_timeout_nanos: duration_nanos(cfg.distiller.tcp.idle_timeout_duration()?),
    });

    let stop = Arc::new(AtomicBool::new(false));
    install_signals(stop.clone())?;

    tracing::info!(
        mode = if cli.read.is_some() { "read" } else { "live" },
        host = %host,
        gzip = cfg.distiller.gzip,
        rotation = %cfg.distiller.rotation,
        tcp_reassemble = cfg.distiller.tcp.reassemble,
        "starting"
    );

    let ctx = RunCtx {
        cfg,
        decoder,
        counters: counters.clone(),
        stdout_mode: cli.stdout,
        deterministic: cli.deterministic,
        host,
        location,
    };
    let code = if let Some(read_path) = &cli.read {
        run_offline(read_path, ctx)?
    } else {
        run_live(ctx, stop)?
    };

    let snap = counters.snapshot();
    tracing::info!(
        received = snap.received,
        good = snap.good,
        bad = snap.bad,
        fragments = snap.fragments,
        truncated = snap.truncated,
        late = snap.late,
        dropped = snap.dropped,
        written = snap.written,
        "stopped"
    );
    Ok(code)
}

fn load_config(path: &Path, explicit: bool, has_read: bool) -> Result<Config> {
    match Config::load(path) {
        Ok((cfg, _warnings)) => Ok(cfg),
        Err(err) => {
            if !explicit && has_read {
                if let Some(io_err) = err.downcast_ref::<std::io::Error>() {
                    if io_err.kind() == std::io::ErrorKind::NotFound {
                        return Config::defaults_with_env();
                    }
                }
                // anyhow may wrap io::Error
                if is_not_found(&err) {
                    return Config::defaults_with_env();
                }
            }
            Err(err)
        }
    }
}

fn cfg_warnings(path: &Path, explicit: bool, has_read: bool) -> Result<Vec<String>> {
    match Config::load(path) {
        Ok((_cfg, warnings)) => Ok(warnings),
        Err(err) => {
            if !explicit && has_read && is_not_found(&err) {
                return Ok(Vec::new());
            }
            Err(err)
        }
    }
}

fn is_not_found(err: &anyhow::Error) -> bool {
    for cause in err.chain() {
        if let Some(io_err) = cause.downcast_ref::<std::io::Error>() {
            if io_err.kind() == std::io::ErrorKind::NotFound {
                return true;
            }
        }
    }
    false
}

fn apply_flags(cfg: &mut Config, cli: &Cli) {
    let mut o = Overrides::default();
    if cli.intf.is_some() {
        o.intf = cli.intf.clone();
    }
    if cli.host.is_some() {
        o.hostname = cli.host.clone();
    }
    if cli.legacy_short_host {
        o.legacy_short_host = Some(true);
    }
    if cli.utc {
        o.utc = Some(true);
    }
    if cli.no_utc {
        o.utc = Some(false);
    }
    if cli.tz.is_some() {
        o.tz = cli.tz.clone();
    }
    if cli.gzip {
        o.gzip = Some(true);
    }
    if cli.no_gzip {
        o.gzip = Some(false);
    }
    if let Some(rotate) = &cli.rotate {
        o.rotation = Some(rotate.clone());
    }
    if let Some(g) = &cli.filename_granularity {
        o.granularity = Some(g.clone());
    }
    if let Some(out_dir) = &cli.out_dir {
        o.out_dir = Some(out_dir.clone());
    }
    if cli.tcp_reassemble {
        o.tcp_reassemble = Some(true);
    }
    if cli.no_tcp_reassemble {
        o.tcp_reassemble = Some(false);
    }
    if cli.log_level.is_some() {
        o.log_level = cli.log_level.clone();
    }
    cfg.apply_overrides(o);
}

fn init_logging(level: &str, format: &str) -> Result<()> {
    let filter = match level.to_ascii_lowercase().as_str() {
        "debug" => "debug",
        "info" => "info",
        "warn" | "warning" => "warn",
        "error" => "error",
        other => anyhow::bail!("invalid logging.level {other:?}"),
    };
    let env_filter = EnvFilter::try_new(filter).unwrap_or_else(|_| EnvFilter::new("info"));
    let builder = tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(env_filter);
    match format.to_ascii_lowercase().as_str() {
        "json" => builder.json().init(),
        "text" => builder.init(),
        other => anyhow::bail!("invalid logging.format {other:?}"),
    }
    Ok(())
}

fn list_interfaces() -> Result<ExitCode> {
    let ifaces = capture::list_interfaces()?;
    for iface in ifaces {
        let addrs = if iface.addresses.is_empty() {
            "-".to_string()
        } else {
            iface.addresses.join(",")
        };
        let desc = if iface.description.is_empty() {
            "-".to_string()
        } else {
            iface.description
        };
        println!("{}\t{}\t{}", iface.name, addrs, desc);
    }
    Ok(ExitCode::SUCCESS)
}

struct RunCtx {
    cfg: Config,
    decoder: Decoder,
    counters: Arc<Counters>,
    stdout_mode: bool,
    deterministic: bool,
    host: String,
    location: TimeLocation,
}

fn run_offline(path: &str, ctx: RunCtx) -> Result<ExitCode> {
    let RunCtx {
        cfg,
        mut decoder,
        counters,
        stdout_mode,
        deterministic,
        host,
        location,
    } = ctx;
    let mut source = Source::open_file(path)?;
    let mut sink: Box<dyn Sink> = if stdout_mode {
        Box::new(StdoutWriter::new(counters.clone()))
    } else {
        let writer: SharedFileWriter = Arc::new(FileWriter::new(FileOptions {
            host: host.to_string(),
            temp_dir: PathBuf::from(&cfg.distiller.directory.temp),
            data_dir: PathBuf::from(&cfg.distiller.directory.data),
            gzip: cfg.distiller.gzip,
            granularity: Granularity::parse(&cfg.distiller.filename.granularity)?,
            rotation: cfg.distiller.rotation_duration()?,
            location,
            deterministic,
            counters: counters.clone(),
        }));
        Box::new(writer)
    };

    loop {
        match source.next()? {
            Next::Packet(pkt) => {
                counters.received.fetch_add(1, Ordering::Relaxed);
                let result = decoder.decode(&pkt);
                proc_forward_result(sink.as_mut(), &counters, result)?;
            }
            Next::Eof => break,
            Next::Timeout => continue,
        }
    }
    let result = decoder.close();
    proc_forward_result(sink.as_mut(), &counters, result)?;
    sink.close()?;
    Ok(ExitCode::SUCCESS)
}

fn proc_forward_result(
    sink: &mut dyn Sink,
    counters: &Counters,
    result: decode::DecodeResult,
) -> Result<()> {
    if result.fragments > 0 {
        counters
            .fragments
            .fetch_add(result.fragments as u64, Ordering::Relaxed);
    }
    for outcome in result.outcomes {
        if outcome.good {
            counters.good.fetch_add(1, Ordering::Relaxed);
        }
        if outcome.bad {
            counters.bad.fetch_add(1, Ordering::Relaxed);
        }
        if outcome.truncated {
            counters.truncated.fetch_add(1, Ordering::Relaxed);
        }
        if outcome.is_empty() {
            continue;
        }
        sink.handle(outcome)?;
    }
    Ok(())
}

fn run_live(ctx: RunCtx, stop: Arc<AtomicBool>) -> Result<ExitCode> {
    let RunCtx {
        cfg,
        decoder,
        counters,
        stdout_mode,
        deterministic,
        host,
        location,
    } = ctx;
    let queue = Arc::new(BoundedQueue::new(
        cfg.distiller.queue.max_size,
        cfg.distiller.queue.max_bytes as usize,
    ));

    let writer_handle: Option<SharedFileWriter>;
    let sink: Box<dyn Sink + Send> = if stdout_mode {
        writer_handle = None;
        Box::new(StdoutWriter::new(counters.clone()))
    } else {
        let writer: SharedFileWriter = Arc::new(FileWriter::new(FileOptions {
            host: host.to_string(),
            temp_dir: PathBuf::from(&cfg.distiller.directory.temp),
            data_dir: PathBuf::from(&cfg.distiller.directory.data),
            gzip: cfg.distiller.gzip,
            granularity: Granularity::parse(&cfg.distiller.filename.granularity)?,
            rotation: cfg.distiller.rotation_duration()?,
            location,
            deterministic,
            counters: counters.clone(),
        }));
        writer_handle = Some(writer.clone());
        Box::new(writer)
    };

    let writer_queue = queue.clone();
    let writer_thread = thread::spawn(move || -> Result<()> {
        let mut sink = sink;
        while let Some(outcome) = writer_queue.take() {
            sink.handle(outcome)?;
        }
        sink.close()?;
        Ok(())
    });

    let queue_sink = QueueSink {
        queue: queue.clone(),
        counters: counters.clone(),
    };
    let mut proc = Processor::new(decoder, queue_sink, counters.clone());

    // Rotation/stats/sweep tickers
    let ticker_stop = Arc::new(AtomicBool::new(false));
    let mut tick_threads = Vec::new();
    if let Some(writer) = writer_handle.clone() {
        let w = writer.clone();
        let s = ticker_stop.clone();
        let rotation = cfg.distiller.rotation_duration()?;
        tick_threads.push(thread::spawn(move || rotation_loop(s, rotation, w)));
        let w2 = writer.clone();
        let s2 = ticker_stop.clone();
        let q = queue.clone();
        let interval = cfg.distiller.queue.stats_interval_duration()?;
        tick_threads.push(thread::spawn(move || stats_loop(s2, interval, q, w2)));
    }
    // Sweep loop
    {
        let s = ticker_stop.clone();
        let idle = cfg.distiller.tcp.idle_timeout_duration()?;
        let counters2 = counters.clone();
        // We can't share proc across threads; do sweep in main loop by time check instead.
        // Simpler: run sweep in a dedicated channel-less way by storing last sweep in main.
        let _ = (s, idle, counters2);
    }

    let mut last_sweep = std::time::Instant::now();
    let sweep_interval = {
        let idle = cfg.distiller.tcp.idle_timeout_duration()?;
        let mut d = Duration::from_secs(10);
        if idle / 2 < d {
            d = idle / 2;
        }
        if d < Duration::from_secs(1) {
            d = Duration::from_secs(1);
        }
        d
    };

    // Capture loop with reopen/backoff.
    while !stop.load(Ordering::Relaxed) {
        let src = match Source::open_live(
            &cfg.distiller.intf,
            cfg.distiller.snaplen,
            cfg.distiller.promiscuous,
        ) {
            Ok(src) => src,
            Err(err) => {
                tracing::error!(err = %format!("{err:#}"), "open live capture");
                if !sleep_stop(&stop, Duration::from_secs(10)) {
                    break;
                }
                continue;
            }
        };
        let mut src = src;
        loop {
            if stop.load(Ordering::Relaxed) {
                break;
            }
            if last_sweep.elapsed() >= sweep_interval {
                let now = now_nanos();
                let _ = proc.sweep(now);
                last_sweep = std::time::Instant::now();
            }
            match src.next() {
                Ok(Next::Packet(pkt)) => {
                    if let Err(err) = proc.handle_packet(&pkt) {
                        tracing::error!(err = %format!("{err:#}"), "process packet");
                        stop.store(true, Ordering::Relaxed);
                        break;
                    }
                }
                Ok(Next::Timeout) => continue,
                Ok(Next::Eof) => break, // shouldn't happen for live
                Err(err) => {
                    if stop.load(Ordering::Relaxed) {
                        break;
                    }
                    tracing::error!(err = %format!("{err:#}"), "live capture failed; reopening in 10s");
                    if !sleep_stop(&stop, Duration::from_secs(10)) {
                        // stop set
                    }
                    break;
                }
            }
        }
    }

    ticker_stop.store(true, Ordering::Relaxed);
    for t in tick_threads {
        let _ = t.join();
    }

    // Drain queue before closing.
    drain_queue(&queue, cfg.distiller.shutdown_drain_duration()?);

    if let Err(err) = proc.close() {
        tracing::error!(err = %format!("{err:#}"), "flush decoder");
    }
    // proc.close() closes queue sink which closes queue
    queue.close();

    match writer_thread.join() {
        Ok(Ok(())) => {}
        Ok(Err(err)) => {
            tracing::error!(err = %format!("{err:#}"), "writer");
            return Ok(ExitCode::from(1));
        }
        Err(_) => {
            tracing::error!("writer panicked");
            return Ok(ExitCode::from(1));
        }
    }

    Ok(ExitCode::SUCCESS)
}

fn rotation_loop(stop: Arc<AtomicBool>, rotation: Duration, writer: SharedFileWriter) {
    let grace_nanos = rotation_grace(rotation).as_nanos() as i128;
    while !stop.load(Ordering::Relaxed) {
        let now = SystemTime::now();
        let now_nanos = system_nanos(now);
        let rot = rotation.as_nanos() as i128;
        let next = (floor_div_i128(now_nanos, rot) + 1) * rot + grace_nanos;
        let sleep_nanos = (next - now_nanos).max(0) as u64;
        let deadline = std::time::Instant::now() + Duration::from_nanos(sleep_nanos);
        while std::time::Instant::now() < deadline {
            if stop.load(Ordering::Relaxed) {
                return;
            }
            let remain = deadline.saturating_duration_since(std::time::Instant::now());
            thread::sleep(std::cmp::min(remain, Duration::from_millis(100)));
        }
        if stop.load(Ordering::Relaxed) {
            return;
        }
        if let Err(err) = writer.finalize_idle(system_nanos(SystemTime::now())) {
            tracing::error!(err = %format!("{err:#}"), "idle finalize");
        }
    }
}

/// Delay idle finalization slightly past the bucket boundary so packets still
/// buffered in the capture path (libpcap may hold them for up to its 100ms read
/// timeout) are written to their own bucket's file. Forward rotation on a
/// newer-bucket event still happens immediately, so with steady traffic the
/// grace has no visible effect.
fn rotation_grace(rotation: Duration) -> Duration {
    std::cmp::min(Duration::from_millis(500), rotation / 4)
}

fn stats_loop(
    stop: Arc<AtomicBool>,
    interval: Duration,
    queue: Arc<BoundedQueue>,
    writer: SharedFileWriter,
) {
    while !stop.load(Ordering::Relaxed) {
        let mut slept = Duration::ZERO;
        while slept < interval {
            if stop.load(Ordering::Relaxed) {
                return;
            }
            let step = std::cmp::min(Duration::from_millis(100), interval - slept);
            thread::sleep(step);
            slept += step;
        }
        writer.observe_queue(queue.len());
    }
}

fn drain_queue(queue: &BoundedQueue, timeout: Duration) {
    if timeout.is_zero() {
        return;
    }
    let deadline = std::time::Instant::now() + timeout;
    while queue.len() > 0 && std::time::Instant::now() < deadline {
        thread::sleep(Duration::from_millis(10));
    }
}

fn sleep_stop(stop: &AtomicBool, d: Duration) -> bool {
    let deadline = std::time::Instant::now() + d;
    while std::time::Instant::now() < deadline {
        if stop.load(Ordering::Relaxed) {
            return false;
        }
        let remain = deadline.saturating_duration_since(std::time::Instant::now());
        thread::sleep(std::cmp::min(remain, Duration::from_millis(100)));
    }
    !stop.load(Ordering::Relaxed)
}

fn install_signals(stop: Arc<AtomicBool>) -> Result<()> {
    let stop2 = stop.clone();
    unsafe {
        signal_hook::low_level::register(signal_hook::consts::SIGINT, move || {
            if stop2.swap(true, Ordering::Relaxed) {
                // second signal: hard exit
                libc::_exit(130);
            }
        })
        .context("install SIGINT handler")?;
    }
    let stop3 = stop.clone();
    unsafe {
        signal_hook::low_level::register(signal_hook::consts::SIGTERM, move || {
            if stop3.swap(true, Ordering::Relaxed) {
                libc::_exit(143);
            }
        })
        .context("install SIGTERM handler")?;
    }
    Ok(())
}

fn now_nanos() -> i128 {
    system_nanos(SystemTime::now())
}

fn system_nanos(t: SystemTime) -> i128 {
    match t.duration_since(UNIX_EPOCH) {
        Ok(d) => d.as_nanos() as i128,
        Err(e) => -(e.duration().as_nanos() as i128),
    }
}

fn duration_nanos(d: Duration) -> i128 {
    d.as_nanos() as i128
}

fn floor_div_i128(a: i128, b: i128) -> i128 {
    let mut q = a / b;
    let r = a % b;
    if r != 0 && ((r < 0) != (b < 0)) {
        q -= 1;
    }
    q
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rotation_grace_caps_at_quarter_bucket() {
        assert_eq!(
            rotation_grace(Duration::from_secs(60)),
            Duration::from_millis(500)
        );
        assert_eq!(
            rotation_grace(Duration::from_secs(5)),
            Duration::from_millis(500)
        );
        assert_eq!(
            rotation_grace(Duration::from_secs(1)),
            Duration::from_millis(250)
        );
        assert_eq!(
            rotation_grace(Duration::from_millis(100)),
            Duration::from_millis(25)
        );
    }
}
