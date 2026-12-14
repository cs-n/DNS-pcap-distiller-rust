//! DNSAuth output: line formatting, stdout sink, and rotating file writer.

use std::fs::{self, File, OpenOptions};
use std::io::{self, BufWriter, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use chrono_tz::Tz;
use flate2::write::GzEncoder;
use flate2::Compression;

use crate::decode::Outcome;
use crate::model::Event;
use crate::pipeline::Sink;
use crate::stats::Counters;

const VERSION: &str = "1.0";
const MAX_BUF_SIZE: usize = 64 << 10;

/// Render one DNSAuth Q or R line (without the trailing newline).
pub fn line(e: &Event) -> String {
    if e.kind == 'R' {
        format!(
            "R {} {} {} {} {} {} {} {}",
            e.client, e.server, e.proto, e.opcode, e.qtype, e.qname, e.size, e.rcode
        )
    } else {
        format!(
            "Q {} {} {} {} {} {} {}",
            e.client, e.server, e.proto, e.opcode, e.qtype, e.qname, e.size
        )
    }
}

/// Stdout writer: emits only Q/R lines.
pub struct StdoutWriter {
    out: BufWriter<io::Stdout>,
    counters: Arc<Counters>,
}

impl StdoutWriter {
    pub fn new(counters: Arc<Counters>) -> Self {
        StdoutWriter {
            out: BufWriter::with_capacity(MAX_BUF_SIZE, io::stdout()),
            counters,
        }
    }
}

impl Sink for StdoutWriter {
    fn handle(&mut self, outcome: Outcome) -> Result<()> {
        let Some(event) = outcome.event else {
            return Ok(());
        };
        let line = line(&event);
        self.out.write_all(line.as_bytes())?;
        self.out.write_all(b"\n")?;
        self.counters.written.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    fn close(&mut self) -> Result<()> {
        self.out.flush().context("flush stdout")?;
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Granularity {
    Minute,
    Second,
}

impl Granularity {
    pub fn parse(s: &str) -> Result<Self> {
        match s {
            "minute" => Ok(Granularity::Minute),
            "second" => Ok(Granularity::Second),
            other => anyhow::bail!("invalid filename granularity {other:?}"),
        }
    }

    fn format(&self) -> &'static str {
        match self {
            Granularity::Minute => "%Y-%m-%d.%H-%M",
            Granularity::Second => "%Y-%m-%d.%H-%M-%S",
        }
    }
}

#[derive(Debug, Clone)]
pub enum TimeLocation {
    Utc,
    Local,
    Named(Tz),
}

pub struct FileOptions {
    pub host: String,
    pub temp_dir: PathBuf,
    pub data_dir: PathBuf,
    pub gzip: bool,
    pub granularity: Granularity,
    pub rotation: Duration,
    pub location: TimeLocation,
    pub deterministic: bool,
    pub counters: Arc<Counters>,
}

enum WriterKind {
    Plain(BufWriter<File>),
    Gzip(BufWriter<GzEncoder<File>>),
}

impl WriterKind {
    fn write_all(&mut self, buf: &[u8]) -> io::Result<()> {
        match self {
            WriterKind::Plain(w) => w.write_all(buf),
            WriterKind::Gzip(w) => w.write_all(buf),
        }
    }

    fn finish(self, temp_path: &Path) -> Result<()> {
        match self {
            WriterKind::Plain(mut w) => {
                w.flush()
                    .with_context(|| format!("flush {}", temp_path.display()))?;
                let f = w
                    .into_inner()
                    .map_err(|e| anyhow::anyhow!("flush {}: {e}", temp_path.display()))?;
                f.sync_all()
                    .with_context(|| format!("fsync {}", temp_path.display()))?;
                drop(f);
                Ok(())
            }
            WriterKind::Gzip(mut w) => {
                w.flush()
                    .with_context(|| format!("flush {}", temp_path.display()))?;
                let enc = w
                    .into_inner()
                    .map_err(|e| anyhow::anyhow!("flush {}: {e}", temp_path.display()))?;
                let f = enc
                    .finish()
                    .with_context(|| format!("gzip close {}", temp_path.display()))?;
                f.sync_all()
                    .with_context(|| format!("fsync {}", temp_path.display()))?;
                drop(f);
                Ok(())
            }
        }
    }
}

struct OpenFile {
    start: i128, // bucket start nanos (UTC)
    temp_path: PathBuf,
    writer: WriterKind,
    good: i64,
    bad: i64,
}

struct Inner {
    opts: FileOptions,
    cur: Option<OpenFile>,
    last_event_bucket: i128,
    closed_through: Option<i128>,
    q_sum: i64,
    q_samples: i64,
    q_max: i64,
}

pub struct FileWriter {
    inner: Mutex<Inner>,
}

pub type SharedFileWriter = Arc<FileWriter>;

impl FileWriter {
    pub fn new(opts: FileOptions) -> Self {
        FileWriter {
            inner: Mutex::new(Inner {
                opts,
                cur: None,
                last_event_bucket: 0,
                closed_through: None,
                q_sum: 0,
                q_samples: 0,
                q_max: 0,
            }),
        }
    }

    pub fn handle(&self, out: Outcome) -> Result<()> {
        let mut inner = self.inner.lock().unwrap();
        if let Some(event) = out.event {
            inner.write_event(event)
        } else if out.good {
            inner.count_good(out.timestamp_unix_nanos);
            Ok(())
        } else if out.bad {
            inner.count_bad(out.timestamp_unix_nanos);
            Ok(())
        } else {
            Ok(())
        }
    }

    pub fn observe_queue(&self, depth: usize) {
        let mut inner = self.inner.lock().unwrap();
        if inner.cur.is_none() || inner.opts.deterministic {
            return;
        }
        let d = depth as i64;
        inner.q_sum += d;
        inner.q_samples += 1;
        if d > inner.q_max {
            inner.q_max = d;
        }
    }

    pub fn finalize_idle(&self, now_unix_nanos: i128) -> Result<()> {
        let mut inner = self.inner.lock().unwrap();
        let start = match inner.cur.as_ref() {
            Some(cur) => cur.start,
            None => return Ok(()),
        };
        // Never finalize the bucket we are currently in: buffered events for it
        // can still arrive, and an event from a newer bucket already rotated the
        // file forward. The ticker runs a grace period after the boundary.
        let mut end = inner.bucket(now_unix_nanos);
        if start >= end {
            return Ok(());
        }
        if end < inner.last_event_bucket {
            end = inner.last_event_bucket;
        }
        let rotation = inner.opts.rotation.as_nanos() as i128;
        let mut covered = end - rotation;
        if inner.last_event_bucket > covered {
            covered = inner.last_event_bucket;
        }
        inner.finalize(end, covered)
    }

    pub fn close(&self) -> Result<()> {
        let mut inner = self.inner.lock().unwrap();
        if inner.cur.is_none() {
            return Ok(());
        }
        let end = if inner.last_event_bucket != 0 {
            inner.last_event_bucket
        } else {
            inner.cur.as_ref().unwrap().start
        };
        inner.finalize(end, end)
    }
}

impl Sink for SharedFileWriter {
    fn handle(&mut self, outcome: Outcome) -> Result<()> {
        FileWriter::handle(self, outcome)
    }
    fn close(&mut self) -> Result<()> {
        FileWriter::close(self)
    }
}

impl Inner {
    fn write_event(&mut self, event: Event) -> Result<()> {
        let bucket = self.bucket(event.timestamp_unix_nanos);
        if self.cur.is_none() {
            if let Some(closed_through) = self.closed_through {
                if bucket <= closed_through {
                    self.count_late();
                    return Ok(());
                }
            }
            self.open(bucket)?;
        } else {
            let cur_start = self.cur.as_ref().unwrap().start;
            match bucket.cmp(&cur_start) {
                std::cmp::Ordering::Greater => {
                    let mut end = self.last_event_bucket;
                    if end == 0 {
                        end = cur_start;
                    }
                    self.finalize(end, end)?;
                    self.open(bucket)?;
                }
                std::cmp::Ordering::Less => {
                    self.count_late();
                    return Ok(());
                }
                std::cmp::Ordering::Equal => {}
            }
        }

        let line = line(&event);
        let cur = self.cur.as_mut().unwrap();
        cur.writer
            .write_all(line.as_bytes())
            .with_context(|| format!("write {}", cur.temp_path.display()))?;
        cur.writer
            .write_all(b"\n")
            .with_context(|| format!("write {}", cur.temp_path.display()))?;
        cur.good += 1;
        self.last_event_bucket = bucket;
        self.opts.counters.written.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    fn count_late(&self) {
        self.opts.counters.late.fetch_add(1, Ordering::Relaxed);
    }

    fn count_good(&mut self, ts: i128) {
        let bucket = self.bucket(ts);
        if let Some(cur) = self.cur.as_mut() {
            if bucket == cur.start {
                cur.good += 1;
            }
        }
    }

    fn count_bad(&mut self, ts: i128) {
        let bucket = self.bucket(ts);
        if let Some(cur) = self.cur.as_mut() {
            if bucket == cur.start {
                cur.bad += 1;
            }
        }
    }

    fn open(&mut self, start: i128) -> Result<()> {
        let stamp = self.stamp(start);
        let temp_name = format!("SZC_{}_{}.tmp", self.opts.host, stamp);
        let temp_path = self.opts.temp_dir.join(temp_name);
        let raw = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o640)
            .open(&temp_path)
            .with_context(|| format!("create {}", temp_path.display()))?;
        let mut writer = if self.opts.gzip {
            WriterKind::Gzip(BufWriter::with_capacity(
                MAX_BUF_SIZE,
                GzEncoder::new(raw, Compression::default()),
            ))
        } else {
            WriterKind::Plain(BufWriter::with_capacity(MAX_BUF_SIZE, raw))
        };
        let header = format!(
            "# DNSSimpleCollector\n# Version: {VERSION}\n# Host: {}\n# Start: {stamp}\n",
            self.opts.host
        );
        writer
            .write_all(header.as_bytes())
            .with_context(|| format!("write header {}", temp_path.display()))?;

        self.cur = Some(OpenFile {
            start,
            temp_path,
            writer,
            good: 0,
            bad: 0,
        });
        self.last_event_bucket = start;
        self.q_sum = 0;
        self.q_samples = 0;
        self.q_max = 0;
        Ok(())
    }

    fn finalize(&mut self, end_bucket: i128, covered_through: i128) -> Result<()> {
        let mut cur = match self.cur.take() {
            Some(cur) => cur,
            None => return Ok(()),
        };

        let (queue_avg, queue_max) = if !self.opts.deterministic && self.q_samples > 0 {
            (self.q_sum / self.q_samples, self.q_max)
        } else {
            (0, 0)
        };
        let (used, total, max_mem) = if self.opts.deterministic {
            (0, 0, 0)
        } else {
            memory_usage()
        };
        let trailer = format!(
            "# End: {}\n# Queue avg: {queue_avg}, max: {queue_max}\n# Memory usage {used}M of {total}M max({max_mem}M)\n# Packets: {} good, {} bad\n",
            self.stamp(end_bucket),
            cur.good,
            cur.bad
        );
        cur.writer
            .write_all(trailer.as_bytes())
            .with_context(|| format!("write trailer {}", cur.temp_path.display()))?;
        cur.writer.finish(&cur.temp_path)?;

        let final_path = self.final_path(cur.start)?;
        rename_with_fallback(&cur.temp_path, &final_path)?;

        if self.closed_through.is_none_or(|v| covered_through > v) {
            self.closed_through = Some(covered_through);
        }
        tracing::info!(
            file = %final_path.display(),
            good = cur.good,
            bad = cur.bad,
            start = %self.stamp(cur.start),
            end = %self.stamp(end_bucket),
            "finalized"
        );
        Ok(())
    }

    fn final_path(&self, start: i128) -> Result<PathBuf> {
        let ext = if self.opts.gzip { ".dmp.gz" } else { ".dmp" };
        let base = format!("SZC_{}_{}", self.opts.host, self.stamp(start));
        for i in 0usize.. {
            let name = if i == 0 {
                format!("{base}{ext}")
            } else {
                format!("{base}.{i}{ext}")
            };
            let path = self.opts.data_dir.join(name);
            match fs::symlink_metadata(&path) {
                Ok(_) => continue,
                Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(path),
                Err(err) => return Err(err).with_context(|| format!("check {}", path.display())),
            }
        }
        unreachable!()
    }

    fn bucket(&self, ts_nanos: i128) -> i128 {
        let r = self.opts.rotation.as_nanos() as i128;
        if r <= 0 {
            return 0;
        }
        floor_div(ts_nanos, r) * r
    }

    fn stamp(&self, ts_nanos: i128) -> String {
        let secs = ts_nanos.div_euclid(1_000_000_000) as i64;
        let nsec = ts_nanos.rem_euclid(1_000_000_000) as u32;
        let dt = DateTime::<Utc>::from_timestamp(secs, nsec)
            .unwrap_or_else(|| DateTime::<Utc>::from_timestamp(0, 0).unwrap());
        match &self.opts.location {
            TimeLocation::Utc => dt.format(self.opts.granularity.format()).to_string(),
            TimeLocation::Local => dt
                .with_timezone(&chrono::Local)
                .format(self.opts.granularity.format())
                .to_string(),
            TimeLocation::Named(tz) => dt
                .with_timezone(tz)
                .format(self.opts.granularity.format())
                .to_string(),
        }
    }
}

fn rename_with_fallback(temp_path: &Path, final_path: &Path) -> Result<()> {
    match fs::rename(temp_path, final_path) {
        Ok(()) => {
            sync_dir(final_path.parent());
            Ok(())
        }
        Err(err) if err.raw_os_error() == Some(libc::EXDEV) => {
            copy_fallback(temp_path, final_path)?;
            sync_dir(final_path.parent());
            tracing::warn!(
                file = %final_path.display(),
                temp = %temp_path.display(),
                "finalized with EXDEV copy fallback"
            );
            Ok(())
        }
        Err(err) => Err(err)
            .with_context(|| format!("rename {} -> {}", temp_path.display(), final_path.display())),
    }
}

fn copy_fallback(temp_path: &Path, final_path: &Path) -> Result<()> {
    let dir = final_path.parent().unwrap_or_else(|| Path::new("."));
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let tmp_path = dir.join(format!(".dpd-copy-{}-{nanos}", std::process::id()));
    let mut src = File::open(temp_path)
        .with_context(|| format!("copy fallback open {}", temp_path.display()))?;
    let mut dst = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o640)
        .open(&tmp_path)
        .with_context(|| format!("copy fallback create {}", tmp_path.display()))?;
    io::copy(&mut src, &mut dst).context("copy fallback copy")?;
    dst.sync_all().context("copy fallback fsync")?;
    drop(dst);
    drop(src);
    fs::rename(&tmp_path, final_path).with_context(|| {
        let _ = fs::remove_file(&tmp_path);
        format!(
            "copy fallback rename {} -> {}",
            tmp_path.display(),
            final_path.display()
        )
    })?;
    fs::remove_file(temp_path)
        .with_context(|| format!("remove source temp {}", temp_path.display()))?;
    Ok(())
}

fn sync_dir(dir: Option<&Path>) {
    let Some(dir) = dir else { return };
    if let Ok(f) = File::open(dir) {
        let _ = f.sync_all();
    }
}

fn floor_div(a: i128, b: i128) -> i128 {
    let mut q = a / b;
    let r = a % b;
    if r != 0 && ((r < 0) != (b < 0)) {
        q -= 1;
    }
    q
}

fn memory_usage() -> (i64, i64, i64) {
    let mut used_mb = 0i64;
    let mut total_mb = 0i64;
    if let Ok(statm) = fs::read_to_string("/proc/self/statm") {
        let parts: Vec<&str> = statm.split_whitespace().collect();
        if parts.len() >= 2 {
            if let Ok(pages) = parts[1].parse::<i64>() {
                let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as i64;
                if page > 0 {
                    used_mb = pages * page / (1024 * 1024);
                }
            }
        }
    }
    if let Ok(meminfo) = fs::read_to_string("/proc/meminfo") {
        for line in meminfo.lines() {
            if let Some(rest) = line.strip_prefix("MemTotal:") {
                let parts: Vec<&str> = rest.split_whitespace().collect();
                if let Some(kb) = parts.first() {
                    if let Ok(v) = kb.parse::<i64>() {
                        total_mb = v / 1024;
                    }
                }
                break;
            }
        }
    }
    (used_mb, total_mb, total_mb)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::net::IpAddr;

    fn ev(kind: char) -> Event {
        Event {
            timestamp_unix_nanos: 0,
            kind,
            client: "192.0.2.10".parse::<IpAddr>().unwrap(),
            server: "203.0.113.254".parse::<IpAddr>().unwrap(),
            proto: 0,
            opcode: 0,
            qtype: 15,
            qname: "www.domain.com.".into(),
            size: 44,
            rcode: 3,
        }
    }

    fn at(hour: u32, minute: u32, second: u32, millis: u32) -> i128 {
        chrono::NaiveDate::from_ymd_opt(2018, 2, 25)
            .unwrap()
            .and_hms_milli_opt(hour, minute, second, millis)
            .unwrap()
            .and_utc()
            .timestamp_nanos_opt()
            .unwrap() as i128
    }

    fn test_writer() -> (FileWriter, PathBuf, PathBuf) {
        let root = std::env::temp_dir().join(format!(
            "dpd-output-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let temp_dir = root.join("tmp");
        let data_dir = root.join("data");
        fs::create_dir_all(&temp_dir).unwrap();
        fs::create_dir_all(&data_dir).unwrap();
        let writer = FileWriter::new(FileOptions {
            host: "h.example.com".into(),
            temp_dir: temp_dir.clone(),
            data_dir: data_dir.clone(),
            gzip: false,
            granularity: Granularity::Minute,
            rotation: Duration::from_secs(60),
            location: TimeLocation::Utc,
            deterministic: true,
            counters: Arc::new(Counters::default()),
        });
        (writer, temp_dir, data_dir)
    }

    fn event_outcome(timestamp_unix_nanos: i128) -> Outcome {
        Outcome {
            timestamp_unix_nanos,
            event: Some(Event {
                timestamp_unix_nanos,
                ..ev('Q')
            }),
            good: false,
            bad: false,
            truncated: false,
        }
    }

    #[test]
    fn query_line() {
        assert_eq!(
            line(&ev('Q')),
            "Q 192.0.2.10 203.0.113.254 0 0 15 www.domain.com. 44"
        );
    }

    #[test]
    fn response_line() {
        assert_eq!(
            line(&ev('R')),
            "R 192.0.2.10 203.0.113.254 0 0 15 www.domain.com. 44 3"
        );
    }

    #[test]
    fn idle_finalize_never_closes_current_bucket() {
        let (writer, _temp, data) = test_writer();
        let first = at(5, 32, 10, 0);
        writer.handle(event_outcome(first)).unwrap();

        // The idle ticker fires just after the boundary: it closes 05:32.
        writer.finalize_idle(at(5, 33, 0, 500)).unwrap();
        let old = data.join("SZC_h.example.com_2018-02-25.05-32.dmp");
        let got = fs::read_to_string(&old).unwrap();
        assert!(got.contains("# End: 2018-02-25.05-33\n"), "{got}");

        // A tick inside the next bucket must not close the fresh file.
        writer.handle(event_outcome(at(5, 33, 10, 0))).unwrap();
        writer.finalize_idle(at(5, 33, 0, 700)).unwrap();
        let files: Vec<_> = fs::read_dir(&data)
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect();
        assert_eq!(files.len(), 1, "{files:?}");

        // The following boundary closes it with the boundary bucket as End.
        writer.finalize_idle(at(5, 34, 0, 500)).unwrap();
        let fresh = data.join("SZC_h.example.com_2018-02-25.05-33.dmp");
        let got = fs::read_to_string(&fresh).unwrap();
        assert!(got.contains("# End: 2018-02-25.05-34\n"), "{got}");
        let files: Vec<_> = fs::read_dir(&data)
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect();
        assert_eq!(files.len(), 2, "{files:?}");
    }
}
