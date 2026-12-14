//! Capture abstraction: live pcap and offline pcap-file reading.
//!
//! Both sources expose the same `Next` result so the capture loop can treat a
//! live read timeout (no packet this cycle) differently from end-of-file.

use std::os::unix::io::AsRawFd;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use pcap::{Active, Capture, Device, Error as PcapError, Offline};

/// A captured frame with its capture timestamp and link type.
#[derive(Debug, Clone)]
pub struct Packet {
    /// UNIX nanoseconds, including sub-microsecond precision when available.
    pub timestamp_unix_nanos: i128,
    /// libpcap link type (DLT_*).
    pub link_type: i32,
    pub data: Vec<u8>,
}

/// Result of asking a source for the next frame.
#[derive(Debug)]
pub enum Next {
    Packet(Packet),
    /// Live capture read timed out; no packet was available.
    Timeout,
    /// Offline capture reached the end of the file.
    Eof,
}

/// A file or live capture handle.
pub enum Source {
    File(Capture<Offline>),
    Live(Capture<Active>),
}

impl Source {
    /// Open a pcap/pcapng file for offline reading.
    pub fn open_file(path: &str) -> Result<Self> {
        let cap = Capture::from_file(path).with_context(|| format!("open {path}"))?;
        Ok(Source::File(cap))
    }

    /// Open a live capture with a `port 53` BPF filter.
    ///
    /// The handle is put into non-blocking mode: on this platform libpcap's
    /// blocking read does not honor the open timeout, so a blocking
    /// `pcap_next_ex` never returns with no traffic and shutdown would hang.
    /// [`Source::next`] waits with `poll()` instead, mirroring how the Go
    /// port's gopacket handle behaves.
    pub fn open_live(intf: &str, snaplen: i32, promiscuous: bool) -> Result<Self> {
        let mut cap = Capture::from_device(intf)
            .with_context(|| format!("open {intf}"))?
            .snaplen(snaplen)
            .promisc(promiscuous)
            .timeout(live_timeout_millis())
            .open()
            .with_context(|| format!("open {intf}"))?;
        cap.filter("port 53", true)
            .with_context(|| format!("set filter on {intf}"))?;
        let cap = cap
            .setnonblock()
            .with_context(|| format!("set nonblocking on {intf}"))?;
        Ok(Source::Live(cap))
    }

    pub fn link_type(&self) -> i32 {
        match self {
            Source::File(cap) => cap.get_datalink().0,
            Source::Live(cap) => cap.get_datalink().0,
        }
    }

    /// Read the next frame. Live reads return `Timeout` within the configured
    /// timeout so callers can react to signals even with no traffic.
    pub fn next(&mut self) -> Result<Next> {
        let link_type = self.link_type();
        match self {
            Source::File(cap) => match cap.next_packet() {
                Ok(packet) => Ok(Next::Packet(Packet {
                    timestamp_unix_nanos: timestamp_nanos(packet.header.ts),
                    link_type,
                    data: packet.data.to_vec(),
                })),
                Err(PcapError::NoMorePackets) => Ok(Next::Eof),
                Err(err) => Err(err).context("read capture"),
            },
            Source::Live(cap) => next_live(cap, link_type),
        }
    }
}

/// Read one frame from a live (non-blocking) capture, waiting at most the
/// configured timeout. The handle is non-blocking, so `next_packet` returns
/// TimeoutExpired immediately when nothing is buffered; wait on the fd with
/// `poll` until either a packet is readable or the deadline passes, then
/// report `Timeout` — the capture loop re-checks its stop flag each time, so
/// shutdown latency stays bounded by the timeout.
fn next_live(cap: &mut Capture<Active>, link_type: i32) -> Result<Next> {
    let deadline = Instant::now() + Duration::from_millis(live_timeout_millis() as u64);
    loop {
        match cap.next_packet() {
            Ok(packet) => {
                return Ok(Next::Packet(Packet {
                    timestamp_unix_nanos: timestamp_nanos(packet.header.ts),
                    link_type,
                    data: packet.data.to_vec(),
                }));
            }
            Err(PcapError::NoMorePackets) => return Ok(Next::Eof),
            Err(PcapError::TimeoutExpired) => {
                let now = Instant::now();
                if now >= deadline {
                    return Ok(Next::Timeout);
                }
                poll_readable(cap.as_raw_fd(), deadline.duration_since(now));
            }
            Err(err) => return Err(err).context("read capture"),
        }
    }
}

/// A capture device for `--list-interfaces`.
#[derive(Debug, Clone)]
pub struct Interface {
    pub name: String,
    pub description: String,
    pub addresses: Vec<String>,
}

/// Enumerate libpcap devices.
pub fn list_interfaces() -> Result<Vec<Interface>> {
    let devices = Device::list().context("list interfaces")?;
    let mut out = Vec::with_capacity(devices.len());
    for device in devices {
        out.push(Interface {
            name: device.name,
            description: device.desc.unwrap_or_default(),
            addresses: device
                .addresses
                .iter()
                .map(|address| address.addr.to_string())
                .collect(),
        });
    }
    Ok(out)
}

fn live_timeout_millis() -> i32 {
    // 100ms keeps signal handling responsive without burning CPU.
    100
}

/// Block until `fd` is readable or `timeout` elapses. The result is ignored:
/// the caller re-checks its deadline after waking.
fn poll_readable(fd: i32, timeout: Duration) {
    let mut pfd = libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    let ms = timeout.as_millis().min(i32::MAX as u128) as i32;
    // SAFETY: `pfd` is a valid one-element pollfd array for the call.
    unsafe {
        libc::poll(&mut pfd, 1, ms);
    }
}

fn timestamp_nanos(ts: libc::timeval) -> i128 {
    i128::from(ts.tv_sec) * 1_000_000_000 + i128::from(ts.tv_usec) * 1_000
}
