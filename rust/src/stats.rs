//! Pipeline counters reported at rotation and shutdown.

use std::sync::atomic::{AtomicU64, Ordering};

#[derive(Debug, Default)]
pub struct Counters {
    pub received: AtomicU64,
    pub dropped: AtomicU64,
    pub good: AtomicU64,
    pub bad: AtomicU64,
    pub fragments: AtomicU64,
    pub truncated: AtomicU64,
    pub late: AtomicU64,
    pub written: AtomicU64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Snapshot {
    pub received: u64,
    pub dropped: u64,
    pub good: u64,
    pub bad: u64,
    pub fragments: u64,
    pub truncated: u64,
    pub late: u64,
    pub written: u64,
}

impl Counters {
    pub fn snapshot(&self) -> Snapshot {
        Snapshot {
            received: self.received.load(Ordering::Relaxed),
            dropped: self.dropped.load(Ordering::Relaxed),
            good: self.good.load(Ordering::Relaxed),
            bad: self.bad.load(Ordering::Relaxed),
            fragments: self.fragments.load(Ordering::Relaxed),
            truncated: self.truncated.load(Ordering::Relaxed),
            late: self.late.load(Ordering::Relaxed),
            written: self.written.load(Ordering::Relaxed),
        }
    }
}
