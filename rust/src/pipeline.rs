//! Bounded capture-to-writer queue (count + bytes) with drop accounting.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};

use crate::decode::Outcome;
use crate::stats::Counters;

/// Non-blocking, count-and-byte bounded queue.
pub struct BoundedQueue {
    inner: Mutex<QueueState>,
    not_empty: Condvar,
    max_size: usize,
    max_bytes: usize,
    bytes: AtomicI64,
    len: AtomicU64,
}

struct QueueState {
    items: VecDeque<Outcome>,
    closed: bool,
}

impl BoundedQueue {
    pub fn new(max_size: usize, max_bytes: usize) -> Self {
        BoundedQueue {
            inner: Mutex::new(QueueState {
                items: VecDeque::with_capacity(max_size.min(1024)),
                closed: false,
            }),
            not_empty: Condvar::new(),
            max_size: max_size.max(1),
            max_bytes: max_bytes.max(1),
            bytes: AtomicI64::new(0),
            len: AtomicU64::new(0),
        }
    }

    /// Offer never blocks. Returns false when bounds are reached or closed.
    pub fn offer(&self, outcome: Outcome) -> bool {
        let cost = outcome_cost(&outcome);
        let mut state = self.inner.lock().unwrap();
        if state.closed {
            return false;
        }
        if state.items.len() >= self.max_size {
            return false;
        }
        let cur = self.bytes.load(Ordering::Relaxed);
        if cur + cost > self.max_bytes as i64 {
            return false;
        }
        state.items.push_back(outcome);
        self.bytes.fetch_add(cost, Ordering::Relaxed);
        self.len.fetch_add(1, Ordering::Relaxed);
        self.not_empty.notify_one();
        true
    }

    /// Take blocks until an item is available or the queue is closed and empty.
    pub fn take(&self) -> Option<Outcome> {
        let mut state = self.inner.lock().unwrap();
        loop {
            if let Some(outcome) = state.items.pop_front() {
                let cost = outcome_cost(&outcome);
                self.bytes.fetch_sub(cost, Ordering::Relaxed);
                self.len.fetch_sub(1, Ordering::Relaxed);
                return Some(outcome);
            }
            if state.closed {
                return None;
            }
            state = self.not_empty.wait(state).unwrap();
        }
    }

    pub fn close(&self) {
        let mut state = self.inner.lock().unwrap();
        if !state.closed {
            state.closed = true;
            self.not_empty.notify_all();
        }
    }

    pub fn len(&self) -> usize {
        self.len.load(Ordering::Relaxed) as usize
    }
}

fn outcome_cost(outcome: &Outcome) -> i64 {
    match &outcome.event {
        Some(event) if event.size > 0 => event.size as i64,
        _ => 1,
    }
}

/// A sink consumes decoded outcomes.
pub trait Sink {
    fn handle(&mut self, outcome: Outcome) -> anyhow::Result<()>;
    fn close(&mut self) -> anyhow::Result<()>;
}

/// Offers outcomes to a bounded queue and counts drops.
pub struct QueueSink {
    pub queue: Arc<BoundedQueue>,
    pub counters: Arc<Counters>,
}

impl Sink for QueueSink {
    fn handle(&mut self, outcome: Outcome) -> anyhow::Result<()> {
        if !self.queue.offer(outcome) {
            self.counters.dropped.fetch_add(1, Ordering::Relaxed);
        }
        Ok(())
    }

    fn close(&mut self) -> anyhow::Result<()> {
        self.queue.close();
        Ok(())
    }
}

/// Decodes packets and forwards outcomes to a sink.
pub struct Processor<S: Sink> {
    pub decoder: crate::decode::Decoder,
    pub sink: S,
    pub counters: Arc<Counters>,
}

impl<S: Sink> Processor<S> {
    pub fn new(decoder: crate::decode::Decoder, sink: S, counters: Arc<Counters>) -> Self {
        Processor {
            decoder,
            sink,
            counters,
        }
    }

    pub fn handle_packet(&mut self, packet: &crate::capture::Packet) -> anyhow::Result<()> {
        self.counters.received.fetch_add(1, Ordering::Relaxed);
        let result = self.decoder.decode(packet);
        self.forward(result)
    }

    pub fn sweep(&mut self, now_unix_nanos: i128) -> anyhow::Result<()> {
        let result = self.decoder.sweep(now_unix_nanos);
        self.forward(result)
    }

    fn forward(&mut self, result: crate::decode::DecodeResult) -> anyhow::Result<()> {
        if result.fragments > 0 {
            self.counters
                .fragments
                .fetch_add(result.fragments as u64, Ordering::Relaxed);
        }
        for outcome in result.outcomes {
            if outcome.good {
                self.counters.good.fetch_add(1, Ordering::Relaxed);
            }
            if outcome.bad {
                self.counters.bad.fetch_add(1, Ordering::Relaxed);
            }
            if outcome.truncated {
                self.counters.truncated.fetch_add(1, Ordering::Relaxed);
            }
            if outcome.is_empty() {
                continue;
            }
            self.sink.handle(outcome)?;
        }
        Ok(())
    }

    pub fn close(&mut self) -> anyhow::Result<()> {
        let result = self.decoder.close();
        self.forward(result)?;
        self.sink.close()
    }
}
