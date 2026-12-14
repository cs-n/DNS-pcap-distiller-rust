//! Decoding of captured frames into DNS outcomes.
//!
//! Link/IP walking uses `etherparse`; DNS parsing uses `hickory-proto`. The
//! presentation form of question names is normalised to match dnsjava, and DNS
//! over TCP is reassembled per direction.

use std::collections::HashMap;
use std::net::IpAddr;

use etherparse::{NetSlice, SlicedPacket, TransportSlice};
use hickory_proto::op::{Message, MessageType};
use hickory_proto::rr::Name;

use crate::capture::Packet;
use crate::model::Event;

const MAX_PENDING_SEGMENTS: usize = 64;

/// One decoded DNS message (or a counter-only event such as a zero-question
/// message or a malformed/truncated flow).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Outcome {
    pub timestamp_unix_nanos: i128,
    pub event: Option<Event>,
    pub good: bool,
    pub bad: bool,
    pub truncated: bool,
}

impl Outcome {
    pub fn is_empty(&self) -> bool {
        self.event.is_none() && !self.good && !self.bad && !self.truncated
    }

    fn good(ts: i128) -> Self {
        Outcome {
            timestamp_unix_nanos: ts,
            good: true,
            ..Default::default()
        }
    }

    fn bad(ts: i128) -> Self {
        Outcome {
            timestamp_unix_nanos: ts,
            bad: true,
            ..Default::default()
        }
    }

    fn truncated(ts: i128) -> Self {
        Outcome {
            timestamp_unix_nanos: ts,
            truncated: true,
            ..Default::default()
        }
    }
}

/// Output of decoding one capture packet (or a sweep/close).
#[derive(Debug, Default)]
pub struct DecodeResult {
    pub outcomes: Vec<Outcome>,
    pub fragments: usize,
}

impl DecodeResult {
    fn push_truncated(&mut self, ts: i128) {
        self.outcomes.push(Outcome::truncated(ts));
    }
}

/// TCP reassembly bounds and mode.
#[derive(Debug, Clone, Copy)]
pub struct Options {
    pub tcp_reassemble: bool,
    pub max_flows: usize,
    pub max_bytes_per_flow: usize,
    pub max_pending_per_flow: usize,
    pub idle_timeout_nanos: i128,
}

/// Decoder that owns TCP flow state.
pub struct Decoder {
    tcp: Option<Reassembler>,
}

impl Decoder {
    pub fn new(opts: Options) -> Self {
        let opts = Options {
            max_flows: opts.max_flows.max(1),
            max_bytes_per_flow: opts.max_bytes_per_flow.max(1),
            max_pending_per_flow: opts.max_pending_per_flow.max(1),
            idle_timeout_nanos: opts.idle_timeout_nanos.max(1),
            ..opts
        };
        let tcp = opts.tcp_reassemble.then(|| Reassembler::new(opts));
        Decoder { tcp }
    }

    /// Process one captured frame.
    pub fn decode(&mut self, pkt: &Packet) -> DecodeResult {
        let sliced = match slice_packet(pkt.link_type, &pkt.data) {
            Ok(sliced) => sliced,
            Err(_) => return DecodeResult::default(),
        };

        let (src, dst, fragmented) = match sliced.net.as_ref() {
            Some(NetSlice::Ipv4(ip)) => (
                IpAddr::V4(ip.header().source_addr()),
                IpAddr::V4(ip.header().destination_addr()),
                ip.payload().fragmented,
            ),
            Some(NetSlice::Ipv6(ip)) => (
                IpAddr::V6(ip.header().source_addr()),
                IpAddr::V6(ip.header().destination_addr()),
                ip.payload().fragmented,
            ),
            None => return DecodeResult::default(),
        };
        // IP fragments are deliberately not reassembled.
        if fragmented {
            return DecodeResult {
                fragments: 1,
                ..Default::default()
            };
        }

        let Some(transport) = sliced.transport.as_ref() else {
            return DecodeResult::default();
        };
        let ts = pkt.timestamp_unix_nanos;
        match transport {
            TransportSlice::Udp(udp) => {
                let sport = udp.source_port();
                let dport = udp.destination_port();
                if sport != 53 && dport != 53 {
                    return DecodeResult::default();
                }
                let payload = udp.payload();
                if payload.len() < 10 {
                    return DecodeResult::default();
                }
                match message_outcome(ts, src, dst, 0, payload) {
                    Some(outcome) => DecodeResult {
                        outcomes: vec![outcome],
                        fragments: 0,
                    },
                    None => DecodeResult::default(),
                }
            }
            TransportSlice::Tcp(tcp) => {
                let sport = tcp.source_port();
                let dport = tcp.destination_port();
                if sport != 53 && dport != 53 {
                    return DecodeResult::default();
                }
                if let Some(reassembler) = self.tcp.as_mut() {
                    let key = TcpKey {
                        src,
                        dst,
                        sport,
                        dport,
                    };
                    let segment = TcpSegment {
                        seq: tcp.sequence_number(),
                        syn: tcp.syn(),
                        fin: tcp.fin(),
                        rst: tcp.rst(),
                        payload: tcp.payload(),
                    };
                    return reassembler.handle(ts, key, segment);
                }
                decode_tcp_legacy(ts, src, dst, tcp.payload())
            }
            _ => DecodeResult::default(),
        }
    }

    /// Expire idle TCP flows.
    pub fn sweep(&mut self, now_unix_nanos: i128) -> DecodeResult {
        match self.tcp.as_mut() {
            Some(reassembler) => reassembler.sweep(now_unix_nanos),
            None => DecodeResult::default(),
        }
    }

    /// Flush flow state at EOF/shutdown.
    pub fn close(&mut self) -> DecodeResult {
        match self.tcp.as_mut() {
            Some(reassembler) => reassembler.close_all(),
            None => DecodeResult::default(),
        }
    }
}

fn slice_packet(
    link_type: i32,
    data: &[u8],
) -> Result<SlicedPacket<'_>, etherparse::err::packet::SliceError> {
    match link_type {
        // DLT_EN10MB
        1 => SlicedPacket::from_ethernet(data),
        // DLT_LINUX_SLL
        113 => SlicedPacket::from_linux_sll(data),
        // DLT_RAW (varies by platform)
        12 | 101 => SlicedPacket::from_ip(data),
        _ => SlicedPacket::from_ethernet(data).or_else(|_| SlicedPacket::from_ip(data)),
    }
}

/// Java-like mode: exactly one length-prefixed message per segment.
fn decode_tcp_legacy(ts: i128, src: IpAddr, dst: IpAddr, payload: &[u8]) -> DecodeResult {
    if payload.is_empty() {
        return DecodeResult::default();
    }
    if payload.len() < 2 {
        return DecodeResult {
            outcomes: vec![Outcome::bad(ts)],
            fragments: 0,
        };
    }
    let n = usize::from(u16::from_be_bytes([payload[0], payload[1]]));
    if n == 0 || n != payload.len() - 2 {
        return DecodeResult {
            outcomes: vec![Outcome::bad(ts)],
            fragments: 0,
        };
    }
    match message_outcome(ts, src, dst, 1, &payload[2..]) {
        Some(outcome) => DecodeResult {
            outcomes: vec![outcome],
            fragments: 0,
        },
        None => DecodeResult::default(),
    }
}

#[derive(Debug, Clone)]
struct ParsedMessage {
    response: bool,
    opcode: u8,
    rcode: u8,
    has_query: bool,
    qtype: u16,
    qname: String,
}

fn parse_dns_message(msg: &[u8]) -> Result<ParsedMessage, ()> {
    let message = Message::from_vec(msg).map_err(|_| ())?;
    let header = message.header();
    let mut parsed = ParsedMessage {
        response: header.message_type() == MessageType::Response,
        opcode: u8::from(header.op_code()),
        rcode: header.response_code().low(),
        has_query: false,
        qtype: 0,
        qname: String::new(),
    };
    let Some(query) = message.queries().first() else {
        return Ok(parsed);
    };
    parsed.has_query = true;
    parsed.qtype = u16::from(query.query_type());
    parsed.qname = dnsjava_name(query.name());
    if parsed.qname.is_empty() {
        return Err(());
    }
    Ok(parsed)
}

/// Convert a parsed `Name` into dnsjava's presentation escaping: bytes
/// `<= 0x20` and `>= 0x7f` become `\DDD`, the characters `"().;\@$` are
/// backslash-escaped, everything else is literal. The result is lowercased and
/// always carries a trailing dot (root is `.`).
fn dnsjava_name(name: &Name) -> String {
    let labels: Vec<&[u8]> = name.iter().collect();
    if labels.is_empty() {
        return ".".to_string();
    }
    let mut out = String::new();
    for (i, label) in labels.iter().enumerate() {
        if i > 0 {
            out.push('.');
        }
        for &byte in *label {
            append_escaped(&mut out, byte);
        }
    }
    out.push('.');
    out.to_ascii_lowercase()
}

fn append_escaped(out: &mut String, byte: u8) {
    if !(0x21..0x7f).contains(&byte) {
        out.push('\\');
        out.push(char::from(b'0' + byte / 100));
        out.push(char::from(b'0' + (byte / 10) % 10));
        out.push(char::from(b'0' + byte % 10));
        return;
    }
    match byte {
        b'"' | b'(' | b')' | b'.' | b';' | b'\\' | b'@' | b'$' => out.push('\\'),
        _ => {}
    }
    out.push(char::from(byte));
}

fn message_outcome(ts: i128, src: IpAddr, dst: IpAddr, proto: u8, msg: &[u8]) -> Option<Outcome> {
    if msg.len() < 10 {
        return None;
    }
    let parsed = match parse_dns_message(msg) {
        Ok(parsed) => parsed,
        Err(()) => return Some(Outcome::bad(ts)),
    };
    if !parsed.has_query {
        // Java counts a zero-question message as good but prints no line.
        return Some(Outcome::good(ts));
    }
    let (client, server) = if parsed.response {
        (dst, src)
    } else {
        (src, dst)
    };
    Some(Outcome {
        timestamp_unix_nanos: ts,
        event: Some(Event {
            timestamp_unix_nanos: ts,
            kind: if parsed.response { 'R' } else { 'Q' },
            client,
            server,
            proto,
            opcode: parsed.opcode,
            qtype: parsed.qtype,
            qname: parsed.qname,
            size: msg.len(),
            rcode: parsed.rcode,
        }),
        good: true,
        bad: false,
        truncated: false,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct TcpKey {
    src: IpAddr,
    dst: IpAddr,
    sport: u16,
    dport: u16,
}

struct TcpSegment<'a> {
    seq: u32,
    syn: bool,
    fin: bool,
    rst: bool,
    payload: &'a [u8],
}

struct TcpFlow {
    key: TcpKey,
    next_seq: u32,
    buf: Vec<u8>,
    pending: HashMap<u32, Vec<u8>>,
    pending_bytes: usize,
    last_seen: i128,
}

impl TcpFlow {
    fn new(key: TcpKey, next_seq: u32, ts: i128) -> Self {
        TcpFlow {
            key,
            next_seq,
            buf: Vec::new(),
            pending: HashMap::new(),
            pending_bytes: 0,
            last_seen: ts,
        }
    }

    fn has_bytes(&self) -> bool {
        !self.buf.is_empty() || self.pending_bytes > 0
    }
}

struct Reassembler {
    flows: HashMap<TcpKey, TcpFlow>,
    opts: Options,
}

impl Reassembler {
    fn new(opts: Options) -> Self {
        Reassembler {
            flows: HashMap::new(),
            opts,
        }
    }

    fn handle(&mut self, ts: i128, key: TcpKey, seg: TcpSegment<'_>) -> DecodeResult {
        let mut result = DecodeResult::default();

        let mut flow_missing = !self.flows.contains_key(&key);
        if seg.syn {
            if let Some(old) = self.flows.get(&key) {
                if old.has_bytes() {
                    result.push_truncated(ts);
                }
            }
            self.flows
                .insert(key, TcpFlow::new(key, seg.seq.wrapping_add(1), ts));
            self.evict_if_needed(&mut result);
            if !self.flows.contains_key(&key) {
                return result;
            }
            flow_missing = false;
        } else if flow_missing {
            self.flows.insert(key, TcpFlow::new(key, seg.seq, ts));
            self.evict_if_needed(&mut result);
            if !self.flows.contains_key(&key) {
                return result;
            }
            flow_missing = false;
        }
        let _ = flow_missing;
        let Some(flow) = self.flows.get_mut(&key) else {
            return result;
        };
        flow.last_seen = ts;

        if !seg.payload.is_empty() {
            let data_seq = if seg.syn {
                seg.seq.wrapping_add(1)
            } else {
                seg.seq
            };
            let opts = self.opts;
            if !Self::process(&opts, flow, data_seq, seg.payload, ts, &mut result) {
                result.push_truncated(ts);
                self.flows.remove(&key);
                return result;
            }
        }

        if seg.fin || seg.rst {
            if flow.has_bytes() {
                result.push_truncated(ts);
            }
            self.flows.remove(&key);
        }
        result
    }

    fn process(
        opts: &Options,
        flow: &mut TcpFlow,
        seq: u32,
        data: &[u8],
        ts: i128,
        result: &mut DecodeResult,
    ) -> bool {
        let delta = seq.wrapping_sub(flow.next_seq) as i32;
        if delta < 0 {
            let drop = (-delta) as usize;
            if drop >= data.len() {
                return true;
            }
            return Self::apply(opts, flow, &data[drop..], ts, result)
                && Self::drain(opts, flow, ts, result);
        }
        if delta > 0 {
            return Self::buffer(opts, flow, seq, data);
        }
        Self::apply(opts, flow, data, ts, result) && Self::drain(opts, flow, ts, result)
    }

    fn apply(
        opts: &Options,
        flow: &mut TcpFlow,
        data: &[u8],
        ts: i128,
        result: &mut DecodeResult,
    ) -> bool {
        if flow.buf.len() + data.len() > opts.max_bytes_per_flow {
            return false;
        }
        flow.buf.extend_from_slice(data);
        flow.next_seq = flow.next_seq.wrapping_add(data.len() as u32);
        Self::frames(opts, flow, ts, result)
    }

    fn frames(opts: &Options, flow: &mut TcpFlow, ts: i128, result: &mut DecodeResult) -> bool {
        while flow.buf.len() >= 2 {
            let n = usize::from(u16::from_be_bytes([flow.buf[0], flow.buf[1]]));
            if n == 0 {
                result.outcomes.push(Outcome::bad(ts));
                return false;
            }
            if flow.buf.len() < 2 + n {
                break;
            }
            let outcome = message_outcome(ts, flow.key.src, flow.key.dst, 1, &flow.buf[2..2 + n]);
            if let Some(outcome) = outcome {
                if !outcome.is_empty() {
                    result.outcomes.push(outcome);
                }
            }
            flow.buf.drain(..2 + n);
        }
        flow.buf.len() <= opts.max_bytes_per_flow
    }

    fn buffer(opts: &Options, flow: &mut TcpFlow, seq: u32, data: &[u8]) -> bool {
        if let Some(old) = flow.pending.get(&seq) {
            if data.len() <= old.len() {
                return true;
            }
            let old_len = old.len();
            if flow.pending_bytes - old_len + data.len() > opts.max_pending_per_flow {
                return false;
            }
            flow.pending_bytes += data.len() - old_len;
            flow.pending.insert(seq, data.to_vec());
            return true;
        }
        if flow.pending.len() >= MAX_PENDING_SEGMENTS
            || flow.pending_bytes + data.len() > opts.max_pending_per_flow
        {
            return false;
        }
        flow.pending.insert(seq, data.to_vec());
        flow.pending_bytes += data.len();
        true
    }

    fn drain(opts: &Options, flow: &mut TcpFlow, ts: i128, result: &mut DecodeResult) -> bool {
        loop {
            let mut found = None;
            for &seq in flow.pending.keys() {
                if (seq.wrapping_sub(flow.next_seq) as i32) <= 0 {
                    found = Some(seq);
                    break;
                }
            }
            let Some(seq) = found else {
                return true;
            };
            let data = match flow.pending.remove(&seq) {
                Some(data) => data,
                None => continue,
            };
            flow.pending_bytes -= data.len();
            let delta = seq.wrapping_sub(flow.next_seq) as i32;
            let data = if delta < 0 {
                let drop = (-delta) as usize;
                if drop >= data.len() {
                    continue;
                }
                &data[drop..]
            } else {
                &data[..]
            };
            if !Self::apply(opts, flow, data, ts, result) {
                return false;
            }
        }
    }

    fn evict_if_needed(&mut self, result: &mut DecodeResult) {
        while self.flows.len() > self.opts.max_flows {
            let mut oldest: Option<TcpKey> = None;
            let mut oldest_seen = i128::MAX;
            for (key, flow) in &self.flows {
                if flow.last_seen < oldest_seen {
                    oldest_seen = flow.last_seen;
                    oldest = Some(*key);
                }
            }
            let Some(key) = oldest else {
                return;
            };
            if let Some(flow) = self.flows.remove(&key) {
                if flow.has_bytes() {
                    result.push_truncated(flow.last_seen);
                }
            }
        }
    }

    fn sweep(&mut self, now: i128) -> DecodeResult {
        let mut result = DecodeResult::default();
        let expired: Vec<TcpKey> = self
            .flows
            .iter()
            .filter(|(_, flow)| now.saturating_sub(flow.last_seen) > self.opts.idle_timeout_nanos)
            .map(|(key, _)| *key)
            .collect();
        for key in expired {
            if let Some(flow) = self.flows.remove(&key) {
                if flow.has_bytes() {
                    result.push_truncated(flow.last_seen);
                }
            }
        }
        result
    }

    fn close_all(&mut self) -> DecodeResult {
        let mut result = DecodeResult::default();
        let keys: Vec<TcpKey> = self.flows.keys().copied().collect();
        for key in keys {
            if let Some(flow) = self.flows.remove(&key) {
                if flow.has_bytes() {
                    result.push_truncated(flow.last_seen);
                }
            }
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::op::{Message, MessageType, Query, ResponseCode};
    use hickory_proto::rr::RecordType;

    fn name(input: &str) -> Name {
        Name::from_ascii(input).unwrap()
    }

    fn dnsjava(input: &str) -> String {
        dnsjava_name(&name(input))
    }

    #[test]
    fn dnsjava_escaping() {
        let cases = [(".", "."), ("WWW.Example.COM.", "www.example.com.")];
        for (input, want) in cases {
            assert_eq!(dnsjava(input), want, "input {input:?}");
        }
        // Space/control-byte escaping is exercised at the byte level, since
        // hickory rejects control characters in presentation-form labels.
        let mut out = String::new();
        append_escaped(&mut out, b' ');
        assert_eq!(out, r"\032");
        let mut out = String::new();
        append_escaped(&mut out, 0x80);
        assert_eq!(out, r"\128");
        let mut out = String::new();
        append_escaped(&mut out, b'$');
        assert_eq!(out, r"\$");
    }

    fn query_wire(qname: &str, qtype: RecordType) -> Vec<u8> {
        let mut message = Message::new();
        message.set_id(0x1001);
        message.set_message_type(MessageType::Query);
        message.add_query(Query::query(name(qname), qtype));
        message.to_vec().unwrap()
    }

    #[test]
    fn parses_query_and_response() {
        let wire = query_wire("WwW.Domain.COM.", RecordType::A);
        let parsed = parse_dns_message(&wire).unwrap();
        assert!(parsed.has_query);
        assert!(!parsed.response);
        assert_eq!(parsed.qtype, u16::from(RecordType::A));
        assert_eq!(parsed.qname, "www.domain.com.");

        let mut response = Message::new();
        response.set_id(0x1001);
        response.set_message_type(MessageType::Response);
        response.set_response_code(ResponseCode::NXDomain);
        response.add_query(Query::query(name("WwW.Domain.COM."), RecordType::A));
        let parsed = parse_dns_message(&response.to_vec().unwrap()).unwrap();
        assert!(parsed.has_query);
        assert!(parsed.response);
        assert_eq!(parsed.rcode, 3);
        assert_eq!(parsed.qname, "www.domain.com.");
    }

    #[test]
    fn parses_zero_question_message() {
        let mut message = Message::new();
        message.set_id(0x1009);
        let parsed = parse_dns_message(&message.to_vec().unwrap()).unwrap();
        assert!(!parsed.has_query);
    }

    #[test]
    fn rejects_truncated_message() {
        assert!(parse_dns_message(&[0x12, 0x34, 0x01]).is_err());
    }

    fn test_key() -> TcpKey {
        TcpKey {
            src: "192.0.2.10".parse().unwrap(),
            dst: "203.0.113.53".parse().unwrap(),
            sport: 40000,
            dport: 53,
        }
    }

    fn test_frame(qname: &str) -> (Vec<u8>, usize) {
        let message = query_wire(qname, RecordType::A);
        let mut frame = Vec::with_capacity(2 + message.len());
        frame.extend_from_slice(&(message.len() as u16).to_be_bytes());
        frame.extend_from_slice(&message);
        let size = message.len();
        (frame, size)
    }

    fn seg(seq: u32, syn: bool, fin: bool, rst: bool, payload: &[u8]) -> TcpSegment<'_> {
        TcpSegment {
            seq,
            syn,
            fin,
            rst,
            payload,
        }
    }

    fn opts(max_flows: usize, max_pending: usize) -> Options {
        Options {
            tcp_reassemble: true,
            max_flows,
            max_bytes_per_flow: 4096,
            max_pending_per_flow: max_pending,
            idle_timeout_nanos: 60 * 1_000_000_000,
        }
    }

    #[test]
    fn reassembles_sequence_wrap() {
        let mut r = Reassembler::new(opts(10, 4096));
        let key = test_key();
        let (body, size) = test_frame("wrap.domain.com.");
        let ts = 1_519_536_730_000_000_000i128;

        r.handle(ts, key, seg(0xFFFF_FFF7, true, false, false, &[]));
        let res = r.handle(ts, key, seg(0x0000_0008, false, false, false, &body[16..]));
        assert!(res.outcomes.is_empty());
        let res = r.handle(ts, key, seg(0xFFFF_FFF8, false, false, false, &body[..16]));
        assert_eq!(res.outcomes.len(), 1);
        let event = res.outcomes[0].event.as_ref().expect("event");
        assert_eq!(event.qname, "wrap.domain.com.");
        assert_eq!(event.size, size);
    }

    #[test]
    fn reassembles_retransmit_and_overlap() {
        let mut r = Reassembler::new(opts(10, 4096));
        let key = test_key();
        let (body, _) = test_frame("overlap.domain.com.");
        let ts = 1_519_536_730_000_000_000i128;

        assert!(r
            .handle(ts, key, seg(8100, false, false, false, &body[..15]))
            .outcomes
            .is_empty());
        assert!(r
            .handle(ts, key, seg(8100, false, false, false, &body[..15]))
            .outcomes
            .is_empty());
        let res = r.handle(ts, key, seg(8110, false, false, false, &body[10..]));
        assert_eq!(res.outcomes.len(), 1);
        assert_eq!(
            res.outcomes[0].event.as_ref().unwrap().qname,
            "overlap.domain.com."
        );
    }

    #[test]
    fn fin_with_incomplete_frame_is_truncated() {
        let mut r = Reassembler::new(opts(10, 4096));
        let key = test_key();
        let (body, _) = test_frame("finmid.domain.com.");
        let ts = 1_519_536_730_000_000_000i128;

        r.handle(ts, key, seg(8299, true, false, false, &[]));
        assert!(r
            .handle(ts, key, seg(8300, false, false, false, &body[..5]))
            .outcomes
            .is_empty());
        let res = r.handle(ts, key, seg(8305, false, true, false, &[]));
        assert_eq!(res.outcomes.len(), 1);
        assert!(res.outcomes[0].truncated);
        assert!(res.outcomes[0].event.is_none());
    }

    #[test]
    fn zero_length_frame_is_bad() {
        let mut r = Reassembler::new(opts(10, 4096));
        let key = test_key();
        let ts = 1_519_536_730_000_000_000i128;

        r.handle(ts, key, seg(8399, true, false, false, &[]));
        let res = r.handle(ts, key, seg(8400, false, false, false, b"\x00\x00junk"));
        assert_eq!(res.outcomes.len(), 2);
        assert!(res.outcomes[0].bad);
        assert!(res.outcomes[1].truncated);
    }

    #[test]
    fn pending_bytes_are_bounded() {
        let mut r = Reassembler::new(opts(10, 16));
        let key = test_key();
        let ts = 1_519_536_730_000_000_000i128;

        r.handle(ts, key, seg(100, true, false, false, &[]));
        let res = r.handle(ts, key, seg(200, false, false, false, &[0u8; 20]));
        assert_eq!(res.outcomes.len(), 1);
        assert!(res.outcomes[0].truncated);
        assert!(!r.flows.contains_key(&key));
    }

    #[test]
    fn evicts_oldest_flow() {
        let mut r = Reassembler::new(opts(1, 4096));
        let mut key1 = test_key();
        let mut key2 = key1;
        key2.sport = 40001;
        let ts = 1_519_536_730_000_000_000i128;

        r.handle(ts, key1, seg(100, true, false, false, &[]));
        r.handle(ts, key1, seg(101, false, false, false, &[0, 9, b'x']));
        let res = r.handle(ts + 1_000_000_000, key2, seg(500, true, false, false, &[]));
        assert_eq!(res.outcomes.len(), 1);
        assert!(res.outcomes[0].truncated);
        key1.sport = 40000;
        assert!(!r.flows.contains_key(&key1));
    }
}
