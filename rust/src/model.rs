//! Transport-neutral types shared by decode, formatting, and output.

use std::net::IpAddr;

/// One DNS message observed on the wire.
///
/// `kind` is `Q` for a query and `R` for a response. `client` is always the
/// querier (for responses this is the packet destination), matching the
/// DNSAuth line contract. `qname` must already be lowercased and carry a
/// trailing dot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event {
    /// UNIX nanoseconds from the capture timestamp.
    pub timestamp_unix_nanos: i128,
    pub kind: char,
    pub client: IpAddr,
    pub server: IpAddr,
    /// 0 = UDP, 1 = TCP.
    pub proto: u8,
    pub opcode: u8,
    pub qtype: u16,
    pub qname: String,
    /// DNS message bytes, excluding the TCP length prefix.
    pub size: usize,
    pub rcode: u8,
}
