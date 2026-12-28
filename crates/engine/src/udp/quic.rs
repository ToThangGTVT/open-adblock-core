//! Reads the server name of a new QUIC connection so UDP/443 follows the same rules as TLS over
//! TCP. The client's first flight is only obfuscated: its keys derive from the connection ID in
//! the packet itself (RFC 9001 §5.2). Nothing is decrypted beyond the ClientHello, and the
//! datagrams are forwarded exactly as the app sent them.
use crate::tcp::sniff::{client_hello, Parsed};
use rustls::{
    quic::{Keys, Version},
    Side,
};
use std::{
    collections::{BTreeMap, HashMap},
    net::SocketAddr,
    time::{Duration, Instant},
};

type Key = (SocketAddr, SocketAddr);
/// Post-quantum key shares spread a ClientHello over two or three datagrams; the rest is room
/// for retransmissions and 0-RTT data.
const MAX_DATAGRAMS: usize = 8;
const MAX_HELLO: usize = 8192;
const MAX_PENDING: usize = 256;
const MAX_BLOCKED: usize = 1024;
const PENDING_FOR: Duration = Duration::from_secs(10);
/// How long a blocked flow stays blocked after its last datagram.
const BLOCKED_FOR: Duration = Duration::from_secs(30);

/// A flow whose first datagrams have been read.
pub struct Opened {
    /// The SNI, or `None` when this is not a readable QUIC handshake.
    pub domain: Option<String>,
    /// Everything held back so far, in arrival order.
    pub datagrams: Vec<Vec<u8>>,
}

/// UDP/443 flows that have no upstream socket yet.
#[derive(Default)]
pub struct Flows {
    pending: HashMap<Key, Hello>,
    blocked: HashMap<Key, Instant>,
}
impl Flows {
    /// Takes one datagram of a flow without an upstream. `None` means it was held until the
    /// ClientHello is complete, or dropped because the flow is blocked.
    pub fn inspect(&mut self, key: Key, datagram: Vec<u8>) -> Option<Opened> {
        if let Some(at) = self.blocked.get_mut(&key) {
            if at.elapsed() < BLOCKED_FOR {
                *at = Instant::now();
                return None;
            }
            self.blocked.remove(&key);
        }
        let mut hello = self
            .pending
            .remove(&key)
            .filter(|hello| hello.started.elapsed() < PENDING_FOR)
            .unwrap_or_else(Hello::new);
        let domain = match hello.push(datagram) {
            Step::Incomplete => {
                if self.pending.len() >= MAX_PENDING {
                    self.pending
                        .retain(|_, hello| hello.started.elapsed() < PENDING_FOR);
                }
                if self.pending.len() < MAX_PENDING {
                    self.pending.insert(key, hello);
                    return None;
                }
                None
            }
            Step::Domain(domain) => Some(domain),
            Step::Unknown => None,
        };
        Some(Opened {
            domain,
            datagrams: hello.datagrams,
        })
    }
    /// Drops the flow's retransmissions too; the app falls back to TCP or gives up.
    pub fn block(&mut self, key: Key) {
        if self.blocked.len() >= MAX_BLOCKED {
            self.blocked.retain(|_, at| at.elapsed() < BLOCKED_FOR);
        }
        if self.blocked.len() >= MAX_BLOCKED {
            self.blocked.clear();
        }
        self.blocked.insert(key, Instant::now());
    }
    pub fn clear(&mut self) {
        self.pending.clear();
        self.blocked.clear();
    }
}

#[derive(Debug, PartialEq)]
enum Step {
    Incomplete,
    Domain(String),
    Unknown,
}
/// A ClientHello being reassembled from CRYPTO frames, which arrive in any order (Chrome shuffles
/// them on purpose).
struct Hello {
    started: Instant,
    datagrams: Vec<Vec<u8>>,
    fragments: BTreeMap<usize, Vec<u8>>,
}
impl Hello {
    fn new() -> Self {
        Self {
            started: Instant::now(),
            datagrams: vec![],
            fragments: BTreeMap::new(),
        }
    }
    fn push(&mut self, datagram: Vec<u8>) -> Step {
        self.read(&datagram);
        self.datagrams.push(datagram);
        // The first datagram of a connection always carries CRYPTO data.
        if self.fragments.is_empty() {
            return Step::Unknown;
        }
        match self.parse() {
            Step::Incomplete if self.datagrams.len() >= MAX_DATAGRAMS => Step::Unknown,
            step => step,
        }
    }
    fn parse(&self) -> Step {
        let mut bytes: Vec<u8> = vec![];
        for (&offset, data) in &self.fragments {
            if offset > bytes.len() {
                break;
            }
            if let Some(new) = data.get(bytes.len() - offset..) {
                bytes.extend_from_slice(new);
            }
        }
        if bytes.len() < 4 {
            return Step::Incomplete;
        }
        let total = u32::from_be_bytes([0, bytes[1], bytes[2], bytes[3]]) as usize;
        if bytes[0] != 1 || total + 4 > MAX_HELLO {
            return Step::Unknown;
        }
        match bytes.get(4..4 + total).map(client_hello) {
            None => Step::Incomplete,
            Some(Some(Parsed::Tls(domain))) => Step::Domain(domain),
            Some(_) => Step::Unknown,
        }
    }
    /// Walks the packets coalesced in one datagram (RFC 9000 §12.2, §17.2).
    fn read(&mut self, datagram: &[u8]) -> Option<()> {
        let mut rest = datagram;
        while rest.first().is_some_and(|first| first & 0x80 != 0) {
            let mut reader = Reader(rest);
            let kind = (reader.take(1)?[0] >> 4) & 3;
            let (version, initial, retry) = match reader.take(4)? {
                [0, 0, 0, 1] => (Version::V1, 0, 3),
                [0x6b, 0x33, 0x43, 0xcf] => (Version::V2, 1, 0),
                _ => return None,
            };
            if kind == retry {
                return None;
            }
            let length = reader.take(1)?[0] as usize;
            let destination = reader.take(length)?;
            let length = reader.take(1)?[0] as usize;
            reader.take(length)?;
            if kind == initial {
                let token = reader.varint()?;
                reader.take(token)?;
            }
            let length = reader.varint()?;
            let number_at = rest.len() - reader.0.len();
            let end = number_at.checked_add(length)?;
            let packet = rest.get(..end)?;
            if kind == initial {
                let payload = open(packet, number_at, destination, version)?;
                self.frames(&payload);
            }
            rest = &rest[end..];
        }
        Some(())
    }
    fn frames(&mut self, payload: &[u8]) -> Option<()> {
        let mut reader = Reader(payload);
        loop {
            match reader.take(1)?[0] {
                0 | 1 => {} // PADDING, PING
                6 => {
                    let offset = reader.varint()?;
                    let length = reader.varint()?;
                    let data = reader.take(length)?;
                    if offset.checked_add(length)? > MAX_HELLO {
                        return None;
                    }
                    let known = self.fragments.entry(offset).or_default();
                    if known.len() < data.len() {
                        *known = data.to_vec();
                    }
                }
                _ => return None,
            }
        }
    }
}

/// Removes header and packet protection from a client Initial packet.
fn open(packet: &[u8], number_at: usize, destination: &[u8], version: Version) -> Option<Vec<u8>> {
    let suite = rustls::crypto::ring::cipher_suite::TLS13_AES_128_GCM_SHA256
        .tls13()?
        .quic_suite()?;
    let keys: Keys = suite.keys(destination, Side::Server, version);
    let mut packet = packet.to_vec();
    let sample_at = number_at + 4;
    let sample = packet
        .get(sample_at..sample_at + keys.remote.header.sample_len())?
        .to_vec();
    let (first, rest) = packet.split_first_mut()?;
    keys.remote
        .header
        .decrypt_in_place(&sample, first, &mut rest[number_at - 1..number_at + 3])
        .ok()?;
    let header = number_at + (*first & 3) as usize + 1;
    // The first flight's packet numbers are tiny, so the truncated number is the full one.
    let number = packet[number_at..header]
        .iter()
        .fold(0u64, |number, byte| number << 8 | *byte as u64);
    let (header, payload) = packet.split_at_mut(header);
    keys.remote
        .packet
        .decrypt_in_place(number, header, payload)
        .ok()
        .map(|payload| payload.to_vec())
}

struct Reader<'a>(&'a [u8]);
impl<'a> Reader<'a> {
    fn take(&mut self, length: usize) -> Option<&'a [u8]> {
        let (taken, rest) = self.0.split_at_checked(length)?;
        self.0 = rest;
        Some(taken)
    }
    fn varint(&mut self) -> Option<usize> {
        let first = self.take(1)?[0];
        let rest = self.take((1 << (first >> 6)) - 1)?;
        let value = rest.iter().fold((first & 0x3f) as u64, |value, byte| {
            value << 8 | *byte as u64
        });
        usize::try_from(value).ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const V1: [u8; 4] = [0, 0, 0, 1];
    const V2: [u8; 4] = [0x6b, 0x33, 0x43, 0xcf];

    /// A ClientHello padded to more than one datagram, like one with a post-quantum key share.
    fn hello(domain: &str) -> Vec<u8> {
        let name = domain.as_bytes();
        let mut extensions = vec![0xfa, 0xfa]; // unknown extension before the SNI
        extensions.extend(1200u16.to_be_bytes());
        extensions.extend([7; 1200]);
        extensions.extend([0, 0]);
        extensions.extend((name.len() as u16 + 5).to_be_bytes());
        extensions.extend((name.len() as u16 + 3).to_be_bytes());
        extensions.push(0);
        extensions.extend((name.len() as u16).to_be_bytes());
        extensions.extend(name);
        let mut body = vec![3, 3];
        body.extend([0; 32]);
        body.extend([0, 0, 2, 0x13, 1, 1, 0]);
        body.extend((extensions.len() as u16).to_be_bytes());
        body.extend(extensions);
        let mut bytes = vec![1, 0];
        bytes.extend((body.len() as u16).to_be_bytes());
        bytes.extend(body);
        bytes
    }
    fn varint(value: usize) -> [u8; 2] {
        (value as u16 | 0x4000).to_be_bytes()
    }
    fn crypto(hello: &[u8], range: std::ops::Range<usize>) -> Vec<u8> {
        let mut frame = vec![6];
        frame.extend(varint(range.start));
        frame.extend(varint(range.len()));
        frame.extend(&hello[range]);
        frame
    }
    /// Encrypts frames as a client Initial packet with a token and a 2-byte packet number.
    fn initial(version: [u8; 4], number: u16, frames: &[Vec<u8>]) -> Vec<u8> {
        let (kind, v) = if version == V1 {
            (0xc1, Version::V1)
        } else {
            (0xd1, Version::V2)
        };
        let destination = [8, 7, 6, 5, 4, 3, 2, 1];
        let mut payload = frames.concat();
        payload.resize(payload.len().max(64), 0);
        let mut packet = vec![kind];
        packet.extend(version);
        packet.push(8);
        packet.extend(destination);
        packet.extend([2, 9, 9]); // source connection ID
        packet.extend([3, 1, 2, 3]); // token
        packet.extend(varint(2 + payload.len() + 16));
        let number_at = packet.len();
        packet.extend(number.to_be_bytes());
        let keys = rustls::crypto::ring::cipher_suite::TLS13_AES_128_GCM_SHA256
            .tls13()
            .unwrap()
            .quic_suite()
            .unwrap()
            .keys(&destination, Side::Client, v);
        let tag = keys
            .local
            .packet
            .encrypt_in_place(number.into(), &packet, &mut payload)
            .unwrap();
        packet.extend(payload);
        packet.extend(tag.as_ref());
        let sample = packet[number_at + 4..number_at + 20].to_vec();
        let (first, rest) = packet.split_first_mut().unwrap();
        keys.local
            .header
            .encrypt_in_place(&sample, first, &mut rest[number_at - 1..number_at + 1])
            .unwrap();
        packet
    }
    fn key(port: u16) -> Key {
        (
            SocketAddr::from(([172, 19, 0, 1], port)),
            SocketAddr::from(([203, 0, 113, 5], 443)),
        )
    }

    #[test]
    fn shuffled_hello_over_two_datagrams_is_held_then_released_in_order() {
        for version in [V1, V2] {
            let hello = hello("Ads.Example.test");
            let end = hello.len();
            let ping = vec![1, 0, 0];
            let first = initial(
                version,
                1,
                &[
                    crypto(&hello, 900..1100),
                    ping.clone(),
                    crypto(&hello, 0..300),
                ],
            );
            // The rest overlaps what was sent and is split over two coalesced packets.
            let mut second = initial(version, 2, &[crypto(&hello, 1100..end), ping]);
            second.extend(initial(version, 3, &[crypto(&hello, 200..950)]));
            let mut flows = Flows::default();
            assert!(flows.inspect(key(1), first.clone()).is_none());
            assert!(flows.inspect(key(1), first.clone()).is_none(), "resent");
            let opened = flows.inspect(key(1), second.clone()).unwrap();
            assert_eq!(opened.domain.as_deref(), Some("ads.example.test"));
            assert_eq!(opened.datagrams, [first.clone(), first, second]);
            assert!(flows.pending.is_empty());
        }
    }

    #[test]
    fn blocked_flow_stays_blocked_and_others_do_not() {
        let hello = hello("ads.test");
        let packet = initial(V1, 0, &[crypto(&hello, 0..hello.len())]);
        let mut flows = Flows::default();
        assert!(flows.inspect(key(1), packet.clone()).is_some());
        flows.block(key(1));
        assert!(flows.inspect(key(1), packet.clone()).is_none());
        assert!(flows.inspect(key(2), packet).is_some());
    }

    #[test]
    fn unreadable_datagrams_are_released_and_never_panic() {
        let unknown = |datagram: Vec<u8>| {
            let opened = Flows::default()
                .inspect(key(1), datagram.clone())
                .expect("not held");
            assert_eq!(opened.domain, None);
            assert_eq!(opened.datagrams, [datagram]);
        };
        let hello = hello("ads.test");
        let packet = initial(V1, 0, &[crypto(&hello, 0..hello.len())]);
        for end in 0..packet.len() {
            unknown(packet[..end].to_vec());
        }
        for at in 0..packet.len() {
            // Any changed bit fails authentication, or makes it another version or packet type.
            let mut damaged = packet.clone();
            damaged[at] ^= 0x10;
            unknown(damaged);
        }
        for size in 0..1500 {
            unknown(vec![size as u8; size]);
        }
    }

    #[test]
    fn incomplete_hello_is_released_after_a_few_datagrams() {
        let hello = hello("ads.test");
        let packet = initial(V1, 0, &[crypto(&hello, 0..500)]);
        let mut flows = Flows::default();
        for _ in 1..MAX_DATAGRAMS {
            assert!(flows.inspect(key(1), packet.clone()).is_none());
        }
        let opened = flows.inspect(key(1), packet).unwrap();
        assert_eq!(opened.domain, None);
        assert_eq!(opened.datagrams.len(), MAX_DATAGRAMS);
    }
}
