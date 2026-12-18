use proxy_config::SniffProtocol;
use rustls::{
    Side,
    crypto::ring::cipher_suite::TLS13_AES_128_GCM_SHA256,
    quic::{DirectionalKeys, Version},
};
use tokio::sync::OwnedSemaphorePermit;

use crate::relay::BufferBudget;

use super::{MAX_PREFIX, Probe, tls};

pub(super) struct Initial {
    version: u32,
    dcid: Vec<u8>,
    keys: DirectionalKeys,
    expected_number: u64,
    packet: Vec<u8>,
    crypto: Crypto,
    _memory: OwnedSemaphorePermit,
}

impl Initial {
    pub(super) fn new(packet: &[u8], budget: &BufferBudget) -> Option<Self> {
        let header = Header::parse(packet)?;
        let version = match header.version {
            1 => Version::V1,
            0x6b33_43cf => Version::V2,
            _ => return None,
        };
        let memory = budget.try_packet(2 * MAX_PREFIX + MAX_PREFIX / 8).ok()?;
        let suite = TLS13_AES_128_GCM_SHA256.tls13()?.quic_suite()?;
        Some(Self {
            version: header.version,
            dcid: header.dcid.to_vec(),
            keys: suite.keys(header.dcid, Side::Server, version).remote,
            expected_number: 0,
            packet: Vec::new(),
            crypto: Crypto::default(),
            _memory: memory,
        })
    }

    pub(super) fn datagram(&mut self, mut datagram: &[u8]) -> Probe {
        while let Some(header) = Header::parse(datagram) {
            let (packet, rest) = datagram.split_at(header.end);
            if header.version != self.version || header.dcid != self.dcid {
                break;
            }
            if self.read_packet(packet, header.number_offset).is_none() {
                return Probe::Unknown;
            }
            match tls::client_hello(
                &self.crypto.bytes[..self.crypto.contiguous],
                SniffProtocol::Quic,
            ) {
                Probe::NeedMore => {}
                result => return result,
            }
            datagram = rest;
        }
        Probe::NeedMore
    }

    fn read_packet(&mut self, packet: &[u8], offset: usize) -> Option<()> {
        self.packet.clear();
        self.packet.reserve_exact(packet.len());
        self.packet.extend_from_slice(packet);
        let mut sample = [0u8; 16];
        sample.copy_from_slice(packet.get(offset + 4..offset + 20)?);
        let (before_number, after_header) = self.packet.split_at_mut(offset);
        let first = before_number.first_mut()?;
        self.keys
            .header
            .decrypt_in_place(&sample, first, after_header.get_mut(..4)?)
            .ok()?;
        if *first & 0x0c != 0 {
            return None;
        }
        let encoded_len = usize::from(*first & 3) + 1;
        let number = after_header[..encoded_len]
            .iter()
            .fold(0, |value, byte| value << 8 | u64::from(*byte));
        let number = decode_number(self.expected_number, number, encoded_len);
        let (header, protected) = self.packet.split_at_mut(offset + encoded_len);
        let frames = self
            .keys
            .packet
            .decrypt_in_place(number, header, protected)
            .ok()?;
        self.expected_number = self.expected_number.max(number + 1);
        self.crypto.read_frames(frames)
    }
}

struct Header<'a> {
    version: u32,
    dcid: &'a [u8],
    number_offset: usize,
    end: usize,
}

impl<'a> Header<'a> {
    fn parse(packet: &'a [u8]) -> Option<Self> {
        let mut reader = Reader(packet);
        let flags = reader.take(1)?[0];
        if flags & 0xc0 != 0xc0 {
            return None;
        }
        let version = u32::from_be_bytes(reader.take(4)?.try_into().ok()?);
        let kind = (flags >> 4) & 3;
        if !matches!((version, kind), (1, 0) | (0x6b33_43cf, 1)) {
            return None;
        }
        let size = reader.take(1)?[0] as usize;
        if !(1..=20).contains(&size) {
            return None;
        }
        let dcid = reader.take(size)?;
        let size = reader.take(1)?[0] as usize;
        if size > 20 {
            return None;
        }
        reader.take(size)?;
        let tokens = reader.length()?;
        reader.take(tokens)?;
        let length = reader.length()?;
        let number_offset = packet.len() - reader.0.len();
        let end = number_offset.checked_add(length)?;
        reader.take(length)?;
        (length >= 20 && end <= MAX_PREFIX).then_some(Self {
            version,
            dcid,
            number_offset,
            end,
        })
    }
}

#[derive(Default)]
struct Crypto {
    bytes: Vec<u8>,
    present: Vec<u8>,
    contiguous: usize,
}

impl Crypto {
    fn read_frames(&mut self, frames: &[u8]) -> Option<()> {
        let mut reader = Reader(frames);
        while !reader.0.is_empty() {
            match reader.varint()? {
                0 => {
                    let length = reader.0.iter().take_while(|byte| **byte == 0).count();
                    reader.take(length)?;
                }
                1 => {}
                ack @ 2..=3 => {
                    reader.varint()?;
                    reader.varint()?;
                    let ranges = reader.length()?;
                    reader.varint()?;
                    for _ in 0..ranges {
                        reader.varint()?;
                        reader.varint()?;
                    }
                    if ack == 3 {
                        for _ in 0..3 {
                            reader.varint()?;
                        }
                    }
                }
                6 => {
                    let offset = reader.length()?;
                    let length = reader.length()?;
                    self.insert(offset, reader.take(length)?)?;
                }
                0x1c => break,
                _ => return None,
            }
        }
        Some(())
    }

    fn insert(&mut self, offset: usize, content: &[u8]) -> Option<()> {
        let end = offset.checked_add(content.len())?;
        if end > MAX_PREFIX {
            return None;
        }
        if end > self.bytes.len() {
            self.bytes.reserve_exact(end - self.bytes.len());
            self.bytes.resize(end, 0);
            let width = end.div_ceil(8);
            self.present.reserve_exact(width - self.present.len());
            self.present.resize(width, 0);
        }
        for (index, byte) in (offset..end).zip(content) {
            let bit = 1 << (index % 8);
            let seen = &mut self.present[index / 8];
            if *seen & bit != 0 && self.bytes[index] != *byte {
                return None;
            }
            *seen |= bit;
            self.bytes[index] = *byte;
        }
        while self.contiguous < self.bytes.len()
            && self.present[self.contiguous / 8] & (1 << (self.contiguous % 8)) != 0
        {
            self.contiguous += 1;
        }
        Some(())
    }
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, size: usize) -> Option<&'a [u8]> {
        let (value, rest) = self.0.split_at_checked(size)?;
        self.0 = rest;
        Some(value)
    }

    fn varint(&mut self) -> Option<u64> {
        let first = *self.0.first()?;
        let bytes = self.take(1 << (first >> 6))?;
        Some(
            bytes[1..]
                .iter()
                .fold(u64::from(first & 63), |value, byte| {
                    value << 8 | u64::from(*byte)
                }),
        )
    }

    fn length(&mut self) -> Option<usize> {
        self.varint()?.try_into().ok()
    }
}

fn decode_number(expected: u64, partial: u64, bytes: usize) -> u64 {
    // RFC 9000 Appendix A.3. Select the encoding nearest the expected packet number.
    let window = 1 << (bytes * 8);
    let half = window / 2;
    let candidate = (expected & !(window - 1)) | partial;
    if candidate + half <= expected && candidate + window < (1 << 62) {
        candidate + window
    } else if candidate > expected + half && candidate >= window {
        candidate - window
    } else {
        candidate
    }
}
