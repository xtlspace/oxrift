use proxy_config::SniffProtocol;
use tokio::sync::OwnedSemaphorePermit;

use crate::relay::BufferBudget;

use super::{MAX_PREFIX, Probe, Sniffed, domain};

#[derive(Default)]
pub(super) struct Records {
    offset: usize,
    hello: Vec<u8>,
    _memory: Option<OwnedSemaphorePermit>,
}

impl Records {
    pub(super) fn probe(&mut self, input: &[u8], budget: &BufferBudget) -> Probe {
        loop {
            let remaining = &input[self.offset..];
            let [kind, major, _, high, low, ..] = remaining else {
                return Probe::NeedMore;
            };
            let length = u16::from_be_bytes([*high, *low]) as usize;
            if *kind != 22 || *major != 3 || length == 0 || length > 16 * 1024 {
                return Probe::Unknown;
            }
            let Some(record) = remaining.get(5..5 + length) else {
                return Probe::NeedMore;
            };
            self.offset += 5 + length;
            if self.hello.is_empty() {
                match client_hello(record, SniffProtocol::Tls) {
                    Probe::NeedMore => {}
                    result => return result,
                }
                let Ok(memory) = budget.try_packet(MAX_PREFIX) else {
                    return Probe::Unknown;
                };
                self._memory = Some(memory);
            }
            if self.hello.len() + record.len() > MAX_PREFIX {
                return Probe::Unknown;
            }
            self.hello.reserve_exact(record.len());
            self.hello.extend_from_slice(record);
            match client_hello(&self.hello, SniffProtocol::Tls) {
                Probe::NeedMore => {}
                result => return result,
            }
        }
    }
}

pub(super) fn client_hello(input: &[u8], protocol: SniffProtocol) -> Probe {
    let [kind, a, b, c, ..] = input else {
        return Probe::NeedMore;
    };
    let length = u32::from_be_bytes([0, *a, *b, *c]) as usize;
    if *kind != 1 || !(41..=MAX_PREFIX - 4).contains(&length) {
        return Probe::Unknown;
    }
    let Some(body) = input.get(4..4 + length) else {
        return Probe::NeedMore;
    };
    parse_hello(body, protocol).map_or(Probe::Unknown, Probe::Found)
}

fn parse_hello(body: &[u8], protocol: SniffProtocol) -> Option<Sniffed> {
    let mut input = Reader(body);
    if input.u8()? != 3 || input.u8()? > 3 {
        return None;
    }
    input.take(32)?;
    if input.vector8()?.len() > 32 {
        return None;
    }
    let suites = input.vector16()?;
    if suites.len() < 2 || !suites.len().is_multiple_of(2) || input.vector8()?.is_empty() {
        return None;
    }
    let mut result = Sniffed {
        protocol,
        domain: None,
        outer_name: false,
    };
    if input.0.is_empty() {
        return Some(result);
    }
    let mut extensions = Reader(input.vector16()?);
    if !input.0.is_empty() {
        return None;
    }
    let mut seen_sni = false;
    while !extensions.0.is_empty() {
        let extension = extensions.u16()?;
        let data = extensions.vector16()?;
        match extension {
            0 if !seen_sni => {
                seen_sni = true;
                let mut extension = Reader(data);
                let mut names = Reader(extension.vector16()?);
                if !extension.0.is_empty() {
                    return None;
                }
                let mut seen_host = false;
                while !names.0.is_empty() {
                    let kind = names.u8()?;
                    let name = names.vector16()?;
                    if kind == 0 {
                        if seen_host {
                            return None;
                        }
                        seen_host = true;
                        result.domain = domain(name);
                    }
                }
            }
            0 => return None,
            0xfe0d => result.outer_name = true,
            _ => {}
        }
    }
    Some(result)
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, size: usize) -> Option<&'a [u8]> {
        let (value, rest) = self.0.split_at_checked(size)?;
        self.0 = rest;
        Some(value)
    }

    fn u8(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }

    fn u16(&mut self) -> Option<u16> {
        Some(u16::from_be_bytes(self.take(2)?.try_into().ok()?))
    }

    fn vector8(&mut self) -> Option<&'a [u8]> {
        let size = self.u8()?;
        self.take(size.into())
    }

    fn vector16(&mut self) -> Option<&'a [u8]> {
        let size = self.u16()?;
        self.take(size.into())
    }
}
