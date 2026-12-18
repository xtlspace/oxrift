mod http;
mod quic;
mod tls;

use std::{borrow::Cow, collections::BTreeMap, ops::RangeInclusive, time::Duration};

use anyhow::{Context, Result, ensure};
use bytes::Bytes;
use ipnet::IpNet;
use proxy_config::{PortSpec, Sniff, SniffMode, SniffProtocol};
use tokio::{
    io::{AsyncRead, AsyncReadExt},
    sync::{OwnedSemaphorePermit, mpsc},
    time::{Instant, timeout_at},
};

use crate::{
    protocol::{Destination, address::Host},
    relay::BufferBudget,
};

const MAX_PREFIX: usize = 32 * 1024;
const CHUNK: usize = 4 * 1024;
const MAX_DATAGRAMS: usize = 8;

#[derive(Debug)]
pub struct Sniffed {
    pub(super) protocol: SniffProtocol,
    pub(super) domain: Option<String>,
    // An ECH extension can also be GREASE. The visible name is safe as
    // a routing hint, but it is not sufficient to retarget the connection.
    pub(super) outer_name: bool,
}

impl Sniffed {
    pub(super) fn http_authority(host: &Host) -> Self {
        Self {
            protocol: SniffProtocol::Http,
            domain: match host {
                Host::Domain(name) => domain(name.as_bytes()),
                Host::Ip(_) => None,
            },
            outer_name: false,
        }
    }
}

enum Probe {
    NeedMore,
    Unknown,
    Found(Sniffed),
}

pub struct Sniffer {
    inbounds: Vec<String>,
    pub(super) mode: SniffMode,
    only_missing_domain: bool,
    timeout: Duration,
    ports: BTreeMap<SniffProtocol, Vec<RangeInclusive<u16>>>,
    skip: Vec<IpNet>,
}

impl Sniffer {
    pub(super) fn compile(config: Sniff) -> Result<Option<Self>> {
        let timeout = config
            .timeout
            .as_deref()
            .map(proxy_config::parse_duration)
            .transpose()
            .context("timeout")?
            .unwrap_or(Duration::from_millis(100));
        ensure!(
            timeout <= Duration::from_secs(5),
            "timeout cannot exceed 5s"
        );
        let protocols = config.protocols.unwrap_or_else(|| {
            use SniffProtocol::{Http, Quic, Tls};
            [(Http, [80, 8080]), (Tls, [443, 8443]), (Quic, [443, 8443])]
                .into_iter()
                .map(|(p, ports)| (p, ports.into_iter().map(PortSpec::Port).collect()))
                .collect()
        });
        ensure!(
            !config.enabled || !protocols.is_empty(),
            "protocols cannot be empty when sniffing is enabled"
        );
        let ports = protocols
            .into_iter()
            .map(|(protocol, specs)| {
                ensure!(
                    !specs.is_empty(),
                    "protocols.{protocol:?} requires at least one port"
                );
                Ok((
                    protocol,
                    super::matcher::port_ranges(specs)
                        .with_context(|| format!("protocols.{protocol:?}"))?,
                ))
            })
            .collect::<Result<_>>()?;
        Ok(config.enabled.then_some(Self {
            inbounds: config.inbounds,
            mode: config.mode,
            only_missing_domain: config.only_missing_domain,
            timeout,
            ports,
            skip: config.skip_destination_cidrs,
        }))
    }

    pub(super) fn applies(
        &self,
        inbound: &str,
        target: &Destination,
        original: Option<std::net::IpAddr>,
    ) -> bool {
        (!self.only_missing_domain || matches!(&target.host, Host::Ip(_)))
            && (self.inbounds.is_empty() || self.inbounds.iter().any(|name| name == inbound))
            && !self
                .skip
                .iter()
                .any(|net| original.is_some_and(|ip| net.contains(&ip.to_canonical())))
    }

    pub(super) fn destination<'a>(
        &self,
        target: &'a Destination,
        sniffed: Option<&Sniffed>,
    ) -> Cow<'a, Destination> {
        if let SniffMode::OverrideDestination = self.mode
            && let Some(Sniffed {
                domain: Some(domain),
                outer_name: false,
                ..
            }) = sniffed
        {
            return Cow::Owned(Destination {
                host: Host::Domain(domain.clone()),
                port: target.port,
            });
        }
        Cow::Borrowed(target)
    }

    pub(super) fn port(&self, protocol: SniffProtocol, port: u16) -> bool {
        self.ports
            .get(&protocol)
            .is_some_and(|ranges| ranges.iter().any(|range| range.contains(&port)))
    }

    pub async fn tcp(
        &self,
        stream: &mut (impl AsyncRead + Unpin + ?Sized),
        port: u16,
        budget: &BufferBudget,
    ) -> (Bytes, Option<Sniffed>) {
        let (http, tls) = (
            self.port(SniffProtocol::Http, port),
            self.port(SniffProtocol::Tls, port),
        );
        if !http && !tls {
            return (Bytes::new(), None);
        }
        let deadline = Instant::now() + self.timeout;
        let mut input = Prefix::default();
        let mut tls_records = tls::Records::default();
        let mut http_offset = 0;
        let mut length = 0;
        let sniffed = loop {
            if length == input.bytes.len() {
                if length == MAX_PREFIX {
                    break None;
                }
                let Ok(permit) = budget.try_packet(CHUNK) else {
                    break None;
                };
                input.permits.push(permit);
                input.bytes.reserve_exact(CHUNK);
                input.bytes.resize(length + CHUNK, 0);
            }
            let Ok(Ok(read)) = timeout_at(deadline, stream.read(&mut input.bytes[length..])).await
            else {
                break None;
            };
            if read == 0 {
                break None;
            }
            length += read;
            let bytes = &input.bytes[..length];
            let result = if tls && bytes[0] == 22 {
                tls_records.probe(bytes, budget)
            } else if http {
                http::request(bytes, &mut http_offset)
            } else {
                Probe::Unknown
            };
            match result {
                Probe::Found(found) => break Some(found),
                Probe::Unknown => break None,
                Probe::NeedMore => {}
            }
        };
        input.bytes.truncate(length);
        let bytes = if input.bytes.is_empty() {
            Bytes::new()
        } else {
            Bytes::from_owner(input)
        };
        (bytes, sniffed)
    }

    pub async fn udp<T>(
        &self,
        receive: &mut mpsc::Receiver<T>,
        payload: impl Fn(&T) -> &[u8],
        port: u16,
        budget: &BufferBudget,
    ) -> (Vec<T>, Option<Sniffed>) {
        let mut pending = Vec::new();
        if !self.port(SniffProtocol::Quic, port) {
            return (pending, None);
        }
        let deadline = Instant::now() + self.timeout;
        let mut parser = None;
        let sniffed = loop {
            if pending.len() == MAX_DATAGRAMS {
                break None;
            }
            let Ok(Some(packet)) = timeout_at(deadline, receive.recv()).await else {
                break None;
            };
            pending.push(packet);
            let data = payload(pending.last().expect("packet just queued"));
            if parser.is_none() {
                parser = quic::Initial::new(data, budget);
            }
            let Some(parser) = &mut parser else {
                break None;
            };
            match parser.datagram(data) {
                Probe::Found(found) => break Some(found),
                Probe::Unknown => break None,
                Probe::NeedMore => {}
            }
        };
        (pending, sniffed)
    }
}

#[derive(Default)]
struct Prefix {
    bytes: Vec<u8>,
    permits: Vec<OwnedSemaphorePermit>,
}

impl AsRef<[u8]> for Prefix {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

fn domain(name: &[u8]) -> Option<String> {
    let name = std::str::from_utf8(name).ok()?;
    let name = name.strip_suffix('.').unwrap_or(name);
    if name.len() > 253 || name.parse::<std::net::IpAddr>().is_ok() {
        return None;
    }
    if !name.split('.').all(|part| {
        !part.is_empty()
            && part.len() <= 63
            && !part.starts_with('-')
            && !part.ends_with('-')
            && part
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    }) {
        return None;
    }
    Some(name.to_ascii_lowercase())
}
