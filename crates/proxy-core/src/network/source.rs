use std::{
    future::Future,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    ops::RangeInclusive,
};

use ipnet::IpNet;
use proxy_config::SendThrough;
use ring::rand::{SecureRandom, SystemRandom};

tokio::task_local! {
    static SOURCE: Source;
    static ORIGIN: Option<IpAddr>;
}

#[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub(crate) struct Source {
    v4: Option<Ipv4Addr>,
    v6: Option<Ipv6Addr>,
}

#[derive(Debug, Eq, Hash, PartialEq)]
pub(crate) enum Policy {
    Origin,
    SourceIp,
    Pool {
        v4: Vec<RangeInclusive<u128>>,
        v6: Vec<RangeInclusive<u128>>,
    },
}

impl From<SendThrough> for Policy {
    fn from(value: SendThrough) -> Self {
        match value {
            SendThrough::Origin => Self::Origin,
            SendThrough::SourceIp => Self::SourceIp,
            SendThrough::Addresses(networks) => {
                let mut v4 = Vec::new();
                let mut v6 = Vec::new();
                for network in networks {
                    match network {
                        IpNet::V4(network) => {
                            let first = u128::from(u32::from(network.network()));
                            let last = u128::from(u32::from(network.broadcast()));
                            let reserved = u128::from(network.prefix_len() <= 30);
                            v4.push(first + reserved..=last - reserved);
                        }
                        IpNet::V6(network) => {
                            v6.push(u128::from(network.network())..=u128::from(network.broadcast()))
                        }
                    }
                }
                Self::Pool {
                    v4: merge(v4),
                    v6: merge(v6),
                }
            }
        }
    }
}

impl Policy {
    pub(crate) fn select(&self, peer: Option<IpAddr>) -> io::Result<Source> {
        match self {
            Self::Origin => Ok(Source::single(origin())),
            Self::SourceIp => Ok(Source::single(peer)),
            Self::Pool { v4, v6 } => Ok(Source {
                v4: sample(v4)?.map(|value| Ipv4Addr::from(value as u32)),
                v6: sample(v6)?.map(Ipv6Addr::from),
            }),
        }
    }
}

impl Source {
    fn single(ip: Option<IpAddr>) -> Self {
        match ip
            .map(|ip| ip.to_canonical())
            .filter(|ip| !ip.is_unspecified())
        {
            Some(IpAddr::V4(ip)) => Self {
                v4: Some(ip),
                v6: None,
            },
            Some(IpAddr::V6(ip)) => Self {
                v4: None,
                v6: Some(ip),
            },
            None => Self::default(),
        }
    }

    pub(crate) fn allows(self, ip: IpAddr) -> bool {
        self == Self::default()
            || if ip.is_ipv4() {
                self.v4.is_some()
            } else {
                self.v6.is_some()
            }
    }

    pub(crate) fn binding(self, ip: IpAddr) -> io::Result<Option<IpAddr>> {
        if !self.allows(ip) {
            return Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "sendThrough has no source IP for the destination address family",
            ));
        }
        Ok(if ip.is_ipv4() {
            self.v4.map(Into::into)
        } else {
            self.v6.map(Into::into)
        }
        .filter(|ip: &IpAddr| !ip.is_unspecified()))
    }

    pub(crate) fn scope<F: Future>(self, future: F) -> impl Future<Output = F::Output> {
        SOURCE.scope(self, future)
    }
}

pub(crate) struct Cache<T>(lru::LruCache<Source, T>);

impl<T> Cache<T> {
    pub(crate) fn new() -> Self {
        Self(lru::LruCache::unbounded())
    }

    pub(crate) fn get(&mut self, source: &Source) -> Option<&T> {
        self.0.get(source)
    }

    pub(crate) fn put(&mut self, source: Source, value: T) {
        self.0.put(source, value);
        if self.0.len() > 16 {
            self.0.pop_lru();
        }
    }
}

pub(crate) fn current() -> Source {
    SOURCE.try_with(|source| *source).unwrap_or_default()
}

pub(crate) fn origin() -> Option<IpAddr> {
    ORIGIN.try_with(|origin| *origin).unwrap_or_default()
}

pub(crate) fn receive_on<F: Future>(
    ip: Option<IpAddr>,
    future: F,
) -> impl Future<Output = F::Output> {
    ORIGIN.scope(ip, future)
}

fn merge(mut ranges: Vec<RangeInclusive<u128>>) -> Vec<RangeInclusive<u128>> {
    ranges.sort_unstable_by_key(|range| *range.start());
    let mut merged: Vec<RangeInclusive<u128>> = Vec::new();
    for range in ranges {
        if let Some(last) = merged.last_mut()
            && *range.start() <= last.end().saturating_add(1)
        {
            *last = *last.start()..=(*last.end()).max(*range.end());
        } else {
            merged.push(range);
        }
    }
    merged
}

fn sample(ranges: &[RangeInclusive<u128>]) -> io::Result<Option<u128>> {
    if ranges.is_empty() {
        return Ok(None);
    }
    let count = ranges.iter().fold(0u128, |count, range| {
        count
            .wrapping_add(range.end() - range.start())
            .wrapping_add(1)
    });
    let offset = if count == 1 {
        0
    } else {
        let random = SystemRandom::new();
        let mut bytes = [0; 16];
        // A wrapped count of zero represents the full IPv6 address space.
        let threshold = if count == 0 {
            0
        } else {
            count.wrapping_neg() % count
        };
        loop {
            random
                .fill(&mut bytes)
                .map_err(|_| io::Error::other("generate sendThrough address"))?;
            let value = u128::from_ne_bytes(bytes);
            if value >= threshold {
                break if count == 0 { value } else { value % count };
            }
        }
    };
    let mut remaining = offset;
    for range in ranges {
        let span = range.end() - range.start();
        if remaining <= span {
            return Ok(Some(range.start() + remaining));
        }
        remaining -= span + 1;
    }
    unreachable!("offset is within the union of source ranges")
}
