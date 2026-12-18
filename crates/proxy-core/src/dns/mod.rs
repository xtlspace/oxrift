mod cache;
mod config;
mod doh;
mod doh3;
mod doq;
mod fake_ip;
mod query;
mod quic;
mod service;
pub mod system;
mod upstream;

pub use fake_ip::{FakeIp, Lease};
pub use service::Service;

use std::{
    collections::BTreeMap,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use anyhow::{Context, Result, anyhow};
use hickory_proto::rr::RecordType;
use proxy_config::{Dns, Outbound};
use tokio::net::{TcpStream, UdpSocket};

use crate::{
    protocol::{
        Destination,
        address::{Host, connect_udp_address},
    },
    routing::{geodata::GeoData, matcher::normalize_domain, rule_sets::RuleSets},
};

use self::{
    cache::{Cache, Work},
    config::{Selection, Settings},
    upstream::domain_name,
};

pub(crate) use upstream::ProxyDial;

const QUERY_TIMEOUT: Duration = Duration::from_secs(3);
const BOOTSTRAP_TIMEOUT: Duration = Duration::from_secs(1);

type ProxyOutbounds = Arc<BTreeMap<String, Arc<dyn ProxyDial>>>;

#[derive(Clone, Default)]
pub struct Resolver {
    state: Option<Arc<State>>,
    proxy: Option<ProxyOutbounds>,
}

#[derive(Clone, Default)]
pub(crate) struct NodeResolver(Option<Arc<State>>);

struct State {
    settings: Settings,
    cache: Arc<Cache>,
}

impl Resolver {
    pub(crate) fn new(
        config: Option<Dns>,
        outbounds: &BTreeMap<String, Outbound>,
        geodata: &Arc<GeoData>,
        rule_sets: &Arc<RuleSets>,
    ) -> Result<Self> {
        let state = config
            .map(|config| {
                let capacity = config.cache.max_entries;
                let settings =
                    Settings::new(config, outbounds, geodata, rule_sets).context("dns")?;
                Ok::<_, anyhow::Error>(Arc::new(State {
                    settings,
                    cache: Arc::new(Cache::new(capacity)),
                }))
            })
            .transpose()?;
        Ok(Self { state, proxy: None })
    }

    pub(crate) fn via_names(&self) -> impl Iterator<Item = &str> {
        self.state
            .iter()
            .flat_map(|state| state.settings.upstreams.iter())
            .filter_map(|nameserver| nameserver.via.as_deref())
    }

    pub(crate) fn with_proxy(mut self, proxies: BTreeMap<String, Arc<dyn ProxyDial>>) -> Self {
        if !proxies.is_empty() {
            self.proxy = Some(Arc::new(proxies));
        }
        self
    }

    pub(crate) fn nodes(&self) -> NodeResolver {
        NodeResolver(self.state.clone())
    }

    pub(crate) async fn tcp(&self, target: &Destination, ipv4: Option<bool>) -> Result<TcpStream> {
        if let Host::Domain(host) = &target.host {
            let mut addresses = self.target_addresses(host, target.port, true).await?;
            if let Some(ipv4) = ipv4 {
                addresses.retain(|addr| addr.is_ipv4() == ipv4);
            }
            return Ok(crate::network::outbound::tcp_any(&addresses).await?);
        }
        Ok(target.connect().await?)
    }

    pub async fn udp(&self, target: &Destination) -> Result<UdpSocket> {
        connect_udp_address(self.udp_address(target).await?).await
    }

    pub async fn udp_address(&self, target: &Destination) -> Result<SocketAddr> {
        self.udp_address_family(target, None).await
    }

    pub(crate) async fn udp_address_family(
        &self,
        target: &Destination,
        ipv4: Option<bool>,
    ) -> Result<SocketAddr> {
        match &target.host {
            Host::Ip(ip) => Ok(SocketAddr::new(*ip, target.port)),
            Host::Domain(host) => self
                .target_addresses(host, target.port, true)
                .await?
                .into_iter()
                .find(|addr| {
                    ipv4.is_none_or(|ipv4| addr.is_ipv4() == ipv4)
                        && crate::network::source::current().allows(addr.ip())
                })
                .context("UDP target not resolved"),
        }
    }

    pub(crate) async fn routing_addresses(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>> {
        self.target_addresses(host, port, false).await
    }

    async fn target_addresses(
        &self,
        host: &str,
        port: u16,
        direct: bool,
    ) -> Result<Vec<SocketAddr>> {
        let resolve = async {
            let Some(state) = &self.state else {
                return system::lookup(host, port).await;
            };
            let domain = normalize_domain(host);
            let selection = state.settings.select(&domain, direct);
            // DNS work ends at dial time. Keep its state out of long-lived IP relays.
            Box::pin(state.addresses(
                host,
                port,
                Some(selection),
                Work::Target,
                self.proxy.clone(),
            ))
            .await
        };
        crate::network::source::Source::default()
            .scope(resolve)
            .await
    }
}

pub(crate) async fn resolve_tunnel(
    domain: &str,
    port: u16,
    servers: &[SocketAddr],
    dial: &dyn ProxyDial,
) -> Result<Vec<SocketAddr>> {
    let first = servers
        .first()
        .context("MASQUE DNS has no reachable resolver")?;
    let upstream = upstream::Endpoint::bootstrap(&format!("udp://{first}"))?;
    let name = domain_name(domain)?;
    let options = upstream::Connectors::default();
    let lookup = |kind| {
        let name = name.clone();
        let upstream = &upstream;
        let options = &options;
        async move {
            tokio::time::timeout(
                QUERY_TIMEOUT,
                upstream.lookup(servers, name, kind, options, Some(dial)),
            )
            .await?
            .map(|answer| answer.addresses)
        }
    };
    let (v4, v6) = tokio::join!(lookup(RecordType::A), lookup(RecordType::AAAA));
    combine(v4, v6, port)
}

impl NodeResolver {
    pub(crate) async fn addresses(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>> {
        if let Ok(ip) = host.parse() {
            anyhow::ensure!(
                crate::network::source::current().allows(ip),
                "sendThrough has no source IP for the proxy server address family"
            );
            return Ok(vec![SocketAddr::new(ip, port)]);
        }
        let resolve = async {
            if let Some(state) = &self.0 {
                return state
                    .addresses(
                        host,
                        port,
                        state.settings.node.as_ref().map(|primary| Selection {
                            primary,
                            fallback: None,
                        }),
                        Work::Node,
                        None,
                    )
                    .await;
            }
            system::lookup(host, port).await
        };
        let source = crate::network::source::current();
        let mut addresses = crate::network::source::Source::default()
            .scope(resolve)
            .await?;
        addresses.retain(|address| source.allows(address.ip()));
        Ok(addresses)
    }

    pub(crate) async fn tcp(&self, host: &str, port: u16) -> Result<TcpStream> {
        if self.0.is_none() {
            return Ok(crate::network::outbound::tcp_host(host, port).await?);
        }
        Ok(crate::network::outbound::tcp_any(&self.addresses(host, port).await?).await?)
    }

    pub(crate) async fn udp_address(&self, host: &str, port: u16) -> Result<SocketAddr> {
        self.addresses(host, port)
            .await?
            .into_iter()
            .next()
            .context("UDP peer not resolved")
    }
}

fn socket_addresses(ips: impl Iterator<Item = IpAddr>, port: u16) -> Vec<SocketAddr> {
    ips.map(|ip| SocketAddr::new(ip, port)).collect()
}

fn combine(
    v4: Result<Arc<[IpAddr]>>,
    v6: Result<Arc<[IpAddr]>>,
    port: u16,
) -> Result<Vec<SocketAddr>> {
    let ips = v4
        .as_deref()
        .unwrap_or_default()
        .iter()
        .chain(v6.as_deref().unwrap_or_default())
        .copied();
    let addresses = socket_addresses(ips, port);
    if addresses.is_empty() {
        return Err(v4
            .err()
            .or_else(|| v6.err())
            .unwrap_or_else(|| anyhow!("no IPv4 or IPv6 address")));
    }
    Ok(addresses)
}
