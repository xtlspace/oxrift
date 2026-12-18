pub mod geodata;
mod ingress;
mod udp_ingress;
pub use udp_ingress::{UdpPackets, UdpTunnel};
pub(crate) mod matcher;
pub mod rule_sets;
pub mod sniff;
pub use ingress::{TcpIngress, TcpPlan};

use std::{
    borrow::Cow,
    collections::BTreeMap,
    net::{IpAddr, SocketAddr},
    path::Path,
    sync::Arc,
};

use anyhow::{Context, Result, bail, ensure};
use futures_util::future::BoxFuture;
use proxy_config::{
    Dns, MultiplexOutbound, Outbound, PacketEncoding, Protocol, Routing, Security, Transport,
    VlessFlow,
};
use uuid::Uuid;

use crate::{
    Stream,
    dns::{NodeResolver, ProxyDial, Resolver},
    network::source::{Policy, Source},
    protocol::{
        Destination, address::connect_udp_address, anytls, datagram::DatagramLink, mieru, mux,
        quic, shadowsocks, socks5, trojan, uot, vless, vmess, xudp,
    },
    transport::Egress,
};

use self::{
    geodata::GeoData,
    matcher::CompiledRouting,
    rule_sets::RuleSets,
    sniff::{Sniffed, Sniffer},
};

pub struct Router {
    routes: Option<CompiledRouting>,
    sniffer: Option<Sniffer>,
    outbounds: BTreeMap<String, Arc<ConfiguredOutbound>>,
    needs_origin: bool,
    resolver: Resolver,
}

#[derive(Clone, Copy)]
struct RouteTarget<'a> {
    original: &'a Destination,
    destination: &'a Destination,
    ipv4: Option<bool>,
    sniffed: Option<&'a Sniffed>,
}

#[derive(Default)]
struct Selection<'a> {
    name: Option<&'a Arc<str>>,
    outbound: Option<&'a Arc<ConfiguredOutbound>>,
    addresses: Vec<SocketAddr>,
}

pub struct UdpRoute {
    name: Option<Arc<str>>,
    outbound: Option<Arc<ConfiguredOutbound>>,
    source: Source,
    direct_match: Option<SocketAddr>,
    ipv4: Option<bool>,
}

#[derive(Clone, Eq, Hash, PartialEq)]
pub struct UdpSourceKey {
    policy: Option<Arc<Policy>>,
    dynamic_address: Source,
}

impl UdpRoute {
    pub fn name(&self) -> Option<&str> {
        self.name.as_deref()
    }

    pub fn uses_shared_direct_socket(&self) -> bool {
        self.source == Source::default()
            && matches!(
                self.outbound.as_deref().map(|outbound| &outbound.protocol),
                None | Some(RouteOutbound::Direct)
            )
    }

    pub fn source_key(&self) -> UdpSourceKey {
        let policy = self
            .outbound
            .as_ref()
            .and_then(|outbound| outbound.policy.clone());
        // Reattaching XUDP to the same address pool keeps the association's chosen IP.
        let dynamic_address = match policy.as_deref() {
            Some(Policy::Origin | Policy::SourceIp) => self.source,
            _ => Source::default(),
        };
        UdpSourceKey {
            policy,
            dynamic_address,
        }
    }

    pub fn matched_direct_address(&self) -> Option<SocketAddr> {
        self.direct_match
    }

    pub async fn direct_address(
        &self,
        resolver: &Resolver,
        target: &Destination,
    ) -> Result<SocketAddr> {
        self.source
            .scope(async {
                match self.direct_match {
                    Some(address) => Ok(address),
                    None => resolver.udp_address_family(target, self.ipv4).await,
                }
            })
            .await
    }
}

struct ConfiguredOutbound {
    protocol: RouteOutbound,
    policy: Option<Arc<Policy>>,
}

impl ConfiguredOutbound {
    fn source(&self, peer: Option<SocketAddr>) -> std::io::Result<Source> {
        self.policy
            .as_deref()
            .map_or(Ok(Source::default()), |policy| {
                if peer.is_none() && matches!(policy, Policy::Origin) {
                    return Ok(Source::default());
                }
                policy.select(peer.map(|peer| peer.ip()))
            })
    }
}

enum RouteOutbound {
    Direct,
    Reject,
    Socks5(Box<socks5::Client>, Option<uot::Version>),
    Http(Box<crate::protocol::http_proxy::Client>),
    Snell(Box<crate::protocol::snell::Client>),
    Masque(Box<crate::protocol::masque::Client>),
    Naive(Box<crate::protocol::naive::Client>, Option<uot::Version>),
    Mieru(Box<mieru::Client>),
    Vless(Arc<VlessOutbound>, Option<uot::Version>),
    Anytls(Box<anytls::Client>),
    Trojan(Box<TrojanOutbound>),
    Vmess(Arc<VmessOutbound>, Option<uot::Version>),
    Shadowsocks(Box<shadowsocks::Client>, Option<uot::Version>),
    Quic(Box<quic::Client>),
}

struct VmessOutbound {
    server: String,
    port: u16,
    uuid: Uuid,
    cipher: vmess::Cipher,
    transport: Egress,
    xudp_ids: Option<xudp::SessionIds>,
    multiplex: Option<mux::Pool>,
}

impl VmessOutbound {
    async fn tcp(self: &Arc<Self>, target: &Destination) -> Result<Stream> {
        if let Some(pool) = &self.multiplex {
            let outbound = self.clone();
            return pool
                .connect(target, async move {
                    outbound
                        .open(vmess::OutboundCommand::Tcp(&mux::service()))
                        .await
                })
                .await;
        }
        self.open(vmess::OutboundCommand::Tcp(target)).await
    }

    async fn open(&self, command: vmess::OutboundCommand<'_>) -> Result<Stream> {
        let stream = self.transport.connect(&self.server, self.port).await?;
        vmess::connect(stream, self.uuid, self.cipher, command).await
    }

    async fn udp(&self, target: &Destination, association: Option<u64>) -> Result<DatagramLink> {
        if let Some(ids) = &self.xudp_ids {
            let global_id = association.map(|id| ids.destination(id, target));
            let stream = self.open(vmess::OutboundCommand::Xudp).await?;
            return Ok(DatagramLink::Xudp(Box::new(xudp::Datagrams::new(
                stream, global_id,
            ))));
        }
        Ok(DatagramLink::LengthPrefixed {
            stream: self.open(vmess::OutboundCommand::Udp(target)).await?,
            input: Default::default(),
        })
    }
}

struct TrojanOutbound {
    server: String,
    port: u16,
    password: trojan::Password,
    transport: Egress,
}

impl TrojanOutbound {
    async fn open(&self, target: &Destination, udp: bool) -> Result<Stream> {
        let mut stream = self.transport.connect(&self.server, self.port).await?;
        trojan::write_request(&mut stream, &self.password, target, udp).await?;
        Ok(stream)
    }
}

struct VlessOutbound {
    server: String,
    port: u16,
    uuid: Uuid,
    transport: Egress,
    encryption: Option<vless::encryption::Client>,
    xudp_ids: Option<xudp::SessionIds>,
    flow: Option<VlessFlow>,
    multiplex: Option<mux::Pool>,
}

impl VlessOutbound {
    async fn tcp(self: &Arc<Self>, target: &Destination) -> Result<Stream> {
        if let Some(pool) = &self.multiplex {
            let outbound = self.clone();
            return pool
                .connect(target, async move {
                    outbound.open(&mux::service(), vless::Command::Tcp).await
                })
                .await;
        }
        self.open(target, vless::Command::Tcp).await
    }

    async fn open(&self, target: &Destination, command: vless::Command) -> Result<Stream> {
        let stream = if self.flow.is_some() && self.encryption.is_none() {
            self.transport
                .connect_vision(&self.server, self.port)
                .await?
        } else {
            self.transport.connect(&self.server, self.port).await?
        };
        let mut stream = match &self.encryption {
            Some(client) => client.connect(stream).await?,
            None => stream,
        };
        vless::write_request_with_flow(&mut *stream, self.uuid, target, command, self.flow).await?;
        if self.flow.is_some() {
            vless::vision::wrap(stream, self.uuid, true, command == vless::Command::Tcp)
        } else {
            Ok(vless::response_stream(stream))
        }
    }

    async fn udp(&self, target: &Destination, association: Option<u64>) -> Result<DatagramLink> {
        if let Some(ids) = &self.xudp_ids {
            let global_id = association.map(|association| ids.destination(association, target));
            let stream = self.open(target, vless::Command::Xudp).await?;
            return Ok(DatagramLink::Xudp(Box::new(xudp::Datagrams::new(
                stream, global_id,
            ))));
        }
        Ok(DatagramLink::LengthPrefixed {
            stream: self.open(target, vless::Command::Udp).await?,
            input: Default::default(),
        })
    }
}

impl Router {
    pub fn with_dns(
        routes: Option<Routing>,
        outbounds: BTreeMap<String, Outbound>,
        dns: Option<Dns>,
        base: &Path,
        geodata: &Arc<GeoData>,
        rule_sets: &Arc<RuleSets>,
    ) -> Result<Self> {
        let resolver = Resolver::new(dns, &outbounds, geodata, rule_sets)?;
        let mut router = Self::new(routes, outbounds, base, resolver, geodata, rule_sets)?;
        let proxy = router
            .resolver
            .via_names()
            .map(|name| {
                let outbound: Arc<dyn ProxyDial> = router.outbounds[name].clone();
                (name.to_owned(), outbound)
            })
            .collect();
        router.resolver = router.resolver.with_proxy(proxy);
        Ok(router)
    }

    fn new(
        routes: Option<Routing>,
        outbounds: BTreeMap<String, Outbound>,
        base: &Path,
        resolver: Resolver,
        geodata: &Arc<GeoData>,
        rule_sets: &Arc<RuleSets>,
    ) -> Result<Self> {
        if let Some(settings) = &routes {
            settings.validate_outbounds(&outbounds)?;
        }
        let mut routes = routes;
        let sniffer = routes
            .as_mut()
            .and_then(|routing| routing.sniff.take())
            .map(Sniffer::compile)
            .transpose()
            .context("routing.sniff")?
            .flatten();
        let routes = routes
            .map(|routes| CompiledRouting::new(routes, geodata, rule_sets))
            .transpose()?;
        let needs_origin = outbounds.values().any(|outbound| {
            matches!(
                outbound.send_through,
                Some(proxy_config::SendThrough::Origin)
            )
        });
        let outbounds = outbounds
            .into_iter()
            .map(|(name, mut config)| {
                let policy = config
                    .send_through
                    .take()
                    .map(|value| Arc::new(Policy::from(value)));
                ensure!(
                    config.protocol != Protocol::Reject || policy.is_none(),
                    "outbound {name}: sendThrough requires a network connection"
                );
                let protocol = RouteOutbound::new(config, base, resolver.nodes())
                    .with_context(|| format!("outbound {name}"))?;
                Ok((name, Arc::new(ConfiguredOutbound { protocol, policy })))
            })
            .collect::<Result<_>>()?;
        Ok(Self {
            routes,
            sniffer,
            outbounds,
            needs_origin,
            resolver,
        })
    }

    pub fn direct(resolver: Resolver) -> Self {
        Self {
            routes: None,
            sniffer: None,
            outbounds: BTreeMap::new(),
            needs_origin: false,
            resolver,
        }
    }

    pub fn needs_origin(&self) -> bool {
        self.needs_origin
    }

    pub fn sniffer(
        &self,
        inbound: &str,
        target: &Destination,
        original: IpAddr,
    ) -> Option<&Sniffer> {
        self.sniffer
            .as_ref()
            .filter(|sniffer| sniffer.applies(inbound, target, Some(original)))
    }

    fn sniffed_destination<'a>(
        &self,
        target: &'a Destination,
        sniffed: Option<&Sniffed>,
    ) -> Cow<'a, Destination> {
        self.sniffer
            .as_ref()
            .map_or(Cow::Borrowed(target), |sniffer| {
                sniffer.destination(target, sniffed)
            })
    }

    pub fn resolver(&self) -> &Resolver {
        &self.resolver
    }

    pub async fn connect(
        &self,
        inbound: &str,
        source: SocketAddr,
        target: &Destination,
    ) -> Result<Stream> {
        self.connect_family(inbound, source, target, None).await
    }

    pub async fn connect_family(
        &self,
        inbound: &str,
        source: SocketAddr,
        target: &Destination,
        ipv4: Option<bool>,
    ) -> Result<Stream> {
        self.connect_sniffed(inbound, source, target, ipv4, None)
            .await
    }

    pub async fn connect_sniffed(
        &self,
        inbound: &str,
        source: SocketAddr,
        original: &Destination,
        ipv4: Option<bool>,
        sniffed: Option<&Sniffed>,
    ) -> Result<Stream> {
        let destination = self.sniffed_destination(original, sniffed);
        let target = destination.as_ref();
        let Selection {
            outbound,
            addresses,
            ..
        } = self
            .selection(
                inbound,
                source,
                "tcp",
                RouteTarget {
                    original,
                    destination: target,
                    ipv4,
                    sniffed,
                },
            )
            .await?;
        let bind = outbound.map_or(Ok(Source::default()), |outbound| {
            outbound.source(Some(source))
        })?;
        bind.scope(async {
            match outbound
                .map(|outbound| &outbound.protocol)
                .unwrap_or(&RouteOutbound::Direct)
            {
                RouteOutbound::Direct => {
                    let stream = if addresses.is_empty() {
                        self.resolver.tcp(target, ipv4).await?
                    } else {
                        crate::network::outbound::tcp_any(&addresses).await?
                    };
                    stream.set_nodelay(true)?;
                    Ok(Box::new(stream) as Stream)
                }
                RouteOutbound::Reject => bail!("rejected by routing"),
                // Keep the largest protocol handshake out of every long-lived relay future.
                proxy => Box::pin(proxy.connect_tcp(target)).await,
            }
        })
        .await
    }

    pub async fn udp(
        &self,
        inbound: &str,
        source: SocketAddr,
        target: &Destination,
    ) -> Result<DatagramLink> {
        self.udp_for_association(inbound, source, target, None)
            .await
    }

    pub async fn udp_for_association(
        &self,
        inbound: &str,
        source: SocketAddr,
        target: &Destination,
        association: Option<u64>,
    ) -> Result<DatagramLink> {
        let route = self.udp_route(inbound, source, target).await?;
        self.open_udp(route, target, association).await
    }

    pub async fn udp_family(
        &self,
        inbound: &str,
        source: SocketAddr,
        target: &Destination,
        ipv4: Option<bool>,
    ) -> Result<DatagramLink> {
        let route = self
            .select_udp(
                inbound,
                source,
                RouteTarget {
                    original: target,
                    destination: target,
                    ipv4,
                    sniffed: None,
                },
            )
            .await?;
        self.open_udp(route, target, None).await
    }

    pub async fn udp_sniffed(
        &self,
        inbound: &str,
        source: SocketAddr,
        original: Destination,
        ipv4: Option<bool>,
        sniffed: Option<&Sniffed>,
    ) -> Result<(DatagramLink, Destination)> {
        let (route, override_target) = self
            .udp_selection(inbound, source, &original, ipv4, sniffed)
            .await?;
        let target = override_target.unwrap_or(original);
        let link = self.open_udp(route, &target, None).await?;
        Ok((link, target))
    }

    pub async fn udp_selection(
        &self,
        inbound: &str,
        source: SocketAddr,
        original: &Destination,
        ipv4: Option<bool>,
        sniffed: Option<&Sniffed>,
    ) -> Result<(UdpRoute, Option<Destination>)> {
        let destination = self.sniffed_destination(original, sniffed);
        let route = self
            .select_udp(
                inbound,
                source,
                RouteTarget {
                    original,
                    destination: &destination,
                    ipv4,
                    sniffed,
                },
            )
            .await?;
        Ok((
            route,
            match destination {
                Cow::Owned(target) if target != *original => Some(target),
                _ => None,
            },
        ))
    }

    pub async fn udp_route(
        &self,
        inbound: &str,
        source: SocketAddr,
        target: &Destination,
    ) -> Result<UdpRoute> {
        Ok(self
            .udp_selection(inbound, source, target, None, None)
            .await?
            .0)
    }

    async fn select_udp(
        &self,
        inbound: &str,
        source: SocketAddr,
        target: RouteTarget<'_>,
    ) -> Result<UdpRoute> {
        let Selection {
            name,
            outbound,
            addresses,
        } = self.selection(inbound, source, "udp", target).await?;
        let bind = outbound.map_or(Ok(Source::default()), |outbound| {
            outbound.source(Some(source))
        })?;
        let direct_match = match outbound.map(|outbound| &outbound.protocol) {
            Some(RouteOutbound::Reject) => bail!("rejected by routing"),
            None | Some(RouteOutbound::Direct) => {
                let address = addresses
                    .iter()
                    .copied()
                    .find(|address| bind.allows(address.ip()));
                ensure!(
                    addresses.is_empty() || address.is_some(),
                    "sendThrough has no source IP for the matched destination address family"
                );
                address
            }
            Some(_) => None,
        };
        Ok(UdpRoute {
            name: name.cloned(),
            outbound: outbound.cloned(),
            source: bind,
            direct_match,
            ipv4: target.ipv4,
        })
    }

    pub async fn open_udp(
        &self,
        route: UdpRoute,
        target: &Destination,
        association: Option<u64>,
    ) -> Result<DatagramLink> {
        route
            .source
            .scope(async {
                match route.outbound.as_deref().map(|outbound| &outbound.protocol) {
                    None | Some(RouteOutbound::Direct) => Ok(DatagramLink::Direct(
                        connect_udp_address(route.direct_address(&self.resolver, target).await?)
                            .await?,
                    )),
                    Some(proxy) => Box::pin(proxy.connect_udp(target, association)).await,
                }
            })
            .await
    }

    async fn selection(
        &self,
        inbound: &str,
        source: SocketAddr,
        network: &str,
        target: RouteTarget<'_>,
    ) -> Result<Selection<'_>> {
        let Some(settings) = &self.routes else {
            return Ok(Selection::default());
        };
        let choice = settings
            .outbound(inbound, source, network, target, &self.resolver)
            .await;
        let outbound = self
            .outbounds
            .get(choice.outbound.as_ref())
            .context("outbound missing")?;
        Ok(Selection {
            name: Some(choice.outbound),
            outbound: Some(outbound),
            addresses: choice.addresses,
        })
    }
}

impl RouteOutbound {
    async fn connect_tcp(&self, target: &Destination) -> Result<Stream> {
        match self {
            Self::Socks5(client, _) => client.connect(target).await,
            Self::Http(client) => client.connect(target).await,
            Self::Snell(client) => client.connect(target).await,
            Self::Masque(client) => client.connect(target).await,
            Self::Naive(client, _) => client.connect(target).await,
            Self::Mieru(client) => client.connect(target).await,
            Self::Shadowsocks(client, _) => client.connect(target).await,
            Self::Quic(client) => client.connect(target).await,
            Self::Vless(outbound, _) => outbound.tcp(target).await,
            Self::Anytls(client) => client.connect(target).await,
            Self::Trojan(outbound) => outbound.open(target, false).await,
            Self::Vmess(outbound, _) => outbound.tcp(target).await,
            Self::Direct | Self::Reject => bail!("expected a proxy outbound"),
        }
    }

    async fn connect_udp(
        &self,
        target: &Destination,
        association: Option<u64>,
    ) -> Result<DatagramLink> {
        match self {
            Self::Socks5(_, Some(version))
            | Self::Shadowsocks(_, Some(version))
            | Self::Naive(_, Some(version))
            | Self::Vless(_, Some(version))
            | Self::Vmess(_, Some(version)) => {
                let service = uot::service(*version);
                let stream = match self {
                    Self::Vless(outbound, _) => {
                        outbound.open(&service, vless::Command::Tcp).await?
                    }
                    Self::Vmess(outbound, _) => {
                        outbound.open(vmess::OutboundCommand::Tcp(&service)).await?
                    }
                    _ => self.connect_tcp(&service).await?,
                };
                Ok(DatagramLink::Uot(Box::new(
                    uot::Datagrams::open(stream, *version, target).await?,
                )))
            }
            Self::Mieru(client) => Ok(DatagramLink::Mieru(Box::new(client.udp().await?))),
            Self::Socks5(client, None) => Ok(DatagramLink::Socks5(Box::new(client.udp().await?))),
            Self::Snell(client) => Ok(DatagramLink::Snell(Box::new(client.udp().await?))),
            Self::Masque(client) => Ok(DatagramLink::Masque(Box::new(client.udp(target).await?))),
            Self::Shadowsocks(client, None) => {
                Ok(DatagramLink::Shadowsocks(Box::new(client.udp().await?)))
            }
            Self::Quic(client) => Ok(DatagramLink::Quic(Box::new(client.udp().await?))),
            Self::Trojan(outbound) => Ok(DatagramLink::Trojan(Box::new(trojan::Datagrams::new(
                outbound.open(target, true).await?,
            )))),
            Self::Vmess(outbound, None) => outbound.udp(target, association).await,
            Self::Anytls(client) => Ok(DatagramLink::Uot(Box::new(uot::Datagrams::new(
                client.udp(target).await?,
                uot::Version::V2,
            )))),
            Self::Vless(outbound, None) => outbound.udp(target, association).await,
            Self::Naive(_, None) => bail!("Naive UDP requires udp_over_tcp"),
            Self::Http(_) => bail!("HTTP CONNECT supports only TCP"),
            Self::Direct | Self::Reject => bail!("expected a proxy outbound"),
        }
    }

    fn new(config: Outbound, base: &Path, resolver: NodeResolver) -> Result<Self> {
        proxy_config::validate_layers(&config.transport, &config.security)?;
        ensure!(
            config.udp_over_tcp.is_none() || config.protocol.supports_udp_over_tcp(),
            "udp_over_tcp is unsupported for this protocol"
        );
        let uot = config
            .udp_over_tcp
            .and_then(proxy_config::UdpOverTcp::version);
        ensure!(
            matches!(config.protocol, Protocol::Vless | Protocol::Vmess)
                || config.multiplex.is_none(),
            "multiplex requires VLESS or VMess"
        );
        ensure!(
            !matches!(config.transport, Transport::Quic)
                || matches!(
                    config.protocol,
                    Protocol::Vless | Protocol::Trojan | Protocol::Vmess
                ),
            "protocol cannot use the QUIC transport"
        );
        ensure!(
            config.protocol == Protocol::Vless || config.encryption.is_none(),
            "encryption requires VLESS"
        );
        ensure!(
            matches!(config.protocol, Protocol::Vless | Protocol::Vmess)
                || config.packet_encoding.is_none(),
            "packet_encoding requires VLESS or VMess"
        );
        ensure!(
            config.protocol == Protocol::Vless || config.flow.is_none(),
            "flow requires VLESS"
        );
        ensure!(
            config.protocol == Protocol::Hysteria2 || config.hysteria2.is_none(),
            "hysteria2 settings require the Hysteria2 protocol"
        );
        ensure!(
            config.protocol == Protocol::Tuic || config.tuic.is_none(),
            "tuic settings require the TUIC protocol"
        );
        ensure!(
            config.protocol == Protocol::Mieru || config.mieru.is_none(),
            "mieru settings require the Mieru protocol"
        );
        ensure!(
            config.protocol == Protocol::Snell || config.snell.is_none(),
            "snell requires the Snell protocol"
        );
        ensure!(
            config.protocol == Protocol::Masque || config.masque.is_none(),
            "masque requires the MASQUE protocol"
        );
        match config.protocol {
            Protocol::Naive => Ok(Self::Naive(
                Box::new(crate::protocol::naive::Client::new(config, base, resolver)?),
                uot,
            )),
            Protocol::Masque => {
                ensure!(
                    matches!(config.transport, Transport::Raw),
                    "MASQUE selects HTTP/2 or HTTP/3 through TLS ALPN"
                );
                let settings = config
                    .masque
                    .context("masque is required for MASQUE outbounds")?;
                Ok(Self::Masque(Box::new(
                    crate::protocol::masque::Client::new(
                        config.server.context("server is required")?,
                        config.port.context("port is required")?,
                        settings,
                        &config.security,
                        base,
                        resolver,
                    )?,
                )))
            }
            Protocol::Snell => {
                ensure!(
                    matches!(config.transport, Transport::Raw)
                        && matches!(config.security, Security::None),
                    "Snell uses its native TCP transport and encryption"
                );
                let settings = config
                    .snell
                    .context("snell is required for Snell outbounds")?;
                Ok(Self::Snell(Box::new(crate::protocol::snell::Client::new(
                    config.server.context("server is required")?,
                    config.port.context("port is required")?,
                    settings.psk.read(base)?,
                    settings.version,
                    settings.mode,
                    resolver,
                )?)))
            }
            Protocol::Http => Ok(Self::Http(Box::new(
                crate::protocol::http_proxy::Client::new(config, base, resolver)?,
            ))),
            Protocol::Tun | Protocol::Redirect | Protocol::Tproxy => {
                bail!("protocol is only supported for inbounds")
            }
            Protocol::Direct => Ok(Self::Direct),
            Protocol::Reject => Ok(Self::Reject),
            Protocol::Mieru => {
                ensure!(
                    matches!(config.transport, Transport::Raw)
                        && matches!(config.security, Security::None),
                    "Mieru uses its native transport and encryption"
                );
                let name = config.username.context("username is required")?;
                let password = config
                    .password
                    .context("password is required")?
                    .read(base)?;
                let account = mieru::Account::new(name, &password)?;
                Ok(Self::Mieru(Box::new(mieru::Client::new(
                    config.server.context("server is required")?,
                    config.port.context("port is required")?,
                    account,
                    config.mieru.unwrap_or_default(),
                    resolver,
                )?)))
            }
            Protocol::Socks5 => {
                ensure!(
                    matches!(config.transport, Transport::Raw)
                        && matches!(config.security, Security::None),
                    "SOCKS5 outbound uses a direct TCP connection"
                );
                ensure!(
                    config.uuid.is_none() && config.flow.is_none() && config.cipher.is_none(),
                    "invalid SOCKS5 outbound settings"
                );
                let server = config.server.context("server is required")?;
                let port = config.port.context("port is required")?;
                let credentials = match (config.username, config.password) {
                    (Some(name), Some(password)) => Some((name, password.read(base)?)),
                    (None, None) => None,
                    _ => bail!("SOCKS5 username and password must be configured together"),
                };
                Ok(Self::Socks5(
                    Box::new(socks5::Client::new(server, port, credentials, resolver)?),
                    uot,
                ))
            }
            Protocol::Shadowsocks => {
                ensure!(
                    matches!(config.transport, Transport::Raw)
                        && matches!(config.security, Security::None),
                    "Shadowsocks uses its native transport and encryption"
                );
                let server = config.server.context("server is required")?;
                let port = config.port.context("port is required")?;
                let cipher = config.cipher.context("cipher is required")?;
                let password = config
                    .password
                    .context("password is required")?
                    .read(base)?;
                Ok(Self::Shadowsocks(
                    Box::new(shadowsocks::Client::new(
                        &server, port, &cipher, password, resolver,
                    )?),
                    uot,
                ))
            }
            Protocol::Hysteria2 | Protocol::Tuic => {
                Ok(Self::Quic(Box::new(quic_outbound(config, base, resolver)?)))
            }
            Protocol::Vmess => {
                ensure!(
                    uot.is_none() || config.packet_encoding.is_none(),
                    "VMess udp_over_tcp cannot be combined with packet_encoding"
                );
                ensure!(
                    config.flow.is_none() && config.password.is_none(),
                    "VMess uses UUID authentication"
                );
                let server = config.server.context("server is required")?;
                let port = config
                    .port
                    .filter(|&port| port > 0)
                    .context("port is required")?;
                let uuid = config
                    .uuid
                    .context("uuid is required")?
                    .read(base)?
                    .parse()
                    .context("invalid VMess UUID")?;
                let cipher = vmess::Cipher::named(config.cipher.as_deref().unwrap_or("auto"))?;
                let xudp = config.packet_encoding == Some(PacketEncoding::Xudp);
                ensure!(
                    !xudp || cipher != vmess::Cipher::Zero,
                    "VMess XUDP requires a nonzero cipher"
                );
                let xudp_ids = xudp.then(xudp::SessionIds::new).transpose()?;
                let transport =
                    Egress::new(config.transport, &config.security, &server, base, resolver)?;
                let multiplex = multiplex_pool(config.multiplex.as_ref())?;
                Ok(Self::Vmess(
                    Arc::new(VmessOutbound {
                        server,
                        port,
                        uuid,
                        cipher,
                        transport,
                        xudp_ids,
                        multiplex,
                    }),
                    uot,
                ))
            }
            Protocol::Trojan => {
                ensure!(
                    !matches!(config.security, Security::None),
                    "Trojan requires TLS or REALITY"
                );
                ensure!(
                    config.uuid.is_none() && config.flow.is_none() && config.cipher.is_none(),
                    "Trojan uses password authentication"
                );
                let server = config.server.context("server is required")?;
                let port = config
                    .port
                    .filter(|&port| port > 0)
                    .context("port is required")?;
                let password = config
                    .password
                    .context("password is required")?
                    .read(base)?;
                ensure!(!password.is_empty(), "Trojan password is empty");
                let transport =
                    Egress::new(config.transport, &config.security, &server, base, resolver)?;
                Ok(Self::Trojan(Box::new(TrojanOutbound {
                    server,
                    port,
                    transport,
                    password: trojan::password_key(&password),
                })))
            }
            Protocol::Anytls => {
                ensure!(
                    matches!(config.transport, Transport::Raw)
                        && matches!(
                            config.security,
                            Security::Tls { .. } | Security::Reality { .. }
                        ),
                    "AnyTLS requires its native TCP transport and TLS or REALITY"
                );
                ensure!(
                    config.uuid.is_none() && config.flow.is_none() && config.cipher.is_none(),
                    "AnyTLS uses password authentication"
                );
                let server = config.server.context("server is required")?;
                let port = config
                    .port
                    .filter(|&port| port > 0)
                    .context("port is required")?;
                let password = config
                    .password
                    .context("password is required")?
                    .read(base)?;
                let egress =
                    Egress::new(config.transport, &config.security, &server, base, resolver)?;
                Ok(Self::Anytls(Box::new(anytls::Client::new(
                    server, port, egress, &password,
                )?)))
            }
            Protocol::Vless => {
                ensure!(
                    uot.is_none() || (config.flow.is_none() && config.packet_encoding.is_none()),
                    "VLESS udp_over_tcp cannot be combined with flow or packet_encoding"
                );
                if config.flow.is_some() {
                    ensure!(
                        config.packet_encoding != Some(PacketEncoding::Native),
                        "Vision uses XUDP for UDP requests"
                    );
                }
                let server = config.server.context("server is required")?;
                let port = config
                    .port
                    .filter(|&port| port > 0)
                    .context("port is required")?;
                let uuid = config
                    .uuid
                    .context("uuid is required")?
                    .read(base)?
                    .parse()
                    .context("invalid outbound UUID")?;
                let encryption = config
                    .encryption
                    .as_ref()
                    .map(|secret| {
                        let value = secret.read(base)?;
                        proxy_config::vless_encryption::EncryptionProfile::outbound(&value)?
                            .map(vless::encryption::Client::from_profile)
                            .transpose()
                    })
                    .transpose()?
                    .flatten();
                if config.flow.is_some() && encryption.is_none() {
                    ensure!(
                        matches!(config.transport, Transport::Raw)
                            && !matches!(config.security, Security::None),
                        "Vision requires VLESS Encryption or RAW with TLS or REALITY"
                    );
                }
                let transport =
                    Egress::new(config.transport, &config.security, &server, base, resolver)?;
                let packet_encoding = config.packet_encoding.unwrap_or(if config.flow.is_some() {
                    PacketEncoding::Xudp
                } else {
                    PacketEncoding::Native
                });
                let xudp_ids = (packet_encoding == PacketEncoding::Xudp)
                    .then(xudp::SessionIds::new)
                    .transpose()?;
                let multiplex = multiplex_pool(config.multiplex.as_ref())?;
                ensure!(
                    multiplex.is_none() || config.flow.is_none(),
                    "multiplex requires a VLESS account without Vision"
                );
                Ok(Self::Vless(
                    Arc::new(VlessOutbound {
                        server,
                        port,
                        uuid,
                        transport,
                        encryption,
                        xudp_ids,
                        flow: config.flow,
                        multiplex,
                    }),
                    uot,
                ))
            }
        }
    }
}

impl ProxyDial for ConfiguredOutbound {
    fn tcp(&self, target: Destination) -> BoxFuture<'_, Result<Stream>> {
        Box::pin(async move {
            self.source(None)?
                .scope(self.protocol.connect_tcp(&target))
                .await
        })
    }

    fn udp(&self, target: Destination) -> BoxFuture<'_, Result<DatagramLink>> {
        Box::pin(async move {
            self.source(None)?
                .scope(self.protocol.connect_udp(&target, None))
                .await
        })
    }
}

fn multiplex_pool(settings: Option<&MultiplexOutbound>) -> Result<Option<mux::Pool>> {
    settings
        .filter(|settings| settings.enabled)
        .map(mux::Pool::new)
        .transpose()
}

fn quic_outbound(config: Outbound, base: &Path, resolver: NodeResolver) -> Result<quic::Client> {
    quic::validate_transport(&config.transport)?;
    let server = config.server.context("server is required")?;
    let hops = config
        .hysteria2
        .as_ref()
        .map(|settings| quic::PortHops::new(&settings.ports, settings.hop_interval.as_deref()))
        .transpose()?
        .flatten();
    let port = hops
        .as_ref()
        .map(quic::PortHops::first_port)
        .or(config.port)
        .filter(|&port| port > 0)
        .context("port is required")?;
    let password = config
        .password
        .context("password is required")?
        .read(base)?;
    ensure!(!password.is_empty(), "password is empty");
    let (controller, credentials, obfs) = if config.protocol == Protocol::Hysteria2 {
        http::HeaderValue::from_str(&password).context("invalid Hysteria2 password")?;
        let settings = config.hysteria2.unwrap_or_default();
        let [send, receive] = settings.bandwidth.bytes_per_second()?;
        let obfs = quic::read_obfs(settings.obfs.as_ref(), base)?;
        (
            proxy_config::Congestion::Bbr,
            quic::Credentials::Hysteria2 {
                password,
                send,
                receive,
                hops,
            },
            obfs,
        )
    } else {
        let settings = config.tuic.unwrap_or_default();
        let uuid = config
            .uuid
            .context("uuid is required")?
            .read(base)?
            .parse()
            .context("invalid TUIC UUID")?;
        (
            settings.congestion_control,
            quic::Credentials::Tuic {
                uuid,
                password,
                mode: settings.udp_relay_mode,
            },
            None,
        )
    };
    quic::Client::new(
        (server, port),
        &config.security,
        base,
        controller,
        credentials,
        obfs,
        resolver,
    )
}
