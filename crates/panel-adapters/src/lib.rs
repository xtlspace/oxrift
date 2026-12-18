mod acme;
mod http;
mod node;
pub mod ppanel;
mod routing;
mod users;
mod v2node;
mod xbnode;

use std::{
    collections::{BTreeMap, HashMap},
    future::Future,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    time::Duration,
};

use anyhow::Result;
use proxy_config::{
    Dns, GeoData, MultiplexInbound, Outbound, Routing, Transport, TuicInbound,
    vless_encryption::EncryptionProfile,
};
use proxy_core::users::UserSpec;
use uuid::Uuid;

pub use v2node::V2Node;
pub use xbnode::{MachineNodes, MachineStatus, Usage, Xboard, XboardEvent};

pub enum Update<T> {
    Unchanged,
    Changed { value: T, etag: Option<String> },
}

#[derive(Clone)]
pub struct Node {
    pub listen: SocketAddr,
    pub transport: Transport,
    pub security: NodeSecurity,
    pub protocol: NodeProtocol,
    pub multiplex: Option<MultiplexInbound>,
    pub routing: Option<RoutingPolicy>,
    pub pull_interval: Duration,
    pub push_interval: Duration,
    pub report_min_bytes: u64,
    pub online_min_bytes: u64,
    pub forwarding: proxy_core::transport::Forwarding,
    pub allowed_sni: Option<Vec<String>>,
}

#[derive(Clone)]
pub struct RoutingPolicy {
    pub outbounds: BTreeMap<String, Outbound>,
    pub routing: Routing,
    pub dns: Option<Dns>,
    pub geodata: Option<GeoData>,
}

#[derive(Clone)]
pub struct PemIdentity {
    pub certificate: String,
    pub private_key: String,
}

#[derive(Clone)]
pub enum TlsIdentity {
    Acme(proxy_config::AcmeRequest),
    Pem(PemIdentity),
    SelfSigned { server_names: Vec<String> },
}

#[derive(Clone)]
pub enum NodeSecurity {
    None,
    Tls(TlsIdentity),
    Reality {
        target: String,
        server_names: Vec<String>,
        private_key: String,
        short_ids: Vec<String>,
    },
}

#[derive(Clone)]
pub enum NodeProtocol {
    Trojan,
    Vmess,
    Mieru(proxy_config::MieruInbound),
    Vless {
        decryption: Option<EncryptionProfile>,
        flow: Option<proxy_config::VlessFlow>,
    },
    Hysteria2 {
        send: u64,
        receive: u64,
        ignore_client_bandwidth: bool,
        obfs: Option<String>,
    },
    Tuic(TuicInbound),
    Naive {
        http2: bool,
        http3: Option<proxy_config::Congestion>,
    },
    Anytls {
        padding_scheme: Option<String>,
    },
    Shadowsocks2022 {
        cipher: String,
        server_key: String,
    },
    ShadowsocksAead {
        cipher: String,
    },
}

pub struct UserList {
    pub specs: Vec<UserSpec>,
    pub password_overrides: HashMap<Uuid, String>,
}

pub type PanelFuture<'a, T, E = anyhow::Error> =
    Pin<Box<dyn Future<Output = Result<T, E>> + Send + 'a>>;

pub enum TrafficError {
    NotApplied(anyhow::Error),
    Unconfirmed(anyhow::Error),
}

pub trait Panel: Send + Sync {
    fn node<'a>(&'a self, id: u64, etag: Option<&'a str>) -> PanelFuture<'a, Update<Node>>;
    fn users<'a>(&'a self, id: u64, etag: Option<&'a str>) -> PanelFuture<'a, Update<UserList>>;
    fn traffic<'a>(
        &'a self,
        id: u64,
        data: &'a BTreeMap<u64, [u64; 2]>,
    ) -> PanelFuture<'a, (), TrafficError>;
    fn report_short_connections(&self) -> bool {
        false
    }

    fn device_counts(
        &self,
        _id: u64,
        _interval: Duration,
    ) -> Option<PanelFuture<'_, std::sync::Arc<proxy_core::users::DeviceCounts>>> {
        None
    }
    fn traffic_limits(&self) -> Option<(usize, u64)> {
        None
    }

    fn spool_traffic<'a>(
        &'a self,
        _data: &'a BTreeMap<u64, [u64; 2]>,
    ) -> Option<PanelFuture<'a, ()>> {
        None
    }

    fn online<'a>(&'a self, id: u64, data: &'a BTreeMap<u64, Vec<IpAddr>>) -> PanelFuture<'a, ()>;
}
