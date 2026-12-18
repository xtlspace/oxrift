use std::{collections::BTreeMap, path::Path, sync::Arc};

use anyhow::{Context, Result};
use proxy_config::{LocalUser, NaiveInbound, Security};
use proxy_core::{
    protocol::naive::{Access, Forward, Server},
    users::{UserSpec, Users, synthetic_uid},
};
use tokio_util::sync::CancellationToken;

use super::{
    connections::{NodeState, Shared},
    parse_speed,
};

pub(super) fn local(
    config: Option<NaiveInbound>,
    security: &Security,
    group: &BTreeMap<String, LocalUser>,
    users: &Users,
    base: &Path,
    live: Option<&Arc<proxy_core::security::LiveCertificate>>,
) -> Result<Arc<Server>> {
    let mut credentials = Vec::with_capacity(group.len());
    let mut specs = Vec::with_capacity(group.len());
    for (index, (username, user)) in group.iter().enumerate() {
        let uid = index as u64 + 1;
        let uuid = synthetic_uid(uid);
        let password = user
            .password
            .as_ref()
            .context("Naive user password is required")?
            .read(base)?;
        specs.push(UserSpec {
            uid,
            uuid,
            flow: None,
            speed_limit: user.speed_limit.as_deref().map_or(Ok(0), parse_speed)?,
            device_limit: user.device_limit.unwrap_or(0),
        });
        credentials.push((username.clone(), password, uuid));
    }
    let homepage = config.and_then(|config| config.homepage);
    let server = Server::new(credentials, homepage.as_deref(), security, base, live)?;
    users.replace(specs)?;
    Ok(Arc::new(server))
}

pub(super) fn managed(
    http2: bool,
    http3: Option<proxy_config::Congestion>,
    pem: Option<&panel_adapters::PemIdentity>,
    live: Option<&Arc<proxy_core::security::LiveCertificate>>,
    overrides: Arc<std::collections::HashMap<uuid::Uuid, String>>,
) -> Result<Arc<Server>> {
    let http3 = if let Some(controller) = http3 {
        use proxy_core::protocol::quic;
        let config = if let Some(live) = live {
            quic::server_live(live, &[], false, controller, false)?
        } else {
            let pem = pem.context("managed Naive requires TLS")?;
            quic::server_config(
                pem.certificate.as_bytes(),
                pem.private_key.as_bytes(),
                &[],
                false,
                controller,
                false,
            )?
        };
        Some((config, controller))
    } else {
        None
    };
    Ok(Arc::new(Server::managed(http2, http3, overrides)?))
}

pub(super) fn forward(
    states: tokio::sync::watch::Receiver<Arc<NodeState>>,
    shared: &Shared,
    stop: CancellationToken,
) -> Forward {
    let node = states.borrow().clone();
    Forward {
        inbound: node.name.clone(),
        udp_over_tcp: node.udp_over_tcp,
        current: Arc::new(move || {
            let node = states.borrow();
            if !node.fresh() {
                return None;
            }
            Some(Access {
                server: node.naive.clone()?,
                router: node.router.clone(),
            })
        }),
        users: node.users.clone(),
        permits: shared.permits.clone(),
        budget: shared.budget.clone(),
        handshake: shared.handshake,
        connect: shared.connect,
        idle: shared.idle,
        stop,
    }
}
