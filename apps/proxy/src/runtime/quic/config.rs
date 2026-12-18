use std::{
    collections::{BTreeMap, HashMap},
    path::Path,
    sync::Arc,
};

use anyhow::{Context, Result, bail, ensure};
use panel_adapters::{NodeProtocol, PemIdentity};
use proxy_config::{Congestion, LocalUser, Protocol};
use proxy_core::{
    protocol::{hysteria2::ServerBandwidth, quic},
    security::LiveCertificate,
    users::{UserSpec, Users},
};

use super::{Authentication, Inbound, password_id};

pub(in crate::runtime) fn local_config(
    spec: &proxy_config::Inbound,
    group: &BTreeMap<String, LocalUser>,
    users: &Users,
    base: &Path,
    live: Option<&Arc<LiveCertificate>>,
) -> Result<Inbound> {
    quic::validate_transport(&spec.transport)?;
    ensure!(!group.is_empty(), "QUIC user_set is empty");
    let h3 = spec.protocol == Protocol::Hysteria2;
    let mut passwords = HashMap::new();
    let mut specs = Vec::with_capacity(group.len());
    for (i, user) in group.values().enumerate() {
        let password = user
            .password
            .as_ref()
            .context("missing user password")?
            .read(base)?;
        ensure!(!password.is_empty(), "empty user password");
        let uuid = if h3 {
            http::HeaderValue::from_str(&password).context("invalid Hysteria2 password")?;
            password_id(&password)
        } else {
            let uuid = user
                .uuid
                .as_ref()
                .context("missing TUIC user UUID")?
                .read(base)?
                .parse()
                .context("invalid TUIC UUID")?;
            ensure!(
                passwords.insert(uuid, password).is_none(),
                "duplicate TUIC UUID"
            );
            uuid
        };
        specs.push(UserSpec {
            uid: i as u64 + 1,
            uuid,
            flow: None,
            speed_limit: user
                .speed_limit
                .as_deref()
                .map_or(Ok(0), super::super::parse_speed)?,
            device_limit: user.device_limit.unwrap_or(0),
        });
    }
    users.replace(specs)?;
    let (auth, controller, early_data, obfs) = if h3 {
        let settings = spec.hysteria2.clone().unwrap_or_default();
        let [send, receive] = settings.bandwidth.bytes_per_second()?;
        let bandwidth = ServerBandwidth {
            send,
            receive,
            ignore_client: settings.ignore_client_bandwidth,
        };
        (
            Authentication::Hysteria2 {
                managed: false,
                bandwidth,
            },
            Congestion::Bbr,
            false,
            quic::read_obfs(settings.obfs.as_ref(), base)?,
        )
    } else {
        let settings = spec.tuic.unwrap_or_default();
        (
            Authentication::Tuic {
                passwords: Some(passwords),
            },
            settings.congestion_control,
            settings.zero_rtt_handshake,
            None,
        )
    };
    let config =
        quic::server_from_security(&spec.security, base, live, h3, controller, early_data)?;
    Ok(Inbound {
        config,
        obfs,
        authentication: auth,
    })
}

pub(in crate::runtime) fn panel_config(
    protocol: &NodeProtocol,
    tls: Option<&PemIdentity>,
    live: Option<&Arc<LiveCertificate>>,
) -> Result<Option<Inbound>> {
    let (auth, controller, early_data, obfs) = match protocol {
        NodeProtocol::Hysteria2 {
            send,
            receive,
            ignore_client_bandwidth,
            obfs,
        } => {
            let bandwidth = ServerBandwidth {
                send: *send,
                receive: *receive,
                ignore_client: *ignore_client_bandwidth,
            };
            (
                Authentication::Hysteria2 {
                    managed: true,
                    bandwidth,
                },
                Congestion::Bbr,
                false,
                obfs.as_deref().map(std::sync::Arc::from),
            )
        }
        NodeProtocol::Tuic(settings) => (
            Authentication::Tuic { passwords: None },
            settings.congestion_control,
            settings.zero_rtt_handshake,
            None,
        ),
        _ => return Ok(None),
    };
    let h3 = matches!(auth, Authentication::Hysteria2 { .. });
    let config = if let Some(live) = live {
        quic::server_live(live, &[], h3, controller, early_data)?
    } else {
        let Some(pem) = tls else {
            bail!("managed QUIC listeners require TLS");
        };
        quic::server_config(
            pem.certificate.as_bytes(),
            pem.private_key.as_bytes(),
            &[],
            h3,
            controller,
            early_data,
        )?
    };
    Ok(Some(Inbound {
        config,
        obfs,
        authentication: auth,
    }))
}
