use std::collections::BTreeMap;

use anyhow::{Result, ensure};
use proxy_config::{
    Dns, GeoData, GeoSource, Hysteria2Obfs, Outbound, Routing, SecretValue, Security,
};
use serde::{Deserialize, Deserializer, de};

use crate::RoutingPolicy;

pub(super) const FORMATS: &[(&str, &str)] = &[
    ("routing_format", "oxrift-v1"),
    ("dns_format", "oxrift-v1"),
    ("geodata_format", "oxrift-v2"),
];

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NativeRouting {
    schema_version: u32,
    outbounds: BTreeMap<String, Outbound>,
    routing: Routing,
    #[serde(default, deserialize_with = "present")]
    dns: Option<Dns>,
    #[serde(default, deserialize_with = "present")]
    geodata: Option<GeoData>,
}

fn present<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    deserializer: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(deserializer).map(Some)
}

pub(super) fn deserialize<'de, D>(deserializer: D) -> Result<Option<RoutingPolicy>, D::Error>
where
    D: Deserializer<'de>,
{
    // Serde diagnostics can include raw values. Routing responses contain credentials.
    let policy = NativeRouting::deserialize(deserializer)
        .map_err(|_| de::Error::custom("invalid oxrift_routing schema"))?;
    ensure_native_policy(policy)
        .map(Some)
        .map_err(de::Error::custom)
}

fn ensure_native_policy(policy: NativeRouting) -> Result<RoutingPolicy> {
    ensure!(
        policy.schema_version == 1,
        "unsupported oxrift_routing schema_version"
    );
    for (name, outbound) in &policy.outbounds {
        ensure!(
            !name.trim().is_empty(),
            "oxrift_routing outbound name is empty"
        );
        ensure!(
            !uses_local_resources(outbound),
            "oxrift_routing outbounds must use literal credentials and no local certificate files"
        );
    }
    if let Some(geodata) = &policy.geodata {
        for source in [&geodata.geosite, &geodata.geoip].into_iter().flatten() {
            ensure!(
                matches!(source, GeoSource::Remote { .. }),
                "oxrift_routing geodata requires URLs"
            );
        }
    }
    Ok(RoutingPolicy {
        outbounds: policy.outbounds,
        routing: policy.routing,
        dns: policy.dns,
        geodata: policy.geodata,
    })
}

fn uses_local_resources(outbound: &Outbound) -> bool {
    let public_key = match &outbound.security {
        Security::Tls {
            certificate_file,
            ca_file,
            private_key,
            ..
        } if certificate_file.is_some() || ca_file.is_some() || private_key.is_some() => {
            return true;
        }
        Security::Reality {
            private_key: Some(_),
            ..
        } => return true,
        Security::Reality { public_key, .. } => public_key.as_ref(),
        _ => None,
    };
    let obfs_password = outbound
        .hysteria2
        .as_ref()
        .and_then(|settings| settings.obfs.as_ref())
        .map(|Hysteria2Obfs::Salamander { password }| password);
    let mkcp_seed = match &outbound.transport {
        proxy_config::Transport::Mkcp(settings) => settings.seed.as_ref(),
        _ => None,
    };
    [
        outbound.uuid.as_ref(),
        outbound.password.as_ref(),
        outbound.encryption.as_ref(),
        public_key,
        obfs_password,
        mkcp_seed,
        outbound.snell.as_ref().map(|settings| &settings.psk),
        outbound
            .masque
            .as_ref()
            .and_then(|settings| settings.password.as_ref()),
    ]
    .into_iter()
    .any(|secret| matches!(secret, Some(SecretValue::Reference(_))))
}
