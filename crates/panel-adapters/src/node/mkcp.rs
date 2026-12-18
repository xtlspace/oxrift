use anyhow::{Context, Result, anyhow};
use proxy_config::{Mkcp, MkcpHeader, MkcpMode, SecretValue};
use serde::Deserialize;
use serde_json::Value;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    mode: Option<MkcpMode>,
    mtu: Option<usize>,
    #[serde(alias = "tti")]
    tti_ms: Option<u16>,
    #[serde(alias = "uplinkCapacity")]
    uplink_mb_per_sec: Option<u32>,
    #[serde(alias = "downlinkCapacity")]
    downlink_mb_per_sec: Option<u32>,
    #[serde(alias = "cwndMultiplier")]
    cwnd_multiplier: Option<u8>,
    #[serde(alias = "maxSendingWindow")]
    max_sending_window_bytes: Option<usize>,
    seed: Option<String>,
    header: Option<Header>,
}

#[derive(Deserialize)]
#[serde(untagged, deny_unknown_fields)]
enum Header {
    Name(MkcpHeader),
    Legacy {
        #[serde(rename = "type")]
        name: MkcpHeader,
    },
}

pub(super) fn decode(network: &Value) -> Result<Mkcp> {
    let settings = Settings::deserialize(network)
        .map_err(|_| anyhow!("invalid managed mKCP network_settings"))?;
    let defaults = Mkcp::default();
    let settings = Mkcp {
        mode: settings
            .mode
            .context("managed mKCP requires network_settings.mode")?,
        mtu: settings.mtu.unwrap_or(defaults.mtu),
        tti_ms: settings.tti_ms.unwrap_or(defaults.tti_ms),
        uplink_mb_per_sec: settings
            .uplink_mb_per_sec
            .unwrap_or(defaults.uplink_mb_per_sec),
        downlink_mb_per_sec: settings
            .downlink_mb_per_sec
            .unwrap_or(defaults.downlink_mb_per_sec),
        cwnd_multiplier: settings.cwnd_multiplier.unwrap_or(defaults.cwnd_multiplier),
        max_sending_window_bytes: settings
            .max_sending_window_bytes
            .unwrap_or(defaults.max_sending_window_bytes),
        seed: settings.seed.map(SecretValue::Literal),
        header: match settings.header {
            None => defaults.header,
            Some(Header::Name(name) | Header::Legacy { name }) => name,
        },
    };
    settings.validate()?;
    Ok(settings)
}
