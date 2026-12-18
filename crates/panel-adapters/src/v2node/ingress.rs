use super::NodeSettings;
use anyhow::{Context, Result, bail};
use serde_json::Value;

fn flag(value: Option<&Value>, field: &str) -> Result<bool> {
    match value {
        None | Some(Value::Null) => Ok(false),
        Some(Value::Bool(b)) => Ok(*b),
        Some(v) if v == 0 || v == "0" || v == "" || v == "false" => Ok(false),
        Some(v) if v == 1 || v == "1" || v == "true" => Ok(true),
        _ => bail!("invalid {field}"),
    }
}

pub(super) fn allowed_sni(node: &NodeSettings) -> Result<Option<Vec<String>>> {
    let settings = &node.tls_settings;
    if node.tls != Some(1)
        || !flag(
            settings.get("reject_unknown_sni"),
            "tls_settings.reject_unknown_sni",
        )?
    {
        return Ok(None);
    }
    let mut names: Vec<String> = match settings.get("server_names") {
        Some(v) if !v.is_null() => {
            serde_json::from_value(v.clone()).context("invalid TLS server_names")?
        }
        _ => Vec::new(),
    };
    if names.is_empty()
        && let Some(name) = settings
            .get("server_name")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
    {
        names.push(name.to_owned());
    }
    Ok(Some(names))
}

pub(super) fn forwarding(
    node: &NodeSettings,
    trusted: proxy_config::TrustedProxies,
    headers: Vec<String>,
) -> Result<proxy_core::transport::Forwarding> {
    let accept = flag(
        node.network_settings.get("acceptProxyProtocol"),
        "network_settings.acceptProxyProtocol",
    )?;
    let version = if node.tls == Some(2) {
        match node.tls_settings.get("xver") {
            None | Some(Value::Null) => 0,
            Some(Value::String(text)) if text.is_empty() => 0,
            Some(Value::String(text)) => text.parse::<u8>().context("invalid tls_settings.xver")?,
            Some(v) => v
                .as_u64()
                .and_then(|n| u8::try_from(n).ok())
                .context("invalid tls_settings.xver")?,
        }
    } else {
        0
    };
    proxy_core::transport::Forwarding::new(trusted, accept, version, headers)
}
