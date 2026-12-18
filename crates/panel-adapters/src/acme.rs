use anyhow::{Context, Result, bail};
use proxy_config::{AcmeChallenge, AcmeDns, AcmeRequest, SecretValue};
use serde_json::Value;

use crate::TlsIdentity;

pub(crate) fn panel_request(
    mode: &str,
    domain: Option<&str>,
    provider: Option<&str>,
    credentials: &Value,
    email: Option<&str>,
) -> Result<TlsIdentity> {
    let challenge = match mode {
        "http" => AcmeChallenge::Http01,
        "dns" => AcmeChallenge::Dns01,
        _ => bail!("unknown panel ACME mode"),
    };
    let dns = if challenge == AcmeChallenge::Dns01 {
        let provider = provider.unwrap_or_default().trim();
        if !provider.eq_ignore_ascii_case("cloudflare") {
            bail!("unsupported panel ACME DNS provider {provider:?}");
        }
        let token = credential(
            credentials,
            &[
                "CF_DNS_API_TOKEN",
                "CLOUDFLARE_DNS_API_TOKEN",
                "CLOUDFLARE_API_TOKEN",
                "CF_API_TOKEN",
            ],
        )
        .context("missing Cloudflare DNS API token")?;
        let zone = credential(
            credentials,
            &["CF_ZONE_API_TOKEN", "CLOUDFLARE_ZONE_API_TOKEN"],
        );
        Some(AcmeDns::Cloudflare {
            api_token: SecretValue::Literal(token),
            zone_api_token: zone.map(SecretValue::Literal),
        })
    } else {
        None
    };
    let domain = domain
        .map(str::trim)
        .filter(|domain| !domain.is_empty())
        .context("panel ACME requires a certificate domain")?;
    let mut request = AcmeRequest {
        domains: vec![domain.to_owned()],
        challenge,
        dns,
        panel_email: email
            .map(str::trim)
            .filter(|email| !email.is_empty())
            .map(str::to_owned),
    };
    request.domains = request.normalized_domains()?;
    Ok(TlsIdentity::Acme(request))
}

fn credential(input: &Value, keys: &[&str]) -> Option<String> {
    for key in keys {
        let value = match input {
            Value::Object(values) => values.get(*key).and_then(Value::as_str),
            Value::String(text) => text.lines().find_map(|line| {
                let line = line.trim();
                let line = line.strip_prefix("export ").unwrap_or(line);
                let (name, value) = line.split_once('=')?;
                (name.trim() == *key).then_some(value)
            }),
            _ => None,
        };
        if let Some(value) = value
            .map(|text| text.trim().trim_matches(['"', '\'']))
            .filter(|text| !text.is_empty())
        {
            return Some(value.to_owned());
        }
    }
    None
}
