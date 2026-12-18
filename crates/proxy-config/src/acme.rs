use std::{
    fmt,
    net::{IpAddr, SocketAddr},
    path::PathBuf,
};

use anyhow::{Result, ensure};
use serde::Deserialize;

use crate::SecretValue;

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AcmeSettings {
    pub email: Option<String>,
    pub directory_url: Option<String>,
    pub http_01: AcmeHttp,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AcmeHttp {
    pub listen: Option<SocketAddr>,
    pub webroot: Option<PathBuf>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
pub enum AcmeChallenge {
    #[serde(rename = "http_01")]
    Http01,
    #[serde(rename = "dns_01")]
    Dns01,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AcmeRequest {
    pub domains: Vec<String>,
    pub challenge: AcmeChallenge,
    pub dns: Option<AcmeDns>,
    #[serde(skip)]
    pub panel_email: Option<String>,
}

#[derive(Clone, Deserialize, PartialEq, Eq)]
#[serde(tag = "provider", rename_all = "snake_case", deny_unknown_fields)]
pub enum AcmeDns {
    Cloudflare {
        api_token: SecretValue,
        zone_api_token: Option<SecretValue>,
    },
}

impl fmt::Debug for AcmeDns {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("Cloudflare").finish_non_exhaustive()
    }
}

impl AcmeRequest {
    pub fn normalized_domains(&self) -> Result<Vec<String>> {
        ensure!(
            (1..=100).contains(&self.domains.len()),
            "ACME requires 1 to 100 domains"
        );
        ensure!(
            (self.challenge == AcmeChallenge::Dns01) == self.dns.is_some(),
            "ACME dns settings are required for dns_01 and apply only to dns_01"
        );
        let mut domains = Vec::with_capacity(self.domains.len());
        for domain in &self.domains {
            let domain = domain.trim().trim_end_matches('.').to_ascii_lowercase();
            let host = if let Some(host) = domain.strip_prefix("*.") {
                ensure!(
                    self.challenge == AcmeChallenge::Dns01,
                    "wildcard certificates require dns_01"
                );
                host
            } else {
                &domain
            };
            ensure!(
                host.contains('.')
                    && domain.len() <= 253
                    && host.parse::<IpAddr>().is_err()
                    && host.split('.').all(|label| {
                        !label.is_empty()
                            && label.len() <= 63
                            && !label.starts_with('-')
                            && !label.ends_with('-')
                            && label
                                .bytes()
                                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
                    }),
                "ACME domains must be DNS names using ASCII or Punycode"
            );
            domains.push(domain);
        }
        domains.sort_unstable();
        domains.dedup();
        Ok(domains)
    }
}
