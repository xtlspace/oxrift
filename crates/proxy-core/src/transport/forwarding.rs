use std::net::{IpAddr, SocketAddr};

use anyhow::{Context, Result, ensure};
use http::{HeaderMap, HeaderName};
use proxy_config::TrustedProxies;

#[derive(Default, Clone)]
pub struct Forwarding {
    pub(super) trusted: TrustedProxies,
    pub(super) accept_proxy: bool,
    pub(super) xver: u8,
    headers: Vec<HeaderName>,
}

impl Forwarding {
    pub fn new(
        trusted: TrustedProxies,
        accept_proxy: bool,
        xver: u8,
        headers: Vec<String>,
    ) -> Result<Self> {
        ensure!(xver <= 2, "tls_settings.xver must be 0, 1 or 2");
        ensure!(
            headers.len() <= 32,
            "too many trusted_x_forwarded_for headers"
        );
        let headers = headers
            .iter()
            .map(|value| {
                HeaderName::from_bytes(value.as_bytes())
                    .context("invalid trusted_x_forwarded_for header")
            })
            .collect::<Result<_>>()?;
        Ok(Self {
            trusted,
            accept_proxy,
            xver,
            headers,
        })
    }

    pub fn missing_trusted_proxies(&self) -> bool {
        !self.headers.is_empty() && self.trusted.is_empty()
    }

    pub fn requires_tcp(&self) -> bool {
        self.accept_proxy
    }

    pub(super) fn uses_headers(&self, ip: IpAddr) -> bool {
        !self.headers.is_empty() && self.trusted.contains(ip)
    }

    pub(super) fn client(&self, peer: SocketAddr, headers: &HeaderMap) -> SocketAddr {
        if !self.uses_headers(peer.ip()) {
            return peer;
        }
        for name in &self.headers {
            let mut fields = headers.get_all(name).iter();
            if name == "x-forwarded-for" {
                // Work back from the trusted hop, including repeated XFF fields.
                for field in fields.rev() {
                    let Ok(value) = field.to_str() else {
                        return peer;
                    };
                    for item in value.rsplit(',') {
                        let Some(ip) = address(item) else { return peer };
                        if !self.trusted.contains(ip) {
                            return SocketAddr::new(ip, peer.port());
                        }
                    }
                }
            } else if let Some(field) = fields.next() {
                if fields.next().is_some() {
                    return peer;
                }
                return field
                    .to_str()
                    .ok()
                    .and_then(address)
                    .map_or(peer, |ip| SocketAddr::new(ip, peer.port()));
            }
        }
        peer
    }
}

fn address(value: &str) -> Option<IpAddr> {
    let value = value.trim();
    value
        .parse::<IpAddr>()
        .ok()
        .or_else(|| value.parse::<SocketAddr>().ok().map(|addr| addr.ip()))
        .map(|ip| ip.to_canonical())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accept_proxy_does_not_require_trusted_proxies() {
        assert!(Forwarding::new(TrustedProxies::default(), true, 0, Vec::new()).is_ok());
    }
}
