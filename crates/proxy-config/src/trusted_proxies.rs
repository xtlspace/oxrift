use serde::Deserialize;
use std::net::IpAddr;

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(try_from = "Vec<String>")]
pub struct TrustedProxies(Vec<ipnet::IpNet>);

impl TryFrom<Vec<String>> for TrustedProxies {
    type Error = anyhow::Error;

    fn try_from(values: Vec<String>) -> anyhow::Result<Self> {
        anyhow::ensure!(
            values.len() <= 512,
            "trusted_proxies allows at most 512 entries"
        );
        let mut nets = Vec::with_capacity(values.len());
        for value in values {
            let net = value
                .parse::<ipnet::IpNet>()
                .or_else(|_| value.parse::<IpAddr>().map(ipnet::IpNet::from))
                .map_err(|_| anyhow::anyhow!("invalid trusted_proxies IP or CIDR"))?;
            anyhow::ensure!(net.prefix_len() != 0, "trusted_proxies cannot contain /0");
            nets.push(net.trunc());
        }
        Ok(Self(nets))
    }
}

impl TrustedProxies {
    pub fn contains(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        self.0.iter().any(|net| net.contains(&ip))
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}
