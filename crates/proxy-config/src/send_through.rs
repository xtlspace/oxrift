use std::net::IpAddr;

use ipnet::IpNet;
use serde::{Deserialize, Deserializer, de::Error};

#[derive(Clone, Debug)]
pub enum SendThrough {
    Origin,
    SourceIp,
    Addresses(Vec<IpNet>),
}

impl<'de> Deserialize<'de> for SendThrough {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Input {
            One(String),
            Many(Vec<String>),
        }

        let values = match Input::deserialize(deserializer)? {
            Input::One(value) if value == "origin" => return Ok(Self::Origin),
            Input::One(value) if value == "srcip" => return Ok(Self::SourceIp),
            Input::One(value) => vec![value],
            Input::Many(values) => values,
        };
        if values.is_empty() {
            return Err(D::Error::custom(
                "sendThrough needs at least one IP or CIDR",
            ));
        }
        let addresses = values
            .iter()
            .map(|value| {
                let network = if let Ok(ip) = value.parse::<IpAddr>() {
                    IpNet::from(ip.to_canonical())
                } else {
                    value.parse::<IpNet>().map_err(|_| {
                        D::Error::custom(format!(
                            "invalid sendThrough address {value:?}, expected an IP or CIDR"
                        ))
                    })?
                };
                Ok(network.trunc())
            })
            .collect::<Result<_, D::Error>>()?;
        Ok(Self::Addresses(addresses))
    }
}
