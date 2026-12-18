mod client;
mod h1;
mod h2;
mod h2_cancel;
mod h3;
mod padding;
mod preamble;
mod server;
mod site;

use std::net::IpAddr;

use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use http::{HeaderValue, Request, header::PROXY_AUTHORIZATION, uri::Authority};
use proxy_config::Security;

use super::{Destination, address::Host, uot};

pub(crate) use client::Client;
pub use server::{Access, Forward, Server};

const HEADER_LIMIT: usize = 16 * 1024;
const STREAM_LIMIT: u32 = 64;
const PADDING: &str = "padding";

fn versions(security: &Security) -> Result<(bool, bool)> {
    let Security::Tls { alpn, .. } = security else {
        anyhow::bail!("Naive requires TLS");
    };
    let h2 = alpn.iter().any(|value| value == "h2");
    let h3 = alpn.iter().any(|value| value == "h3");
    ensure!(
        alpn.len() == usize::from(h2) + usize::from(h3),
        "Naive ALPN must contain h2, h3, or both without duplicates"
    );
    Ok((h2 || alpn.is_empty(), h3))
}

fn destination(request: &Request<()>) -> Result<Destination> {
    let authority = request
        .uri()
        .authority()
        .context("missing CONNECT authority")?;
    let port = authority
        .port_u16()
        .context("CONNECT authority needs a port")?;
    let host = authority.host();
    ensure!(
        !authority.as_str().contains('@'),
        "unexpected CONNECT user information"
    );
    let unbracketed = host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'));
    let host = match unbracketed.unwrap_or(host).parse::<IpAddr>() {
        Ok(ip) => Host::Ip(ip),
        Err(_) if unbracketed.is_none() && !host.is_empty() => Host::Domain(host.to_owned()),
        Err(_) => anyhow::bail!("invalid CONNECT host"),
    };
    let target = Destination { host, port };
    uot::validate_stream_target(&target)?;
    Ok(target)
}

fn credential(username: &str, password: &str) -> Result<()> {
    ensure!(
        !username.is_empty() && !username.contains(':') && !password.is_empty(),
        "Naive requires a nonempty username without a colon and a nonempty password"
    );
    ensure!(
        !username
            .chars()
            .chain(password.chars())
            .any(char::is_control)
            && username.len() + password.len() <= 1024,
        "invalid Naive credentials"
    );
    Ok(())
}

fn authorization(username: &str, password: &str) -> Result<HeaderValue> {
    credential(username, password)?;
    let mut value: HeaderValue = format!(
        "Basic {}",
        STANDARD.encode(format!("{username}:{password}"))
    )
    .parse()?;
    value.set_sensitive(true);
    Ok(value)
}

fn request(target: &Destination, authorization: &HeaderValue) -> Result<Request<()>> {
    let authority: Authority = target.to_string().parse()?;
    Ok(Request::builder()
        .method(http::Method::CONNECT)
        .uri(authority)
        .header(PROXY_AUTHORIZATION, authorization)
        .header(PADDING, padding::header(false))
        .body(())?)
}
