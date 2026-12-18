mod response;
mod wire;

use anyhow::{Context, Result, ensure};
use bytes::Bytes;
use http::{Method, Request, Response, StatusCode};
use quinn::Connection;

use crate::protocol::quic::set_brutal_rate;

pub(super) use response::ResponseReader;
pub(super) use wire::write_request;
pub(crate) use wire::{decode_packet, encode_packet};
pub use wire::{read_request, write_response};

const AUTH: &str = "hysteria-auth";
const BANDWIDTH: &str = "hysteria-cc-rx";
const UDP: &str = "hysteria-udp";
const PADDING: &str = "hysteria-padding";
const HY_OK: u16 = 233;

pub type HttpConnection = h3::server::Connection<h3_quinn::Connection, Bytes>;

#[derive(Clone, Copy)]
pub struct ServerBandwidth {
    pub send: u64,
    pub receive: u64,
    pub ignore_client: bool,
}

pub async fn client_auth(
    connection: &Connection,
    password: &str,
    send: u64,
    receive: u64,
) -> Result<bool> {
    let (mut driver, mut requests) =
        h3::client::new(h3_quinn::Connection::new(connection.clone())).await?;
    let authenticate = async {
        let request = Request::builder()
            .method(Method::POST)
            .uri("https://hysteria/auth")
            .header(AUTH, password)
            .header(BANDWIDTH, receive)
            .header(PADDING, padding_header()?)
            .body(())?;
        let mut stream = requests.send_request(request).await?;
        stream.finish().await?;
        let response = stream.recv_response().await?;
        ensure!(
            response.status().as_u16() == HY_OK,
            "Hysteria2 authentication refused"
        );
        let headers = response.headers();
        let receiver = headers
            .get(BANDWIDTH)
            .map(|value| value.to_str())
            .transpose()?
            .unwrap_or("0");
        if receiver != "auto" && send > 0 {
            let peer = receiver
                .parse::<u64>()
                .context("invalid Hysteria2 bandwidth response")?;
            set_brutal_rate(connection, capped(send, peer));
        }
        let udp = headers.get(UDP).is_some_and(|value| value == "true");
        Ok::<_, anyhow::Error>(udp)
    };
    let udp = tokio::select! {
        result = authenticate => result?,
        error = driver.wait_idle() => anyhow::bail!("Hysteria2 HTTP/3 connection closed: {error}"),
    };
    tokio::spawn(async move {
        let _requests = requests;
        driver.wait_idle().await
    });
    Ok(udp)
}

pub async fn server_auth<T, F: std::future::Future<Output = Option<T>>>(
    connection: &Connection,
    bandwidth: ServerBandwidth,
    authenticate: impl Fn(&str) -> F,
) -> Result<(HttpConnection, T)> {
    let mut h3 = h3::server::Connection::new(h3_quinn::Connection::new(connection.clone())).await?;
    while let Some(request) = h3.accept().await? {
        let (request, mut stream) = request.resolve_request().await?;
        let headers = request.headers();
        let credentials = if request.method() == Method::POST
            && request
                .uri()
                .path_and_query()
                .is_some_and(|path| path == "/auth")
            && request
                .uri()
                .authority()
                .is_some_and(|host| host == "hysteria")
        {
            match headers.get(AUTH).and_then(|value| value.to_str().ok()) {
                Some(password) => authenticate(password).await,
                None => None,
            }
        } else {
            None
        };
        if let Some(user) = credentials {
            let peer_rate = headers
                .get(BANDWIDTH)
                .and_then(|rate| rate.to_str().ok())
                .and_then(|value| value.parse::<u64>().ok())
                .unwrap_or(0);
            if !bandwidth.ignore_client && peer_rate > 0 {
                set_brutal_rate(connection, capped(peer_rate, bandwidth.send));
            }
            let receive = if bandwidth.ignore_client {
                "auto".to_owned()
            } else {
                bandwidth.receive.to_string()
            };
            stream
                .send_response(
                    Response::builder()
                        .status(HY_OK)
                        .header(UDP, "true")
                        .header(BANDWIDTH, receive)
                        .header(PADDING, padding_header()?)
                        .body(())?,
                )
                .await?;
            stream.finish().await?;
            return Ok((h3, user));
        }
        stream
            .send_response(Response::builder().status(StatusCode::NOT_FOUND).body(())?)
            .await?;
        stream.finish().await?;
    }
    anyhow::bail!("Hysteria2 connection closed before authentication")
}

fn capped(requested: u64, limit: u64) -> u64 {
    if limit == 0 {
        requested
    } else {
        requested.min(limit)
    }
}

fn padding_header() -> Result<String> {
    Ok(wire::padding::<40>()?
        .iter()
        .map(|byte| char::from(b'a' + byte % 26))
        .collect())
}
