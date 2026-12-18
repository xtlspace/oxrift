use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use futures_util::{SinkExt, StreamExt};
use reqwest::{StatusCode, Url, Version, header};
use serde::Deserialize;
use tokio::time::timeout;
use tokio_tungstenite::{
    WebSocketStream,
    tungstenite::{
        Message,
        handshake::{client::generate_key, derive_accept_key},
        protocol::{Role, WebSocketConfig},
    },
};

use super::{Xboard, decode};

const HANDSHAKE: &str = "api/v2/server/handshake";
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const IDLE_TIMEOUT: Duration = Duration::from_secs(75);

#[derive(Clone, Copy)]
pub enum XboardEvent {
    Ready,
    Nodes,
    Node(u64),
}

#[derive(Deserialize)]
struct Handshake {
    websocket: WebSocket,
}

#[derive(Deserialize)]
struct WebSocket {
    enabled: bool,
    ws_url: Option<String>,
}

#[derive(Deserialize)]
struct Frame<'a> {
    event: &'a str,
    #[serde(default)]
    data: Data,
}

#[derive(Default, Deserialize)]
struct Data {
    machine_id: Option<u64>,
    node_id: Option<u64>,
}

impl Xboard {
    pub async fn watch(&self, mut notify: impl FnMut(XboardEvent) + Send) -> Result<bool> {
        let response = self
            .client
            .post(self.base.join(HANDSHAKE)?)
            .header(header::ACCEPT, "application/json")
            .json(&self.auth(None))
            .send()
            .await
            .map_err(reqwest::Error::without_url)?;
        ensure!(
            response.status() == StatusCode::OK,
            "Xboard handshake HTTP {}",
            response.status()
        );
        let handshake: Handshake = decode(response).await?;
        let Some(url) = handshake
            .websocket
            .ws_url
            .filter(|_| handshake.websocket.enabled)
        else {
            return Ok(false);
        };
        let url = self.websocket_url(&url)?;
        let key = generate_key();
        let expected = derive_accept_key(key.as_bytes());
        let response = timeout(
            HANDSHAKE_TIMEOUT,
            self.client
                .get(url)
                .version(Version::HTTP_11)
                .query(&self.auth(None))
                .header(header::CONNECTION, "Upgrade")
                .header(header::UPGRADE, "websocket")
                .header("Sec-WebSocket-Key", key)
                .header("Sec-WebSocket-Version", "13")
                .send(),
        )
        .await
        .context("Xboard WebSocket upgrade timed out")?
        .map_err(reqwest::Error::without_url)?;
        ensure!(
            response.status() == StatusCode::SWITCHING_PROTOCOLS,
            "Xboard WebSocket upgrade HTTP {}",
            response.status()
        );
        let headers = response.headers();
        ensure!(
            headers
                .get("Sec-WebSocket-Accept")
                .and_then(|value| value.to_str().ok())
                == Some(&expected)
                && headers
                    .get(header::UPGRADE)
                    .and_then(|value| value.to_str().ok())
                    .is_some_and(|value| value.eq_ignore_ascii_case("websocket"))
                && headers
                    .get_all(header::CONNECTION)
                    .iter()
                    .filter_map(|value| value.to_str().ok())
                    .flat_map(|value| value.split(','))
                    .any(|value| value.trim().eq_ignore_ascii_case("upgrade")),
            "Xboard returned an invalid WebSocket upgrade"
        );
        let io = timeout(HANDSHAKE_TIMEOUT, response.upgrade())
            .await
            .context("Xboard WebSocket upgrade timed out")?
            .map_err(reqwest::Error::without_url)?;
        let config = WebSocketConfig::default().max_message_size(Some(16 * 1024 * 1024));
        let mut stream = WebSocketStream::from_raw_socket(io, Role::Client, Some(config)).await;
        let mut authorized = false;
        while let Some(message) = timeout(
            if authorized {
                IDLE_TIMEOUT
            } else {
                HANDSHAKE_TIMEOUT
            },
            stream.next(),
        )
        .await
        .context("Xboard WebSocket peer timed out")?
        {
            match message.context("read Xboard WebSocket frame")? {
                Message::Text(text) => {
                    let frame: Frame<'_> = serde_json::from_str(&text)
                        .map_err(|_| anyhow::anyhow!("invalid Xboard WebSocket event"))?;
                    if !authorized {
                        ensure!(
                            frame.event == "auth.success"
                                && frame.data.machine_id == Some(self.machine_id),
                            "Xboard WebSocket did not authenticate this machine"
                        );
                        authorized = true;
                        notify(XboardEvent::Ready);
                        continue;
                    }
                    match frame.event {
                        "ping" => timeout(
                            HANDSHAKE_TIMEOUT,
                            stream.send(Message::Text(r#"{"event":"pong"}"#.into())),
                        )
                        .await
                        .context("Xboard WebSocket pong timed out")??,
                        "sync.nodes" => notify(XboardEvent::Nodes),
                        "sync.config" | "sync.users" | "sync.user.delta" => {
                            if let Some(id) = frame.data.node_id.filter(|id| *id > 0) {
                                notify(XboardEvent::Node(id));
                            }
                        }
                        "error" => bail!("Xboard WebSocket reported an error"),
                        _ => {}
                    }
                }
                Message::Ping(_) => timeout(HANDSHAKE_TIMEOUT, stream.flush())
                    .await
                    .context("Xboard WebSocket pong timed out")??,
                Message::Close(_) => break,
                _ => {}
            }
        }
        ensure!(authorized, "Xboard WebSocket closed before authentication");
        Ok(true)
    }

    fn websocket_url(&self, url: &str) -> Result<Url> {
        let mut url = Url::parse(url).context("invalid Xboard WebSocket URL")?;
        let scheme = match url.scheme() {
            "wss" => "https",
            "ws" if self.base.scheme() == "http" => "http",
            _ => bail!("Xboard WebSocket requires a compatible ws or wss scheme"),
        };
        ensure!(
            url.host_str().is_some()
                && url.username().is_empty()
                && url.password().is_none()
                && url.fragment().is_none(),
            "invalid Xboard WebSocket host or URL components"
        );
        url.set_scheme(scheme)
            .map_err(|_| anyhow::anyhow!("invalid Xboard WebSocket scheme"))?;
        let query: Vec<_> = url
            .query_pairs()
            .filter(|(name, _)| !matches!(name.as_ref(), "token" | "machine_id" | "node_id"))
            .map(|(name, value)| (name.into_owned(), value.into_owned()))
            .collect();
        url.set_query(None);
        if !query.is_empty() {
            url.query_pairs_mut().extend_pairs(query);
        }
        Ok(url)
    }
}
