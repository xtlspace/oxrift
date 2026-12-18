use std::{path::Path, sync::Arc, time::Duration};

use anyhow::{Context, Result, ensure};
use futures_util::{StreamExt, stream};
use http::{HeaderValue, Request, Response, header};
use proxy_config::{Fingerprint, Outbound, Transport};
use tokio::{sync::Mutex, time::timeout};
use tokio_util::sync::CancellationToken;

use crate::{Stream, dns::NodeResolver, protocol::quic, security::tls};

use super::{
    Destination, PADDING, authorization, h1, h2 as http2_profile, h3, padding,
    preamble::{ASSET_TIMEOUT, HOME_TIMEOUT, Preamble, USER_AGENT},
    request,
    site::{ASSET_LIMIT, HOME_LIMIT},
    versions,
};

pub(crate) struct Client {
    server: String,
    port: u16,
    authorization: HeaderValue,
    preamble: Preamble,
    resolver: NodeResolver,
    carrier: Carrier,
    session: Mutex<crate::network::source::Cache<Session>>,
}

enum Carrier {
    HttpTls {
        fallback: bool,
        connector: tls::Connector,
        name: rustls::pki_types::ServerName<'static>,
    },
    H3 {
        config: quinn::ClientConfig,
        name: String,
    },
}

#[derive(Clone)]
struct Session {
    kind: SessionKind,
    closed: CancellationToken,
}

#[derive(Clone)]
enum SessionKind {
    H1(Arc<Mutex<Option<Stream>>>),
    H2(http2_profile::Session),
    H3(Arc<h3::Session>),
}

impl Client {
    pub(crate) fn new(config: Outbound, base: &Path, resolver: NodeResolver) -> Result<Self> {
        ensure!(
            matches!(config.transport, Transport::Raw),
            "Naive selects HTTP/2 or HTTP/3 through TLS ALPN"
        );
        let (h2, h3) = versions(&config.security)?;
        ensure!(h2 != h3, "Naive outbound requires one HTTP version");
        let server = config
            .server
            .filter(|value| !value.is_empty())
            .context("server is required")?;
        let port = config.port.unwrap_or(443);
        ensure!(port != 0, "Naive port must be nonzero");
        let username = config.username.context("username is required")?;
        let password = config
            .password
            .context("password is required")?
            .read(base)?;
        let carrier = if h2 {
            let fallback = config.security.fingerprint() == Fingerprint::Chrome;
            let protocols: &[_] = if fallback {
                &["h2", "http/1.1"]
            } else {
                &["h2"]
            };
            let (connector, name) = tls::naive_connector(
                &tls::with_alpn_protocols(&config.security, protocols),
                &server,
                base,
            )?;
            Carrier::HttpTls {
                fallback,
                connector: connector.context("Naive requires TLS")?,
                name: name.context("Naive requires a TLS server name")?,
            }
        } else {
            let (mut config, name) = quic::naive_client_config(&config.security, &server, base)?;
            config.transport_config(h3::transport(true, proxy_config::Congestion::Cubic));
            Carrier::H3 { config, name }
        };
        let preamble = Preamble::new(&config.security, &server, port)?;
        Ok(Self {
            server,
            port,
            authorization: authorization(&username, &password)?,
            preamble,
            resolver,
            carrier,
            session: Mutex::new(crate::network::source::Cache::new()),
        })
    }

    pub(crate) async fn connect(&self, target: &Destination) -> Result<Stream> {
        let request = request(target, &self.authorization)?;
        let (session, resources) = self.session(true).await?;
        match session.open(request.clone(), resources).await {
            Err(error) if session.retire(&error) => {
                let (replacement, _) = self.session(false).await?;
                let result = replacement.open(request, Vec::new()).await;
                if let Err(error) = &result {
                    replacement.retire(error);
                }
                result
            }
            result => result,
        }
    }

    async fn session(&self, preamble: bool) -> Result<(Session, Vec<Request<()>>)> {
        let source = crate::network::source::current();
        let mut cached = self.session.lock().await;
        if let Some(session) = cached.get(&source).filter(|session| session.usable()) {
            return Ok((session.clone(), Vec::new()));
        }
        let closed = CancellationToken::new();
        let kind = timeout(Duration::from_secs(10), async {
            match &self.carrier {
                Carrier::HttpTls {
                    fallback,
                    connector,
                    name,
                } => {
                    let socket = self.resolver.tcp(&self.server, self.port).await?;
                    socket.set_nodelay(true)?;
                    let (stream, http2) = connector
                        .connect_and_inspect(name.clone(), socket, |alpn| match alpn {
                            Some(b"h2") => Ok(true),
                            Some(b"http/1.1") | None if *fallback => Ok(false),
                            _ => anyhow::bail!(
                                "Naive peer did not negotiate an offered HTTP protocol"
                            ),
                        })
                        .await?;
                    if !http2 {
                        return Ok(SessionKind::H1(Arc::new(Mutex::new(Some(stream)))));
                    }
                    let (session, driver) = http2_profile::start(stream).await?;
                    let completion = closed.clone();
                    tokio::spawn(async move {
                        let _ = driver.await;
                        completion.cancel();
                    });
                    Ok::<_, anyhow::Error>(SessionKind::H2(session))
                }
                Carrier::H3 { config, name } => {
                    let session = h3::Session::new(
                        config,
                        name,
                        &self.server,
                        self.port,
                        &self.resolver,
                        closed.clone(),
                    )
                    .await?;
                    Ok(SessionKind::H3(Arc::new(session)))
                }
            }
        })
        .await
        .context("Naive connection timed out")??;
        let session = Session { kind, closed };
        if matches!(session.kind, SessionKind::H1(_)) {
            return Ok((session, Vec::new()));
        }
        let mut resources = Vec::new();
        if preamble
            && let Ok(Ok(response)) = timeout(
                HOME_TIMEOUT,
                session.get(self.preamble.homepage()?, HOME_LIMIT),
            )
            .await
        {
            let (parts, body) = response.into_parts();
            resources = self.preamble.resources(parts, body);
        }
        cached.put(source, session.clone());
        Ok((session, resources))
    }
}

impl Session {
    fn usable(&self) -> bool {
        !self.closed.is_cancelled()
            && match &self.kind {
                SessionKind::H1(_) => false,
                SessionKind::H2(_) => true,
                SessionKind::H3(session) => session.connection.close_reason().is_none(),
            }
    }

    fn retire(&self, error: &anyhow::Error) -> bool {
        let retire = match &self.kind {
            SessionKind::H1(_) => false,
            SessionKind::H2(_) => error.downcast_ref::<h2::Error>().is_some_and(|error| {
                error.is_go_away()
                    || error.is_io()
                    || error.reason().is_none()
                    || error.reason() == Some(h2::Reason::REFUSED_STREAM)
            }),
            SessionKind::H3(_) => h3::retire(error),
        };
        if retire {
            self.closed.cancel();
        }
        retire
    }

    async fn get(&self, request: Request<()>, limit: usize) -> Result<Response<Vec<u8>>> {
        match &self.kind {
            SessionKind::H1(_) => {
                anyhow::bail!("Naive HTTP/1.1 fallbacks use a dedicated TCP tunnel")
            }
            SessionKind::H2(session) => {
                let (response, _) = session
                    .sender
                    .clone()
                    .ready()
                    .await?
                    .send_request(request, true)?;
                let (parts, mut body) = response.await?.into_parts();
                let mut page = Vec::new();
                if parts.status.is_success() {
                    while let Some(data) = body.data().await {
                        let data = data?;
                        ensure!(
                            page.len() + data.len() <= limit,
                            "Naive site response exceeds its size limit"
                        );
                        body.flow_control().release_capacity(data.len())?;
                        page.extend_from_slice(&data);
                    }
                }
                Ok(Response::from_parts(parts, page))
            }
            SessionKind::H3(session) => session.get(request, limit).await,
        }
    }

    fn launch_resources(&self, requests: Vec<Request<()>>) {
        if requests.is_empty() {
            return;
        }
        let session = self.clone();
        tokio::spawn(async move {
            tokio::select! {
                _ = session.closed.cancelled() => {}
                _ = timeout(ASSET_TIMEOUT, stream::iter(requests).for_each_concurrent(None, |request| async {
                    let _ = session.get(request, ASSET_LIMIT).await;
                })) => {}
            }
        });
    }

    async fn open(&self, mut request: Request<()>, resources: Vec<Request<()>>) -> Result<Stream> {
        let after_connect = || self.launch_resources(resources);
        match &self.kind {
            SessionKind::H1(stream) => {
                let stream = stream
                    .lock()
                    .await
                    .take()
                    .context("Naive HTTP/1.1 connection already opened")?;
                h1::open(stream, request).await
            }
            SessionKind::H2(session) => {
                request
                    .headers_mut()
                    .insert(header::USER_AGENT, HeaderValue::from_static(USER_AGENT));
                let (response, output) = session
                    .sender
                    .clone()
                    .ready()
                    .await?
                    .send_request(request, false)?;
                after_connect();
                let response = response.await?;
                ensure!(
                    response.status().is_success(),
                    "Naive peer rejected CONNECT with {}",
                    response.status()
                );
                let enabled = response
                    .headers()
                    .get(PADDING)
                    .is_some_and(|value| !value.is_empty());
                Ok(padding::wrap(
                    session.tunnel(response.into_body(), output),
                    enabled,
                ))
            }
            SessionKind::H3(session) => session.open(request, after_connect).await,
        }
    }
}
