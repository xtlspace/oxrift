use std::{
    collections::HashMap,
    convert::Infallible,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use bytes::Bytes;
use http::{Method, Request, Response, StatusCode, header};
use http_body_util::Full;
use hyper::{body::Incoming, server::conn::http1, service::service_fn};
use hyper_util::rt::TokioIo;
use proxy_config::AcmeHttp;
use tokio::{net::TcpListener, sync::OnceCell, task::JoinSet, time::timeout};
use tokio_util::{sync::CancellationToken, task::TaskTracker};

const PATH: &str = "/.well-known/acme-challenge/";

pub(super) struct HttpChallenge {
    listen: Option<SocketAddr>,
    webroot: Option<PathBuf>,
    startup: OnceCell<()>,
    records: Arc<Mutex<HashMap<(String, String), Bytes>>>,
}

impl HttpChallenge {
    pub(super) fn new(settings: AcmeHttp, base: &Path) -> Self {
        Self {
            listen: settings.listen,
            webroot: settings.webroot.map(|path| base.join(path)),
            startup: OnceCell::new(),
            records: Arc::default(),
        }
    }

    pub(super) async fn prepare(
        &self,
        domain: &str,
        token: &str,
        response: &str,
        tasks: &TaskTracker,
        stop: &CancellationToken,
    ) -> Result<HttpLease> {
        ensure!(
            !token.is_empty()
                && token.len() <= 255
                && token
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')),
            "invalid ACME HTTP challenge token"
        );
        if let Some(root) = &self.webroot {
            let dir = root.join(".well-known").join("acme-challenge");
            let file = dir.join(token);
            std::fs::create_dir_all(&dir)?;
            let mut temp = tempfile::NamedTempFile::new_in(&dir)?;
            use std::io::Write;
            temp.write_all(response.as_bytes())?;
            // A separate Web server may run with a different user and must read the response.
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                temp.as_file()
                    .set_permissions(std::fs::Permissions::from_mode(0o644))?;
            }
            temp.persist_noclobber(&file)
                .context("publish ACME challenge in webroot")?;
            return Ok(HttpLease::File(file));
        }
        self.startup
            .get_or_try_init(|| async {
                let primary = self
                    .listen
                    .unwrap_or_else(|| SocketAddr::from((Ipv4Addr::UNSPECIFIED, 80)));
                let listener = TcpListener::bind(primary)
                    .await
                    .with_context(|| format!("bind ACME HTTP listener on {primary}"))?;
                tasks.spawn(serve(listener, self.records.clone(), stop.clone()));
                if self.listen.is_none() {
                    match default_ipv6_listener() {
                        Ok(listener) => {
                            tasks.spawn(serve(listener, self.records.clone(), stop.clone()));
                        }
                        Err(error) => log::debug!("ACME HTTP IPv6 listener: {error:#}"),
                    }
                }
                log::info!("ACME HTTP challenge listener on {primary}");
                Ok::<_, anyhow::Error>(())
            })
            .await?;
        let key = (domain.to_owned(), token.to_owned());
        let mut records = self
            .records
            .lock()
            .expect("ACME HTTP records lock poisoned");
        ensure!(!records.contains_key(&key), "duplicate ACME HTTP challenge");
        records.insert(key.clone(), Bytes::copy_from_slice(response.as_bytes()));
        Ok(HttpLease::Listener {
            records: self.records.clone(),
            key,
        })
    }
}

fn default_ipv6_listener() -> Result<TcpListener> {
    use socket2::{Domain, Socket, Type};
    let socket = Socket::new(Domain::IPV6, Type::STREAM, Some(socket2::Protocol::TCP))?;
    socket.set_only_v6(true)?;
    socket.set_nonblocking(true)?;
    socket.bind(&SocketAddr::from((Ipv6Addr::UNSPECIFIED, 80)).into())?;
    socket.listen(128)?;
    Ok(TcpListener::from_std(socket.into())?)
}

type Responses = Arc<Mutex<HashMap<(String, String), Bytes>>>;

pub(super) enum HttpLease {
    File(PathBuf),
    Listener {
        records: Responses,
        key: (String, String),
    },
}

impl Drop for HttpLease {
    fn drop(&mut self) {
        match self {
            Self::File(path) => {
                if let Err(error) = std::fs::remove_file(path)
                    && error.kind() != std::io::ErrorKind::NotFound
                {
                    log::warn!("remove ACME challenge file: {error}");
                }
            }
            Self::Listener { records, key } => {
                records
                    .lock()
                    .expect("ACME HTTP records lock poisoned")
                    .remove(key);
            }
        }
    }
}

async fn serve(listener: TcpListener, records: Responses, stop: CancellationToken) {
    let mut clients = JoinSet::new();
    loop {
        tokio::select! {
            _ = stop.cancelled() => break,
            _ = clients.join_next(), if !clients.is_empty() => {},
            accepted = listener.accept(), if clients.len() < 128 => {
                match accepted {
                    Ok((stream, _)) => {
                        let records = records.clone();
                        clients.spawn(async move {
                            let service = service_fn(move |request| {
                                std::future::ready(Ok::<_, Infallible>(response(request, &records)))
                            });
                            let _ = timeout(Duration::from_secs(10),
                                http1::Builder::new().keep_alive(false)
                                    .serve_connection(TokioIo::new(stream), service)).await;
                        });
                    }
                    Err(error) => {
                        log::warn!("accept ACME HTTP connection: {error}");
                        tokio::time::sleep(Duration::from_millis(200)).await;
                    }
                }
            }
        }
    }
    clients.shutdown().await;
}

fn response(request: Request<Incoming>, records: &Responses) -> Response<Full<Bytes>> {
    let body = (|| {
        if request.method() != Method::GET || request.uri().query().is_some() {
            return None;
        }
        let token = request.uri().path().strip_prefix(PATH)?;
        let host = request
            .headers()
            .get(header::HOST)?
            .to_str()
            .ok()?
            .parse::<http::uri::Authority>()
            .ok()?;
        let domain = host.host().trim_end_matches('.').to_ascii_lowercase();
        records
            .lock()
            .expect("ACME HTTP records lock poisoned")
            .get(&(domain, token.to_owned()))
            .cloned()
    })();
    let mut response = Response::new(Full::new(body.clone().unwrap_or_default()));
    *response.status_mut() = if body.is_some() {
        StatusCode::OK
    } else {
        StatusCode::NOT_FOUND
    };
    response
}
