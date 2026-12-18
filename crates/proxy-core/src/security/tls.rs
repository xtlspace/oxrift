use std::{fs, io::Cursor, path::Path, sync::Arc};

use anyhow::{Context, Result, bail};
use proxy_config::{CertificatePin, Fingerprint, Security, Transport};
use rustls::{ClientConfig, RootCertStore, ServerConfig, pki_types::ServerName};
use shaped_tls::ClientConnection;
use tokio::net::TcpStream;
use tokio_rustls::{TlsAcceptor, TlsConnector};

use super::{
    certificate_pin::PinnedCertificate,
    fingerprint::{self, BrowserHello, NaiveChromeHello},
    shaped_io::TlsStream,
    switchable::{RecordSocket, Switchable},
    trust_anchor_ids,
};
use crate::{Stream, transport::ProxyIo};

#[derive(Clone)]
pub(crate) enum Connector {
    Rustls(TlsConnector),
    Browser(Arc<shaped_tls::ClientConfig>),
}

impl Connector {
    pub async fn connect(
        &self,
        name: ServerName<'static>,
        stream: impl ProxyIo + 'static,
    ) -> Result<Stream> {
        self.connect_and_inspect(name, stream, |_| Ok(()))
            .await
            .map(|(stream, ())| stream)
    }

    pub async fn connect_and_inspect<T>(
        &self,
        name: ServerName<'static>,
        stream: impl ProxyIo + 'static,
        inspect_alpn: impl FnOnce(Option<&[u8]>) -> Result<T>,
    ) -> Result<(Stream, T)> {
        match self {
            Self::Rustls(connector) => {
                let stream = connector.connect(name, stream).await?;
                let negotiated = inspect_alpn(stream.get_ref().1.alpn_protocol())?;
                Ok((Box::new(stream), negotiated))
            }
            Self::Browser(config) => {
                let connection = ClientConnection::new(config.clone(), name)?;
                let mut tls = TlsStream::new(stream, connection);
                tls.handshake().await?;
                let negotiated = inspect_alpn(tls.connection().alpn_protocol())?;
                Ok((Box::new(tls), negotiated))
            }
        }
    }

    pub async fn connect_switchable(
        &self,
        name: ServerName<'static>,
        socket: TcpStream,
    ) -> Result<Stream> {
        let socket = RecordSocket::new(socket);
        match self {
            Self::Rustls(connector) => Ok(Switchable::wrap(connector.connect(name, socket).await?)),
            Self::Browser(config) => {
                let connection = ClientConnection::new(config.clone(), name)?;
                let mut tls = TlsStream::new(socket, connection);
                tls.handshake().await?;
                Ok(Switchable::wrap(tls))
            }
        }
    }
}

pub fn with_alpn(security: &Security, name: &str) -> Security {
    with_alpn_protocols(security, &[name])
}

pub(crate) fn with_alpn_protocols(security: &Security, names: &[&str]) -> Security {
    let mut security = security.clone();
    if let Security::Tls { alpn, .. } = &mut security {
        *alpn = names.iter().map(|name| (*name).to_owned()).collect();
    }
    security
}

fn alpn(configured: &[String], transport: &Transport) -> Vec<Vec<u8>> {
    if !configured.is_empty() {
        return configured
            .iter()
            .map(|value| value.as_bytes().to_vec())
            .collect();
    }
    match transport {
        Transport::H2 { .. } | Transport::Grpc { .. } => vec![b"h2".to_vec()],
        Transport::Ws { .. } | Transport::HttpUpgrade(_) => vec![b"http/1.1".to_vec()],
        Transport::Raw | Transport::Mkcp(_) => Vec::new(),
        Transport::Quic => vec![b"h3".to_vec()],
        Transport::Xhttp(settings) => vec![match settings.http_version {
            proxy_config::HttpVersion::H1 => b"http/1.1".to_vec(),
            proxy_config::HttpVersion::H2 => b"h2".to_vec(),
            proxy_config::HttpVersion::H3 => b"h3".to_vec(),
        }],
    }
}

pub(crate) fn acceptor(
    security: &Security,
    transport: &Transport,
    base: &Path,
    live: Option<&Arc<super::LiveCertificate>>,
) -> Result<Option<TlsAcceptor>> {
    match security {
        Security::None => Ok(None),
        Security::Reality { .. } => bail!("REALITY is not implemented"),
        Security::Tls {
            certificate_file,
            private_key,
            alpn: configured,
            ..
        } => {
            if let Some(live) = live {
                return Ok(Some(accept_live(live, transport, configured)));
            }
            let certificate_file = base.join(
                certificate_file
                    .as_ref()
                    .context("security.certificate_file is required")?,
            );
            let pem = fs::read(&certificate_file)
                .with_context(|| format!("read {}", certificate_file.display()))?;
            let pem_key = private_key
                .as_ref()
                .context("security.private_key is required")?
                .read(base)?;
            Ok(Some(accept_pem(
                &pem,
                pem_key.as_bytes(),
                transport,
                configured,
            )?))
        }
    }
}

pub(crate) fn accept_live(
    live: &Arc<super::LiveCertificate>,
    transport: &Transport,
    configured: &[String],
) -> TlsAcceptor {
    let mut config = server_live(live);
    config.alpn_protocols = alpn(configured, transport);
    TlsAcceptor::from(Arc::new(config))
}

pub(crate) fn server_live(live: &Arc<super::LiveCertificate>) -> ServerConfig {
    ServerConfig::builder()
        .with_no_client_auth()
        .with_cert_resolver(live.clone())
}

pub(crate) fn accept_pem(
    certificate: &[u8],
    key: &[u8],
    transport: &Transport,
    configured: &[String],
) -> Result<TlsAcceptor> {
    let mut config = server_config(certificate, key)?;
    config.alpn_protocols = alpn(configured, transport);
    Ok(TlsAcceptor::from(Arc::new(config)))
}

pub(crate) fn server_config(certificate: &[u8], key: &[u8]) -> Result<ServerConfig> {
    let chain = rustls_pemfile::certs(&mut Cursor::new(certificate))
        .collect::<std::io::Result<Vec<_>>>()?;
    let key = rustls_pemfile::private_key(&mut Cursor::new(key))?.context("no PEM private key")?;
    Ok(ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(chain, key)?)
}

pub(crate) fn client_config(
    ca_file: Option<&Path>,
    pin: Option<CertificatePin>,
    base: &Path,
) -> Result<ClientConfig> {
    let config = ClientConfig::builder();
    let config = match pin {
        Some(pin) => config
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(PinnedCertificate { pin })),
        None => config.with_root_certificates(trust_roots(ca_file, base)?),
    };
    Ok(config.with_no_client_auth())
}

pub(super) fn shaped_client_config_with_ids(
    builder: shaped_tls::ConfigBuilder<shaped_tls::ClientConfig, shaped_tls::WantsVerifier>,
    ca_file: Option<&Path>,
    pin: Option<CertificatePin>,
    base: &Path,
    request_ids: bool,
) -> Result<(shaped_tls::ClientConfig, Vec<u8>)> {
    if let Some(pin) = pin {
        let config = builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(PinnedCertificate { pin }))
            .with_no_client_auth();
        return Ok((config, Vec::new()));
    }
    let roots = trust_roots(ca_file, base)?;
    let ids = if request_ids {
        trust_anchor_ids::requested(&roots)
    } else {
        Vec::new()
    };
    let config = builder
        .with_root_certificates(shaped_tls::RootCertStore { roots: roots.roots })
        .with_no_client_auth();
    Ok((config, ids))
}

fn trust_roots(ca_file: Option<&Path>, base: &Path) -> Result<RootCertStore> {
    let mut roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    if let Some(path) = ca_file {
        let pem = fs::read(base.join(path)).context("read TLS trust certificates")?;
        for cert in rustls_pemfile::certs(&mut Cursor::new(pem)) {
            roots.add(cert?)?;
        }
    }
    Ok(roots)
}

pub(crate) fn connector(
    security: &Security,
    transport: &Transport,
    server: &str,
    base: &Path,
) -> Result<(Option<Connector>, Option<ServerName<'static>>)> {
    connector_with_profile(security, transport, server, base, false)
}

pub(crate) fn naive_connector(
    security: &Security,
    server: &str,
    base: &Path,
) -> Result<(Option<Connector>, Option<ServerName<'static>>)> {
    connector_with_profile(security, &Transport::Raw, server, base, true)
}

fn connector_with_profile(
    security: &Security,
    transport: &Transport,
    server: &str,
    base: &Path,
    naive: bool,
) -> Result<(Option<Connector>, Option<ServerName<'static>>)> {
    match security {
        Security::None => Ok((None, None)),
        Security::Reality { .. } => bail!("REALITY is not implemented"),
        Security::Tls {
            server_name,
            ca_file,
            pinned_peer_cert_sha256,
            alpn: configured,
            ..
        } => {
            let fingerprint = security.fingerprint();
            let name = ServerName::try_from(server_name.as_deref().unwrap_or(server).to_owned())?;
            let mut protocols = alpn(configured, transport);
            let connector = if fingerprint == Fingerprint::Rustls {
                let mut config = client_config(ca_file.as_deref(), *pinned_peer_cert_sha256, base)?;
                config.alpn_protocols = protocols;
                Connector::Rustls(TlsConnector::from(Arc::new(config)))
            } else {
                if protocols.is_empty() {
                    protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
                }
                let builder = shaped_tls::ClientConfig::builder_with_provider(Arc::new(
                    shaped_tls::crypto::aws_lc_rs::default_provider(),
                ))
                .with_safe_default_protocol_versions()?;
                let naive_chrome = naive && fingerprint == Fingerprint::Chrome;
                let (mut config, anchor_ids) = shaped_client_config_with_ids(
                    builder,
                    ca_file.as_deref(),
                    *pinned_peer_cert_sha256,
                    base,
                    naive_chrome,
                )?;
                config.alpn_protocols = protocols;
                fingerprint::configure(&mut config, fingerprint);
                config.client_hello_customizer = Some(if naive_chrome {
                    Arc::new(NaiveChromeHello(anchor_ids))
                } else {
                    Arc::new(BrowserHello(fingerprint))
                });
                Connector::Browser(Arc::new(config))
            };
            Ok((Some(connector), Some(name)))
        }
    }
}
