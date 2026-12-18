use std::{
    future::poll_fn,
    io,
    net::{Ipv4Addr, Ipv6Addr},
    sync::Arc,
    task::{Poll, ready},
};

use anyhow::Result;
use bytes::{Buf, Bytes};
use h3::error::Code;
use http::{Request, Response};
use http_body_util::BodyExt;
use tokio::{
    sync::{Mutex, mpsc},
    task::JoinSet,
};

use super::IncomingStream;
use crate::{dns::NodeResolver, protocol::quic};

use super::{
    body::{self, Body, Task},
    server::Server,
};

const MAX_HEADER_BYTES: u64 = 16 * 1024;

pub(super) fn serve(
    connection: quinn::Connection,
    server: Arc<Server>,
    output: mpsc::Sender<IncomingStream>,
) {
    tokio::spawn(async move {
        let _ = drive(connection, server, output).await;
    });
}

async fn drive(
    connection: quinn::Connection,
    server: Arc<Server>,
    output: mpsc::Sender<IncomingStream>,
) -> Result<()> {
    let mut driver = h3::server::builder()
        .max_field_section_size(MAX_HEADER_BYTES)
        .build(h3_quinn::Connection::new(connection))
        .await?;
    let mut requests = JoinSet::new();
    loop {
        tokio::select! {
            _ = output.closed() => return Ok(()),
            _ = requests.join_next(), if !requests.is_empty() => {}
            request = driver.accept() => {
                let Some(request) = request? else { return Ok(()); };
                let server = server.clone();
                let output = output.clone();
                requests.spawn(async move {
                    let (request, stream) = request.resolve_request().await?;
                    let (mut send, mut receive) = stream.split();
                    let upload = body::frames(move |cx| {
                        let data = ready!(receive.poll_recv_data(cx)).map_err(io::Error::other)?;
                        Poll::Ready(Ok(data.map(|mut data| data.copy_to_bytes(data.remaining()))))
                    });
                    let (response, mut body) = server.respond(request.map(|_| upload), output, None).await.into_parts();
                    send.send_response(Response::from_parts(response, ())).await?;
                    while let Some(frame) = body.frame().await {
                        if let Ok(data) = frame?.into_data() {
                            send.send_data(data).await?;
                        }
                    }
                    send.finish().await?;
                    Ok::<_, anyhow::Error>(())
                });
            }
        }
    }
}

struct Carrier {
    _endpoint: quinn::Endpoint,
    connection: quinn::Connection,
    sender: h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
}

pub(super) struct Client {
    resolver: NodeResolver,
    config: quinn::ClientConfig,
    name: String,
    carrier: Mutex<crate::network::source::Cache<Carrier>>,
}

impl Client {
    pub(super) fn new(config: quinn::ClientConfig, name: String, resolver: NodeResolver) -> Self {
        Self {
            resolver,
            config,
            name,
            carrier: Mutex::new(crate::network::source::Cache::new()),
        }
    }

    async fn sender(
        &self,
        server: &str,
        port: u16,
    ) -> Result<h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>> {
        let source = crate::network::source::current();
        let mut carrier = self.carrier.lock().await;
        if let Some(carrier) = carrier
            .get(&source)
            .filter(|value| value.connection.close_reason().is_none())
        {
            return Ok(carrier.sender.clone());
        }
        let address = self.resolver.udp_address(server, port).await?;
        let listen: std::net::IpAddr = if address.is_ipv4() {
            Ipv4Addr::UNSPECIFIED.into()
        } else {
            Ipv6Addr::UNSPECIFIED.into()
        };
        let endpoint = quic::bind_client((listen, 0).into(), address, None)?;
        let connection = endpoint
            .connect_with(self.config.clone(), address, &self.name)?
            .await?;
        let (mut driver, sender) = h3::client::builder()
            .max_field_section_size(MAX_HEADER_BYTES)
            .build(h3_quinn::Connection::new(connection.clone()))
            .await?;
        tokio::spawn(async move {
            let _ = poll_fn(|cx| driver.poll_close(cx)).await;
        });
        carrier.put(
            source,
            Carrier {
                _endpoint: endpoint,
                connection,
                sender: sender.clone(),
            },
        );
        Ok(sender)
    }

    pub(super) async fn request(
        &self,
        request: Request<Body>,
        server: &str,
        port: u16,
    ) -> Result<Response<Body>> {
        let (mut parts, mut body) = request.into_parts();
        use http_body::Body as _;
        if let Some(length) = body.size_hint().exact() {
            parts
                .headers
                .insert(http::header::CONTENT_LENGTH, length.into());
        }
        let mut sender = self.sender(server, port).await?;
        let stream = sender.send_request(Request::from_parts(parts, ())).await?;
        let (mut upload, mut download) = stream.split();
        let pump = Task::spawn(async move {
            let result: Result<()> = async {
                while let Some(frame) = body.frame().await {
                    if let Ok(data) = frame?.into_data() {
                        upload.send_data(data).await?;
                    }
                }
                upload.finish().await?;
                Ok(())
            }
            .await;
            if result.is_err() {
                upload.stop_stream(Code::H3_REQUEST_CANCELLED);
            }
        });
        let response = download.recv_response().await?;
        Ok(response.map(|_| {
            body::frames(move |cx| {
                let _pump = &pump;
                let data = ready!(download.poll_recv_data(cx)).map_err(io::Error::other)?;
                Poll::Ready(Ok(data.map(|mut data| data.copy_to_bytes(data.remaining()))))
            })
        }))
    }
}
