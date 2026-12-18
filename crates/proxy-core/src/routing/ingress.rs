use std::{net::SocketAddr, time::Duration};

use anyhow::Result;
use proxy_config::SniffProtocol;
use tokio::{
    io::{AsyncRead, AsyncWriteExt},
    time::timeout,
};

use super::{Router, Sniffed, Sniffer};
use crate::{
    Stream,
    protocol::{Destination, address::Host},
    relay::{BufferBudget, Flow},
    users::Session,
};

impl Router {
    pub fn tcp_ingress<'a>(
        &'a self,
        inbound: &'a str,
        peer: SocketAddr,
        budget: &'a BufferBudget,
        connect: Duration,
    ) -> TcpIngress<'a> {
        TcpIngress {
            router: self,
            inbound,
            peer,
            budget,
            connect,
        }
    }

    pub(super) fn proxy_sniffer(&self, inbound: &str, target: &Destination) -> Option<&Sniffer> {
        let ip = match target.host {
            Host::Ip(ip) => Some(ip),
            Host::Domain(_) => None,
        };
        self.sniffer
            .as_ref()
            .filter(|s| s.applies(inbound, target, ip))
    }
}

pub struct TcpIngress<'a> {
    router: &'a Router,
    inbound: &'a str,
    peer: SocketAddr,
    budget: &'a BufferBudget,
    connect: Duration,
}

pub enum TcpPlan {
    Connected(Stream),
    Inspect(Destination),
}

impl TcpIngress<'_> {
    // Some clients wait for a success response before sending any application data.
    // Defer the dial only when this particular tunnel needs inspection.
    pub async fn prepare(&self, target: &Destination) -> Result<TcpPlan> {
        if self
            .router
            .proxy_sniffer(self.inbound, target)
            .is_some_and(|s| {
                s.port(SniffProtocol::Http, target.port) || s.port(SniffProtocol::Tls, target.port)
            })
        {
            return Ok(TcpPlan::Inspect(target.clone()));
        }
        Ok(TcpPlan::Connected(
            self.router.connect(self.inbound, self.peer, target).await?,
        ))
    }

    pub async fn http(&self, target: &Destination) -> Result<Stream> {
        let found = self
            .router
            .proxy_sniffer(self.inbound, target)
            .filter(|s| s.port(SniffProtocol::Http, target.port))
            .map(|_| Sniffed::http_authority(&target.host));
        self.router
            .connect_sniffed(self.inbound, self.peer, target, None, found.as_ref())
            .await
    }

    pub async fn open(
        &self,
        target: &Destination,
        stream: &mut (impl AsyncRead + Unpin + ?Sized),
        session: Option<&Session>,
    ) -> Result<Stream> {
        let plan = timeout(self.connect, self.prepare(target)).await??;
        self.finish(plan, stream, session).await
    }

    pub async fn finish(
        &self,
        plan: TcpPlan,
        stream: &mut (impl AsyncRead + Unpin + ?Sized),
        session: Option<&Session>,
    ) -> Result<Stream> {
        let target = match plan {
            TcpPlan::Connected(remote) => return Ok(remote),
            TcpPlan::Inspect(target) => target,
        };
        let sniffer = self
            .router
            .proxy_sniffer(self.inbound, &target)
            .ok_or_else(|| anyhow::anyhow!("missing tunnel sniffer"))?;
        let (prefix, found) = sniffer.tcp(stream, target.port, self.budget).await;
        let mut remote = timeout(
            self.connect,
            self.router
                .connect_sniffed(self.inbound, self.peer, &target, None, found.as_ref()),
        )
        .await??;
        // Drain before relay so a saturated buffer budget cannot deadlock on the prefix.
        if !prefix.is_empty() {
            if let Some(rate) = session.and_then(Session::rate) {
                rate.wait(prefix.len()).await;
            }
            timeout(self.connect, async {
                remote.write_all(&prefix).await?;
                remote.flush().await
            })
            .await??;
            if let Some(session) = session {
                session.count(Flow::Upload, prefix.len());
            }
        }
        Ok(remote)
    }
}
