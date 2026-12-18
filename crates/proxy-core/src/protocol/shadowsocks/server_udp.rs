use std::{net::SocketAddr, sync::Arc};

use anyhow::{Context as _, Result};
use bytes::BytesMut;
use shadowsocks::{
    context::SharedContext,
    crypto::CipherKind,
    relay::{
        Address,
        udprelay::{
            DatagramReceiveExt, DatagramSendExt, ProxySocket, crypto_io::encrypt_server_payload,
            options::UdpSocketControlData, proxy_socket::UdpSocketType,
        },
    },
};
use uuid::Uuid;

use crate::protocol::Destination;

use super::{
    Authentication, NativeServer, Server,
    classic::{Account, Accounts},
    from_address, random_session, to_address,
    udp_socket::SharedSocket,
};

pub struct UdpServer {
    socket: SharedSocket,
    mode: ReceiveMode,
}

enum ReceiveMode {
    Native {
        server: Arc<NativeServer>,
        proxy: Arc<ProxySocket<SharedSocket>>,
    },
    Classic {
        accounts: Arc<Accounts>,
        context: SharedContext,
    },
}

pub struct ServerDatagram {
    pub len: usize,
    pub peer: SocketAddr,
    pub destination: Destination,
    pub user: Option<Uuid>,
    control: Option<UdpSocketControlData>,
    classic: Option<Account>,
}

pub enum ReceivedDatagram {
    Native(ServerDatagram),
    Classic { len: usize, peer: SocketAddr },
}

pub struct UdpReply {
    peer: SocketAddr,
    address: Address,
    mode: ReplyMode,
}

enum ReplyMode {
    Native {
        proxy: Arc<ProxySocket<SharedSocket>>,
        control: UdpSocketControlData,
    },
    Classic {
        socket: SharedSocket,
        context: SharedContext,
        method: CipherKind,
        account: Account,
    },
}

impl ServerDatagram {
    pub fn packet_id(&self) -> Option<u64> {
        self.control.as_ref().map(|control| control.packet_id)
    }

    pub fn client_session_id(&self) -> u64 {
        self.control
            .as_ref()
            .map_or(0, |control| control.client_session_id)
    }

    pub fn classic_reply_id(&self) -> Option<u64> {
        self.classic.map(|account| account.reply_id)
    }
}

impl UdpServer {
    pub(super) async fn bind(address: SocketAddr, server: &Server) -> Result<Self> {
        Ok(Self::new(SharedSocket::bind(address).await?, server))
    }

    fn new(socket: SharedSocket, server: &Server) -> Self {
        let mode = match &server.authentication {
            Authentication::Native(native) => ReceiveMode::Native {
                server: native.clone(),
                proxy: Arc::new(ProxySocket::from_socket(
                    UdpSocketType::Server,
                    server.context.clone(),
                    &native.config,
                    socket.clone(),
                )),
            },
            Authentication::Classic(accounts) => ReceiveMode::Classic {
                context: server.context.clone(),
                accounts: accounts.clone(),
            },
        };
        Self { socket, mode }
    }

    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    pub fn updated(&self, server: &Server) -> Self {
        Self::new(self.socket.clone(), server)
    }

    pub async fn recv(&self, output: &mut [u8]) -> Result<ReceivedDatagram> {
        match &self.mode {
            ReceiveMode::Native { server, proxy } => {
                let (len, peer, address, _, control) = proxy.recv_from_with_ctrl(output).await?;
                let key = control
                    .as_ref()
                    .and_then(|control| control.user.as_ref())
                    .map(|user| user.key());
                let user = server.identify(key)?;
                Ok(ReceivedDatagram::Native(ServerDatagram {
                    len,
                    peer,
                    user,
                    destination: from_address(address),
                    control,
                    classic: None,
                }))
            }
            ReceiveMode::Classic { .. } => {
                let (len, peer) = self.socket.recv_from(output).await?;
                Ok(ReceivedDatagram::Classic { len, peer })
            }
        }
    }

    pub async fn authenticate(
        &self,
        received: ReceivedDatagram,
        output: &mut [u8],
    ) -> Result<ServerDatagram> {
        match received {
            ReceivedDatagram::Native(packet) => Ok(packet),
            ReceivedDatagram::Classic { len, peer } => {
                let ReceiveMode::Classic { accounts, context } = &self.mode else {
                    anyhow::bail!("classic datagram requires a classic listener");
                };
                let (len, address, account) = accounts
                    .authenticate_udp(context, peer, &mut output[..len])
                    .await?;
                Ok(ServerDatagram {
                    len,
                    peer,
                    user: Some(account.id),
                    destination: from_address(address),
                    control: None,
                    classic: Some(account),
                })
            }
        }
    }

    pub fn reply_for(&self, packet: &ServerDatagram) -> Result<UdpReply> {
        let mode = match &self.mode {
            ReceiveMode::Native { proxy, .. } => {
                let mut control = packet.control.clone().unwrap_or_default();
                control.server_session_id = random_session()?;
                control.packet_id = 0;
                ReplyMode::Native {
                    proxy: proxy.clone(),
                    control,
                }
            }
            ReceiveMode::Classic { accounts, context } => ReplyMode::Classic {
                socket: self.socket.clone(),
                context: context.clone(),
                method: accounts.method,
                account: packet
                    .classic
                    .context("missing Shadowsocks classic reply key")?,
            },
        };
        Ok(UdpReply {
            peer: packet.peer,
            address: to_address(&packet.destination),
            mode,
        })
    }
}

impl UdpReply {
    pub async fn send(&mut self, payload: &[u8], source: Option<&Destination>) -> Result<()> {
        let source = source.map(to_address);
        let address = source.as_ref().unwrap_or(&self.address);
        match &mut self.mode {
            ReplyMode::Native { proxy, control } => {
                control.packet_id = control
                    .packet_id
                    .checked_add(1)
                    .context("UDP packet counter exhausted")?;
                proxy
                    .send_to_with_ctrl(self.peer, address, control, payload)
                    .await?;
            }
            ReplyMode::Classic {
                socket,
                context,
                method,
                account,
            } => {
                let mut packet = BytesMut::new();
                encrypt_server_payload(
                    context,
                    *method,
                    account.key(*method),
                    address,
                    &Default::default(),
                    payload,
                    &mut packet,
                );
                socket.send_to(&packet, self.peer).await?;
            }
        }
        Ok(())
    }
}
