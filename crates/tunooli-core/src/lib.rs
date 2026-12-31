//! Bidirectional tunnel engine shared by the proxy and agent binaries.
//!
//! One authenticated carrier stream carries a padded, encrypted sequence of
//! `tunooli-proto` messages. Flows are multiplexed in both directions: the
//! proxy opens flows into the agent's network (SOCKS5, local forwards, TUN),
//! and the agent can open flows into the proxy's network for `listener_add`
//! chained pivots.

pub mod cli;
pub mod flow;
pub mod l3;
pub mod socks5;

use flow::{pump_flow, CoreError, FlowHandle, FlowTable};
use std::collections::HashMap;
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU32, AtomicU64};
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot, watch, Mutex};
use tunooli_profile::Profile;
use tunooli_proto::{
    ClientHandshake, Message, Psk, ServerIdentity, Session, SessionReceiver, SessionSender,
};
use tunooli_transport::{Listener, TunnelReader, TunnelStream, TunnelWriter};
use x25519_dalek::PublicKey;

pub use flow::{CoreError as Error, TunnelSender};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Proxy,
    Agent,
}

struct SessionInfo {
    agent_id: String,
    tunnel: TunnelSender,
}

struct ListenerControl {
    bind: String,
    target: String,
    shutdown: oneshot::Sender<()>,
}

pub struct Engine {
    pub flows: Arc<FlowTable>,
    pub routes: Arc<Mutex<l3::Routes>>,
    role: Role,
    profile: Profile,
    sessions: Mutex<HashMap<u32, SessionInfo>>,
    active_session: Mutex<Option<u32>>,
    listeners: Mutex<HashMap<u32, ListenerControl>>,
    incoming_packets: Mutex<mpsc::UnboundedReceiver<(u32, Vec<u8>)>>,
    packet_sink: mpsc::UnboundedSender<(u32, Vec<u8>)>,
    agent_stack_tx: Mutex<Option<mpsc::UnboundedSender<Vec<u8>>>>,
    tun_shutdown: Mutex<Option<oneshot::Sender<()>>>,
    close_epoch: AtomicU64,
    close_tx: watch::Sender<u64>,
    next_session_id: AtomicU32,
    next_listener_id: AtomicU32,
    ping_id: AtomicU64,
}

impl Engine {
    pub fn new(role: Role, profile: Profile) -> Arc<Self> {
        let (packet_sink, incoming_packets) = mpsc::unbounded_channel();
        let (close_tx, _) = watch::channel(0u64);
        Arc::new(Self {
            close_epoch: AtomicU64::new(0),
            close_tx,
            flows: Arc::new(FlowTable::default()),
            routes: Arc::new(Mutex::new(l3::Routes::default())),
            role,
            profile,
            sessions: Mutex::new(HashMap::new()),
            active_session: Mutex::new(None),
            listeners: Mutex::new(HashMap::new()),
            incoming_packets: Mutex::new(incoming_packets),
            packet_sink,
            agent_stack_tx: Mutex::new(None),
            tun_shutdown: Mutex::new(None),
            next_session_id: AtomicU32::new(1),
            next_listener_id: AtomicU32::new(1),
            ping_id: AtomicU64::new(1),
        })
    }

    /// Proxy side: accept an inbound carrier stream and authenticate the agent.
    pub async fn attach(
        self: &Arc<Self>,
        stream: TunnelStream,
        identity: &ServerIdentity,
        psk: &Psk,
        agent_id: Option<String>,
    ) -> Result<u32, CoreError> {
        let (mut reader, mut writer) = stream.split();
        let mut hello = [0u8; 84];
        reader.read_exact(&mut hello).await?;
        let (ack, session) = identity
            .accept(psk, &hello)
            .map_err(|err| CoreError::Handshake(err.to_string()))?;
        writer.write_all(&ack).await?;
        writer.flush().await?;
        Ok(self
            .spawn_session(
                reader,
                writer,
                session,
                agent_id.unwrap_or_else(|| "agent".into()),
            )
            .await)
    }

    /// Agent side: dial out and authenticate the proxy via its pinned public key.
    pub async fn attach_agent(
        self: &Arc<Self>,
        stream: TunnelStream,
        pinned: PublicKey,
        psk: &Psk,
        name: String,
    ) -> Result<(), CoreError> {
        let (mut reader, mut writer) = stream.split();
        let handshake = ClientHandshake::new(pinned);
        let hello = handshake
            .client_hello(psk)
            .map_err(|err| CoreError::Handshake(err.to_string()))?;
        writer.write_all(&hello).await?;
        writer.flush().await?;
        let mut ack = [0u8; 52];
        reader.read_exact(&mut ack).await?;
        let session = handshake
            .finish(psk, &ack)
            .map_err(|err| CoreError::Handshake(err.to_string()))?;
        self.spawn_session(reader, writer, session, name.clone())
            .await;
        if let Ok(tunnel) = self.tunnel_for(0).await {
            tunnel.send_async(Message::AgentInfo { name }).await?;
        }
        Ok(())
    }

    async fn spawn_session(
        self: &Arc<Self>,
        reader: TunnelReader,
        writer: TunnelWriter,
        session: Session,
        agent_id: String,
    ) -> u32 {
        let id = if self.role == Role::Proxy {
            self.next_session_id
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        } else {
            0
        };
        let (sender, receiver) = session.split();
        let (tx, rx) = mpsc::channel::<Message>(512);
        let tunnel = TunnelSender::new(tx, id);
        self.sessions.lock().await.insert(
            id,
            SessionInfo {
                agent_id: agent_id.clone(),
                tunnel: tunnel.clone(),
            },
        );
        let mut active = self.active_session.lock().await;
        if active.is_none() {
            *active = Some(id);
        }
        drop(active);
        tracing::info!(session = id, agent = %agent_id, "tunnel session established");
        self.spawn_keepalive(tunnel.clone());

        let bucket = self.profile.shape.padding_bucket;
        let rate_kbps = self.profile.shape.rate_limit_kbps;
        let writer_engine = Arc::clone(self);
        tokio::spawn(async move {
            if let Err(err) = write_loop(writer, sender, rx, bucket, rate_kbps).await {
                tracing::debug!(session = id, "writer stopped: {err}");
            }
            writer_engine.close_session(id).await;
        });

        let reader_engine = Arc::clone(self);
        tokio::spawn(async move {
            if let Err(err) = read_loop(reader, receiver, tunnel, Arc::clone(&reader_engine)).await
            {
                tracing::debug!(session = id, "reader stopped: {err}");
            }
            reader_engine.close_session(id).await;
        });
        id
    }

    pub fn next_listener_id(&self) -> &AtomicU32 {
        &self.next_listener_id
    }

    pub async fn list_sessions(&self) -> Vec<(u32, String)> {
        self.sessions
            .lock()
            .await
            .iter()
            .map(|(id, info)| (*id, info.agent_id.clone()))
            .collect()
    }

    pub async fn active_session_id(&self) -> Option<u32> {
        *self.active_session.lock().await
    }

    pub async fn select_session(&self, id: u32) -> Result<(), CoreError> {
        if self.sessions.lock().await.contains_key(&id) {
            *self.active_session.lock().await = Some(id);
            Ok(())
        } else {
            Err(CoreError::TunnelClosed)
        }
    }

    pub async fn active_tunnel(&self) -> Result<TunnelSender, CoreError> {
        let id = self
            .active_session
            .lock()
            .await
            .ok_or(CoreError::TunnelClosed)?;
        self.tunnel_for(id).await
    }

    pub async fn tunnel_for(&self, id: u32) -> Result<TunnelSender, CoreError> {
        self.sessions
            .lock()
            .await
            .get(&id)
            .map(|info| info.tunnel.clone())
            .ok_or(CoreError::TunnelClosed)
    }

    pub async fn close_session(&self, id: u32) {
        self.sessions.lock().await.remove(&id);
        let mut active = self.active_session.lock().await;
        if *active == Some(id) {
            *active = self.sessions.lock().await.keys().copied().next();
        }
        drop(active);
        let epoch = self
            .close_epoch
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            + 1;
        let _ = self.close_tx.send(epoch);
    }

    pub fn current_epoch(&self) -> u64 {
        self.close_epoch.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Resolve when any session closes (used by the agent to trigger reconnect).
    pub async fn wait_close(&self, epoch: u64) {
        let mut rx = self.close_tx.subscribe();
        loop {
            if *rx.borrow() != epoch {
                return;
            }
            if rx.changed().await.is_err() {
                return;
            }
        }
    }

    /// Open a new flow through `tunnel` to `host:port` and wait for the ack.
    pub async fn open_flow(
        &self,
        host: &str,
        port: u16,
        tunnel: &TunnelSender,
    ) -> Result<FlowHandle, CoreError> {
        let sid = tunnel.session_id;
        // Proxy-initiated flows are even, agent-initiated odd on both peers.
        let (flow, _tx, rx) = self.flows.allocate(sid, self.role == Role::Proxy).await;
        let wait = self.flows.track_open(sid, flow).await;
        tracing::debug!(sid, flow, %host, port, role = ?self.role, "opening flow");
        tunnel.send(Message::Open {
            flow,
            host: host.to_string(),
            port,
        })?;
        match wait.await {
            Ok(Ok(())) => Ok(FlowHandle::new(flow, rx, tunnel.clone())),
            Ok(Err(reason)) => {
                self.flows.remove(sid, flow).await;
                Err(CoreError::DialFailed(reason))
            }
            Err(_) => {
                self.flows.remove(sid, flow).await;
                Err(CoreError::TunnelClosed)
            }
        }
    }

    pub async fn handle_message(self: &Arc<Self>, msg: Message, tunnel: TunnelSender) {
        let sid = tunnel.session_id;
        match msg {
            Message::Data { flow, data } => {
                self.flows.push_data(sid, flow, data).await;
            }
            Message::Close { flow, .. } => {
                self.flows.remove(sid, flow).await;
            }
            Message::OpenOk { flow } => {
                self.flows.complete_open(sid, flow, Ok(())).await;
            }
            Message::OpenFail { flow, reason } => {
                self.flows.complete_open(sid, flow, Err(reason)).await;
            }
            Message::Open { flow, host, port } => {
                let engine = Arc::clone(self);
                tokio::spawn(async move {
                    engine.dial_and_relay(flow, host, port, tunnel).await;
                });
            }
            Message::Ping { id } => {
                let _ = tunnel.send(Message::Pong { id });
            }
            Message::Pong { id } => {
                tracing::trace!(id, "pong");
            }
            Message::ListenerAdd { id, bind, target } => {
                if let Err(err) = self
                    .add_listener(id, bind.clone(), target.clone(), tunnel)
                    .await
                {
                    tracing::warn!(%bind, %target, "listener_add failed: {err}");
                }
            }
            Message::ListenerStop { id } => {
                self.stop_listener(id).await;
            }
            Message::AgentInfo { name } => {
                if let Some(info) = self.sessions.lock().await.get_mut(&sid) {
                    info.agent_id = name;
                }
            }
            Message::Packet { data, .. } => {
                if let Err(err) = self.handle_packet(sid, data).await {
                    tracing::debug!(sid, "packet handling: {err}");
                }
            }
        }
    }

    async fn dial_and_relay(&self, flow: u32, host: String, port: u16, tunnel: TunnelSender) {
        let sid = tunnel.session_id;
        tracing::debug!(sid, flow, %host, port, role = ?self.role, "incoming open");
        match TcpStream::connect((host.as_str(), port)).await {
            Ok(socket) => {
                tracing::debug!(sid, flow, "dial ok");
                let (tx, rx) = mpsc::channel(32);
                self.flows.register(sid, flow, tx.clone()).await;
                if tunnel.send(Message::OpenOk { flow }).is_err() {
                    self.flows.remove(sid, flow).await;
                    return;
                }
                pump_flow(socket, FlowHandle::new(flow, rx, tunnel)).await;
                self.flows.remove(sid, flow).await;
            }
            Err(err) => {
                tracing::debug!(flow, %host, port, "dial failed: {err}");
                let _ = tunnel.send(Message::OpenFail { flow, reason: 1 });
            }
        }
    }

    async fn add_listener(
        self: &Arc<Self>,
        requested_id: u32,
        bind: String,
        target: String,
        tunnel: TunnelSender,
    ) -> Result<(), CoreError> {
        let addr: SocketAddr = bind.parse().map_err(|_| CoreError::Refused)?;
        let tcp = tokio::net::TcpListener::bind(addr).await?;
        let id = if requested_id == 0 {
            self.next_listener_id
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        } else {
            requested_id
        };
        let (shutdown_tx, mut shutdown_rx) = oneshot::channel();
        self.listeners.lock().await.insert(
            id,
            ListenerControl {
                bind: bind.clone(),
                target: target.clone(),
                shutdown: shutdown_tx,
            },
        );
        let (target_host, target_port_str) = target.rsplit_once(':').ok_or(CoreError::Refused)?;
        let target_port: u16 = target_port_str.parse().map_err(|_| CoreError::Refused)?;
        let target_host = target_host.to_string();
        let engine = Arc::clone(self);
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut shutdown_rx => break,
                    accepted = tcp.accept() => {
                        let Ok((socket, _)) = accepted else { break };
                        let tunnel = tunnel.clone();
                        let target_host = target_host.clone();
                        let engine = Arc::clone(&engine);
                        tokio::spawn(async move {
                            if let Ok(handle) = engine.open_flow(&target_host, target_port, &tunnel).await {
                                pump_flow(socket, handle).await;
                            }
                        });
                    }
                }
            }
            engine.listeners.lock().await.remove(&id);
        });
        tracing::info!(id, %bind, %target, "listener started");
        Ok(())
    }

    pub async fn add_local_listener(
        self: &Arc<Self>,
        bind: String,
        target: String,
    ) -> Result<u32, CoreError> {
        let tunnel = self.active_tunnel().await?;
        let id = self
            .next_listener_id
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.add_listener(id, bind, target, tunnel).await?;
        Ok(id)
    }

    pub async fn stop_listener(&self, id: u32) -> bool {
        match self.listeners.lock().await.remove(&id) {
            Some(control) => {
                let _ = control.shutdown.send(());
                true
            }
            None => false,
        }
    }

    pub async fn list_listeners(&self) -> Vec<(u32, String, String)> {
        self.listeners
            .lock()
            .await
            .iter()
            .map(|(id, info)| (*id, info.bind.clone(), info.target.clone()))
            .collect()
    }

    /// Periodic jittered ping to keep idle connections alive.
    pub fn spawn_keepalive(self: &Arc<Self>, tunnel: TunnelSender) {
        let engine = Arc::clone(self);
        tokio::spawn(async move {
            loop {
                let delay = engine.profile.sample_idle_ping_ms();
                tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
                let id = engine
                    .ping_id
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                if tunnel.send(Message::Ping { id }).is_err() {
                    break;
                }
            }
        });
    }

    /// Accept reverse agent connections on a carrier listener.
    pub async fn serve_forever(
        self: &Arc<Self>,
        mut listener: Box<dyn Listener>,
        identity: ServerIdentity,
        psk: Psk,
    ) -> Result<(), CoreError> {
        tracing::info!(addr = %listener.local_addr(), "proxy listening");
        loop {
            let stream = listener
                .accept()
                .await
                .map_err(|err| CoreError::Io(io::Error::other(err.to_string())))?;
            let engine = Arc::clone(self);
            let identity = identity.clone();
            tokio::spawn(async move {
                if let Err(err) = engine
                    .attach(stream, &identity, &psk, Some("agent".into()))
                    .await
                {
                    tracing::debug!("agent handshake failed: {err}");
                }
            });
        }
    }

    /// Start the privileged TUN interface on the proxy (requires root/sudo).
    pub async fn start_proxy_tun(
        self: &Arc<Self>,
        name: &str,
        address: Ipv4Addr,
        prefix: u8,
    ) -> Result<(), CoreError> {
        let device = l3::open_tun(name, address, prefix)?;
        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        *self.tun_shutdown.lock().await = Some(shutdown_tx);
        let engine = Arc::clone(self);
        let routes = Arc::clone(&self.routes);
        tokio::spawn(async move {
            if let Err(err) = l3::run_proxy_tun(engine, device, routes, shutdown_rx).await {
                tracing::warn!("proxy tun stopped: {err}");
            }
        });
        Ok(())
    }

    pub async fn stop_proxy_tun(&self) -> bool {
        match self.tun_shutdown.lock().await.take() {
            Some(tx) => {
                let _ = tx.send(());
                true
            }
            None => false,
        }
    }

    pub async fn next_incoming_packet(&self) -> (u32, Vec<u8>) {
        let mut rx = self.incoming_packets.lock().await;
        loop {
            if let Some(item) = rx.recv().await {
                return item;
            }
            // Sender lives on Engine, so recv() never returns None.
        }
    }

    async fn handle_packet(&self, sid: u32, data: Vec<u8>) -> Result<(), CoreError> {
        if self.role == Role::Agent {
            let mut tx = self.agent_stack_tx.lock().await;
            if tx.is_none() {
                let tunnel = self.tunnel_for(0).await?;
                let (stack_tx, stack_rx) = mpsc::unbounded_channel();
                *tx = Some(stack_tx);
                tokio::spawn(async move {
                    if let Err(err) = l3::run_agent_stack(stack_rx, tunnel).await {
                        tracing::debug!("agent l3 stack stopped: {err}");
                    }
                });
            }
            if let Some(stack_tx) = tx.as_ref() {
                stack_tx.send(data).map_err(|_| CoreError::TunnelClosed)?;
            }
        } else {
            self.packet_sink
                .send((sid, data))
                .map_err(|_| CoreError::TunnelClosed)?;
        }
        Ok(())
    }
}

async fn write_loop(
    mut writer: TunnelWriter,
    mut sender: SessionSender,
    mut rx: mpsc::Receiver<Message>,
    bucket: usize,
    rate_kbps: Option<u64>,
) -> Result<(), CoreError> {
    let bytes_per_sec = rate_kbps.map(|kbps| (kbps.saturating_mul(1000) / 8).max(1));
    while let Some(msg) = rx.recv().await {
        let frame = sender
            .seal(&msg, bucket)
            .map_err(|err| CoreError::Io(io::Error::other(err.to_string())))?;
        writer.write_all(&frame).await?;
        writer.flush().await?;
        if let Some(bps) = bytes_per_sec {
            let delay = std::time::Duration::from_secs_f64(frame.len() as f64 / bps as f64);
            tokio::time::sleep(delay).await;
        }
    }
    Ok(())
}

async fn read_loop(
    mut reader: TunnelReader,
    mut receiver: SessionReceiver,
    tunnel: TunnelSender,
    engine: Arc<Engine>,
) -> Result<(), CoreError> {
    loop {
        let Some(frame) = read_frame(&mut reader).await? else {
            return Ok(());
        };
        let msg = receiver
            .open(&frame)
            .map_err(|err| CoreError::Io(io::Error::other(err.to_string())))?;
        engine.handle_message(msg, tunnel.clone()).await;
    }
}

async fn read_frame<R: AsyncRead + Unpin>(reader: &mut R) -> io::Result<Option<Vec<u8>>> {
    let mut len = [0u8; 2];
    match reader.read_exact(&mut len).await {
        Ok(_) => {}
        Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(err) => return Err(err),
    }
    let total = u16::from_be_bytes(len) as usize;
    if total < 10 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "frame shorter than protocol header",
        ));
    }
    let mut frame = vec![0u8; total];
    frame[..2].copy_from_slice(&len);
    reader.read_exact(&mut frame[2..]).await?;
    Ok(Some(frame))
}
