//! Multiplexed flow relay over the encrypted tunnel.

use std::collections::HashMap;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot, Mutex};
use tunooli_proto::{CloseReason, Message};

pub const MAX_CHUNK: usize = 1400;

#[derive(Clone)]
pub struct TunnelSender {
    tx: mpsc::Sender<Message>,
    /// Identifies the session so flow IDs from different agents never collide.
    pub session_id: u32,
}

impl TunnelSender {
    pub fn new(tx: mpsc::Sender<Message>, session_id: u32) -> Self {
        Self { tx, session_id }
    }

    pub fn send(&self, msg: Message) -> Result<(), CoreError> {
        self.tx.try_send(msg).map_err(|err| match err {
            mpsc::error::TrySendError::Full(_) => CoreError::TunnelBusy,
            mpsc::error::TrySendError::Closed(_) => CoreError::TunnelClosed,
        })
    }

    pub async fn send_async(&self, msg: Message) -> Result<(), CoreError> {
        self.tx.send(msg).await.map_err(|_| CoreError::TunnelClosed)
    }
}

#[derive(Debug, thiserror::Error)]
pub enum CoreError {
    #[error("tunnel is closed")]
    TunnelClosed,
    #[error("tunnel send queue is full")]
    TunnelBusy,
    #[error("connection refused by remote")]
    Refused,
    #[error("remote dial failed with code {0}")]
    DialFailed(u8),
    #[error("handshake error: {0}")]
    Handshake(String),
    #[error("io error: {0}")]
    Io(#[from] io::Error),
}

/// A single multiplexed byte stream, backed by `Open`/`Data`/`Close` messages.
pub struct FlowHandle {
    pub flow: u32,
    rx: mpsc::Receiver<Vec<u8>>,
    pending: Vec<u8>,
    tunnel: TunnelSender,
    closed: bool,
}

impl FlowHandle {
    pub fn new(flow: u32, rx: mpsc::Receiver<Vec<u8>>, tunnel: TunnelSender) -> Self {
        Self {
            flow,
            rx,
            pending: Vec::new(),
            tunnel,
            closed: false,
        }
    }

    fn close_remote(&mut self) {
        if !self.closed {
            self.closed = true;
            let _ = self.tunnel.send(Message::Close {
                flow: self.flow,
                reason: CloseReason::Normal,
            });
        }
    }
}

impl AsyncRead for FlowHandle {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        dst: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.pending.is_empty() {
            match self.rx.poll_recv(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Ready(Some(chunk)) => self.pending = chunk,
            }
        }
        let n = dst.remaining().min(self.pending.len());
        dst.put_slice(&self.pending[..n]);
        self.pending.drain(..n);
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for FlowHandle {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.closed {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "flow closed",
            )));
        }
        let n = buf.len().min(MAX_CHUNK);
        if self
            .tunnel
            .send(Message::Data {
                flow: self.flow,
                data: buf[..n].to_vec(),
            })
            .is_err()
        {
            self.close_remote();
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "tunnel closed",
            )));
        }
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.close_remote();
        Poll::Ready(Ok(()))
    }
}

type FlowKey = (u32, u32);
type FlowSenders = HashMap<FlowKey, mpsc::Sender<Vec<u8>>>;
type PendingOpens = HashMap<FlowKey, oneshot::Sender<Result<(), u8>>>;

pub struct FlowTable {
    flows: Mutex<FlowSenders>,
    pending: Mutex<PendingOpens>,
    next_proxy_flow: std::sync::atomic::AtomicU32,
    next_agent_flow: std::sync::atomic::AtomicU32,
}

impl Default for FlowTable {
    fn default() -> Self {
        Self {
            flows: Mutex::new(HashMap::new()),
            pending: Mutex::new(HashMap::new()),
            next_proxy_flow: std::sync::atomic::AtomicU32::new(0),
            next_agent_flow: std::sync::atomic::AtomicU32::new(1),
        }
    }
}

impl FlowTable {
    /// Allocate a flow id. Proxy-initiated flows are even, agent-initiated odd.
    pub async fn allocate(
        &self,
        session_id: u32,
        proxy_initiated: bool,
    ) -> (u32, mpsc::Sender<Vec<u8>>, mpsc::Receiver<Vec<u8>>) {
        let counter = if proxy_initiated {
            &self.next_proxy_flow
        } else {
            &self.next_agent_flow
        };
        let flow = counter.fetch_add(2, std::sync::atomic::Ordering::Relaxed);
        let (tx, rx) = mpsc::channel(32);
        self.flows
            .lock()
            .await
            .insert((session_id, flow), tx.clone());
        (flow, tx, rx)
    }

    pub async fn register(&self, session_id: u32, flow: u32, tx: mpsc::Sender<Vec<u8>>) {
        self.flows.lock().await.insert((session_id, flow), tx);
    }

    pub async fn push_data(&self, session_id: u32, flow: u32, data: Vec<u8>) -> bool {
        let sender = self.flows.lock().await.get(&(session_id, flow)).cloned();
        match sender {
            Some(tx) => tx.send(data).await.is_ok(),
            None => false,
        }
    }

    pub async fn remove(&self, session_id: u32, flow: u32) {
        self.flows.lock().await.remove(&(session_id, flow));
        self.pending.lock().await.remove(&(session_id, flow));
    }

    pub async fn complete_open(&self, session_id: u32, flow: u32, result: Result<(), u8>) {
        if let Some(tx) = self.pending.lock().await.remove(&(session_id, flow)) {
            let _ = tx.send(result);
        }
    }

    pub async fn track_open(
        &self,
        session_id: u32,
        flow: u32,
    ) -> oneshot::Receiver<Result<(), u8>> {
        let (tx, rx) = oneshot::channel();
        self.pending.lock().await.insert((session_id, flow), tx);
        rx
    }
}

/// Serve an already-open local socket paired with a `FlowHandle`.
pub async fn pump_flow(mut socket: TcpStream, mut handle: FlowHandle) {
    let _ = tokio::io::copy_bidirectional(&mut socket, &mut handle).await;
}
