//! L3 (TUN) mode.
//!
//! Proxy side owns a privileged TUN interface and routes raw IP packets to the
//! selected agent session. Agent side runs a pure-Rust userspace TCP/IP stack
//! (`smoltcp`) with AnyIP enabled, so the agent needs **no root and no TUN** —
//! matching ligolo-ng's core advantage while using our stealth carrier.

use crate::{CoreError, Engine, TunnelSender};
use smoltcp::iface::{Config, Interface, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, RxToken, TxToken};
use smoltcp::socket::tcp;
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpListenEndpoint, Ipv4Address};
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot};
use tun::AsyncDevice;
use tunooli_proto::Message;

const MTU: usize = 1400;

/// Route table entry: destination subnet -> agent session id.
#[derive(Default)]
pub struct Routes {
    entries: Vec<(Ipv4Addr, u8, u32)>,
}

impl Routes {
    pub fn add(&mut self, network: Ipv4Addr, prefix: u8, session_id: u32) {
        self.entries
            .retain(|(n, p, _)| *n != network || *p != prefix);
        self.entries.push((network, prefix, session_id));
    }

    pub fn remove(&mut self, network: Ipv4Addr, prefix: u8) -> bool {
        let before = self.entries.len();
        self.entries
            .retain(|(n, p, _)| *n != network || *p != prefix);
        before != self.entries.len()
    }

    pub fn lookup(&self, dst: Ipv4Addr, fallback: u32) -> u32 {
        let bits = u32::from(dst);
        let mut best: Option<(u8, u32)> = None;
        for (network, prefix, sid) in &self.entries {
            let mask = if *prefix == 0 {
                0
            } else {
                u32::MAX << (32 - *prefix)
            };
            if (bits & mask) == (u32::from(*network) & mask)
                && best.is_none_or(|(p, _)| *prefix > p)
            {
                best = Some((*prefix, *sid));
            }
        }
        best.map_or(fallback, |(_, sid)| sid)
    }

    pub fn list(&self) -> Vec<(Ipv4Addr, u8, u32)> {
        self.entries.clone()
    }
}

/// Create and bring up a TUN device (requires CAP_NET_ADMIN / sudo).
pub fn open_tun(name: &str, address: Ipv4Addr, prefix: u8) -> Result<AsyncDevice, CoreError> {
    let mut config = tun::configure();
    config
        .tun_name(name)
        .address(IpAddr::V4(address))
        .netmask(IpAddr::V4(Ipv4Addr::from(if prefix == 0 {
            0
        } else {
            u32::MAX << (32 - prefix)
        })))
        .mtu(MTU as u16)
        .up();
    let device = tun::create_as_async(&config)
        .map_err(|err| CoreError::Io(std::io::Error::other(format!("tun {name}: {err}"))))?;
    tracing::info!(%name, %address, prefix, "tun interface up");
    Ok(device)
}

/// Copy raw IP frames between the proxy TUN device and agent sessions.
pub async fn run_proxy_tun(
    engine: Arc<Engine>,
    device: AsyncDevice,
    routes: Arc<tokio::sync::Mutex<Routes>>,
    mut shutdown: oneshot::Receiver<()>,
) -> Result<(), CoreError> {
    let (mut write_dev, mut read_dev) = device.split().map_err(CoreError::Io)?;
    let mut buf = vec![0u8; MTU + 128];

    loop {
        tokio::select! {
            _ = &mut shutdown => break,
            read = read_dev.read(&mut buf) => {
                let n = match read {
                    Ok(n) => n,
                    Err(err) => {
                        tracing::debug!("tun read: {err}");
                        break;
                    }
                };
                if n < 20 || buf[0] >> 4 != 4 {
                    continue;
                }
                let dst = Ipv4Addr::new(buf[16], buf[17], buf[18], buf[19]);
                let fallback = engine.active_session_id().await.unwrap_or(0);
                let sid = if fallback == 0 {
                    continue;
                } else {
                    routes.lock().await.lookup(dst, fallback)
                };
                let tunnel = match engine.tunnel_for(sid).await {
                    Ok(tunnel) => tunnel,
                    Err(_) => continue,
                };
                if let Err(err) = tunnel
                    .send_async(Message::Packet { flow: sid, data: buf[..n].to_vec() })
                    .await
                {
                    tracing::debug!(sid, "tun packet send: {err}");
                }
            }
            packet = engine.next_incoming_packet() => {
                let (sid, data) = packet;

                if let Err(err) = write_dev.write_all(&data).await {
                    tracing::debug!(sid, "tun write: {err}");
                }
            }
        }
    }
    Ok(())
}

/// Channel-backed smoltcp device speaking raw IP frames.
pub struct QueueDevice {
    pub rx: VecDeque<Vec<u8>>,
    pub tx: VecDeque<Vec<u8>>,
}

pub struct OwnedRx(pub Vec<u8>);

impl RxToken for OwnedRx {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}

pub struct BorrowedTx<'a>(pub &'a mut VecDeque<Vec<u8>>);

impl TxToken for BorrowedTx<'_> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut pkt = vec![0u8; len];
        let result = f(&mut pkt);
        self.0.push_back(pkt);
        result
    }
}

impl Device for QueueDevice {
    type RxToken<'a> = OwnedRx;
    type TxToken<'a> = BorrowedTx<'a>;

    fn receive(
        &mut self,
        _timestamp: SmolInstant,
    ) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let pkt = self.rx.pop_front()?;
        Some((OwnedRx(pkt), BorrowedTx(&mut self.tx)))
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(BorrowedTx(&mut self.tx))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = smoltcp::phy::Medium::Ip;
        caps.max_transmission_unit = MTU;
        caps
    }
}

struct ActiveConn {
    real: TcpStream,
    pending_write: Vec<u8>,
}

/// Userspace TCP/IP stack for the unprivileged agent.
///
/// Incoming raw IP packets arrive via `from_proxy`; generated replies are sent
/// back with `tunnel.send(Message::Packet { .. })`.
pub async fn run_agent_stack(
    from_proxy: mpsc::UnboundedReceiver<Vec<u8>>,
    tunnel: TunnelSender,
) -> Result<(), CoreError> {
    let mut device = QueueDevice {
        rx: VecDeque::new(),
        tx: VecDeque::new(),
    };
    let start = std::time::Instant::now();
    let now = || SmolInstant::from_millis(start.elapsed().as_millis() as i64);
    let mut iface = Interface::new(Config::new(HardwareAddress::Ip), &mut device, now());
    iface.set_any_ip(true);
    // A source address is required to emit TCP SYN-ACK/replies; AnyIP still
    // lets the stack accept packets destined to arbitrary target addresses.
    iface.update_ip_addrs(|addrs| {
        if addrs.is_empty() {
            let _ = addrs.push(smoltcp::wire::IpCidr::new(
                IpAddress::Ipv4(Ipv4Address::new(10, 10, 0, 2)),
                32,
            ));
        }
    });
    // AnyIP requires a matching route via one of our own addresses to accept
    // packets for arbitrary destinations.
    let _ = iface
        .routes_mut()
        .add_default_ipv4_route(Ipv4Address::new(10, 10, 0, 2));
    let mut sockets = SocketSet::new(Vec::new());
    let mut listeners: HashMap<(Ipv4Addr, u16), smoltcp::iface::SocketHandle> = HashMap::new();
    let mut conns: HashMap<smoltcp::iface::SocketHandle, ActiveConn> = HashMap::new();
    let mut rx = from_proxy;
    let mut tick = tokio::time::interval(std::time::Duration::from_millis(10));

    loop {
        tokio::select! {
            maybe_pkt = rx.recv() => {
                let Some(pkt) = maybe_pkt else { break };
                tracing::debug!(len = pkt.len(), hex = %pkt.iter().take(44).map(|b| format!("{b:02x}")).collect::<String>(), "anyip rx");
                if let Some((dst, dport)) = syn_endpoint(&pkt) {
                    let key = (dst, dport);
                    if let std::collections::hash_map::Entry::Vacant(entry) = listeners.entry(key) {
                        let mut sock = tcp::Socket::new(
                            tcp::SocketBuffer::new(vec![0u8; 8192]),
                            tcp::SocketBuffer::new(vec![0u8; 8192]),
                        );
                        let _ = sock.listen(IpListenEndpoint {
                            addr: Some(IpAddress::Ipv4(dst)),
                            port: dport,
                        });
                        let handle = sockets.add(sock);
                        entry.insert(handle);
                        tracing::debug!(%dst, dport, "anyip listener added");
                    }
                }
                device.rx.push_back(pkt);
            }
            _ = tick.tick() => {}
        }

        let _ = iface.poll(now(), &mut device, &mut sockets);

        // Dispatch generated IP frames back to the proxy.
        while let Some(pkt) = device.tx.pop_front() {
            tracing::trace!(len = pkt.len(), "anyip tx");
            tunnel
                .send_async(Message::Packet { flow: 0, data: pkt })
                .await?;
        }

        // Promote established smoltcp connections to real outbound sockets.
        let mut established = Vec::new();
        for (key, &handle) in &listeners {
            {
                let sock = sockets.get::<tcp::Socket>(handle);
                if sock.state() == tcp::State::Established {
                    if let Some(local) = sock.local_endpoint() {
                        established.push((*key, handle, local));
                    }
                }
            }
        }
        for (key, handle, local) in established {
            listeners.remove(&key);
            let target = SocketAddr::new(IpAddr::V4(key.0), local.port);
            match TcpStream::connect(target).await {
                Ok(real) => {
                    tracing::debug!(%target, "anyip outbound connected");
                    conns.insert(
                        handle,
                        ActiveConn {
                            real,
                            pending_write: Vec::new(),
                        },
                    );
                }
                Err(err) => {
                    tracing::debug!(%target, "anyip outbound failed: {err}");
                    sockets.get_mut::<tcp::Socket>(handle).abort();
                    sockets.remove(handle);
                }
            }
        }

        // Pump bytes in both directions for each active connection.
        let mut remove = Vec::new();
        for (handle, conn) in &mut conns {
            {
                let sock = sockets.get_mut::<tcp::Socket>(*handle);
                if matches!(
                    sock.state(),
                    tcp::State::Closed | tcp::State::CloseWait | tcp::State::TimeWait
                ) {
                    remove.push(*handle);
                    continue;
                }
                // smoltcp -> real socket
                let mut smol_buf = [0u8; 4096];
                while sock.can_recv() {
                    match sock.recv_slice(&mut smol_buf) {
                        Ok(n) if n > 0 => conn.pending_write.extend_from_slice(&smol_buf[..n]),
                        _ => break,
                    }
                }
                // real -> smoltcp socket
                let mut real_buf = [0u8; 4096];
                match conn.real.try_read(&mut real_buf) {
                    Ok(0) => {
                        remove.push(*handle);
                        true
                    }
                    Ok(n) => {
                        let mut sent = 0;
                        while sent < n && sock.can_send() {
                            match sock.send_slice(&real_buf[sent..n]) {
                                Ok(written) if written > 0 => sent += written,
                                _ => break,
                            }
                        }
                        false
                    }
                    Err(ref err) if err.kind() == std::io::ErrorKind::WouldBlock => false,
                    Err(_) => {
                        remove.push(*handle);
                        true
                    }
                };
            };
            if !conn.pending_write.is_empty() {
                match conn.real.try_write(&conn.pending_write) {
                    Ok(n) => {
                        conn.pending_write.drain(..n);
                    }
                    Err(ref err) if err.kind() == std::io::ErrorKind::WouldBlock => {}
                    Err(_) => {
                        remove.push(*handle);
                    }
                }
            }
        }
        for handle in remove {
            if let Some(mut conn) = conns.remove(&handle) {
                let _ = conn.real.shutdown().await;
            }
            sockets.get_mut::<tcp::Socket>(handle).abort();
            sockets.remove(handle);
        }
    }
    Ok(())
}

/// Extract `(dst_ip, dst_port)` from an IPv4 TCP SYN packet.
fn syn_endpoint(pkt: &[u8]) -> Option<(Ipv4Addr, u16)> {
    if pkt.len() < 40 || pkt[0] >> 4 != 4 || pkt[9] != 6 {
        return None;
    }
    let ihl = (pkt[0] & 0x0f) as usize * 4;
    if ihl < 20 || pkt.len() < ihl + 20 {
        return None;
    }
    let flags = pkt[ihl + 13];
    if flags & 0x02 == 0 || flags & 0x10 != 0 {
        return None;
    }
    let dst = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]);
    let dport = u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]]);
    Some((dst, dport))
}
