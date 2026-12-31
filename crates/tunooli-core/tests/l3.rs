//! In-process test of the unprivileged userspace TCP/IP stack (`smoltcp` AnyIP).
//! No root or TUN device required: a second smoltcp interface plays the kernel
//! side of the tunnel, and the agent stack dials a real local TCP server.

use smoltcp::iface::{Config, Interface, SocketSet};
use smoltcp::socket::tcp;
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, Ipv4Address};
use std::collections::VecDeque;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tunooli_core::l3::{run_agent_stack, QueueDevice};
use tunooli_core::TunnelSender;
use tunooli_proto::Message;

#[tokio::test]
async fn userspace_anyip_stack_relays_tcp() {
    let echo = TcpListener::bind("127.0.0.1:0").await.expect("echo bind");
    let echo_port = echo.local_addr().expect("echo addr").port();
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = echo.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 256];
                while let Ok(n) = socket.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    if socket.write_all(b"ECHO:").await.is_err()
                        || socket.write_all(&buf[..n]).await.is_err()
                    {
                        break;
                    }
                }
            });
        }
    });

    let (tunnel_tx, mut tunnel_rx) = mpsc::channel::<Message>(64);
    let tunnel = TunnelSender::new(tunnel_tx, 1);
    let (agent_rx_tx, agent_rx) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        let _ = run_agent_stack(agent_rx, tunnel).await;
    });

    let start = std::time::Instant::now();
    let now = || SmolInstant::from_millis(start.elapsed().as_millis() as i64);
    let mut client_dev = QueueDevice {
        rx: VecDeque::new(),
        tx: VecDeque::new(),
    };
    let mut iface = Interface::new(Config::new(HardwareAddress::Ip), &mut client_dev, now());
    iface.update_ip_addrs(|addrs| {
        let _ = addrs.push(IpCidr::new(
            IpAddress::Ipv4(Ipv4Address::new(10, 10, 0, 1)),
            30,
        ));
    });
    let _ = iface
        .routes_mut()
        .add_default_ipv4_route(Ipv4Address::new(10, 10, 0, 1));
    let mut sockets = SocketSet::new(Vec::new());
    let mut sock = tcp::Socket::new(
        tcp::SocketBuffer::new(vec![0u8; 4096]),
        tcp::SocketBuffer::new(vec![0u8; 4096]),
    );
    sock.connect(
        iface.context(),
        (Ipv4Address::new(127, 0, 0, 1), echo_port),
        (IpAddress::Ipv4(Ipv4Address::new(10, 10, 0, 1)), 12345),
    )
    .expect("client connect");
    let handle = sockets.add(sock);

    let mut sent = false;
    let mut received = Vec::new();
    for _ in 0..600 {
        let _ = iface.poll(now(), &mut client_dev, &mut sockets);
        while let Some(pkt) = client_dev.tx.pop_front() {
            let _ = agent_rx_tx.send(pkt);
        }
        while let Ok(msg) = tunnel_rx.try_recv() {
            if let Message::Packet { data, .. } = msg {
                client_dev.rx.push_back(data);
            }
        }
        let sock = sockets.get_mut::<tcp::Socket>(handle);
        if sock.can_send() && !sent && sock.send_slice(b"PING").unwrap_or(0) == 4 {
            sent = true;
        }
        let mut buf = [0u8; 128];
        while sock.can_recv() {
            if let Ok(n) = sock.recv_slice(&mut buf) {
                if n == 0 {
                    break;
                }
                received.extend_from_slice(&buf[..n]);
            }
        }
        if received.starts_with(b"ECHO:PING") {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert_eq!(received, b"ECHO:PING");
}
