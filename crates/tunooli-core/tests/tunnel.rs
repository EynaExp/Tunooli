//! End-to-end integration tests: real carrier, real handshake, real TCP relays.

use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tunooli_core::cli::{load_profile, DEFAULT_DECOY};
use tunooli_core::{Engine, Role};
use tunooli_proto::{Message, Psk, ServerIdentity};
use tunooli_transport::{ClientOptions, ServerOptions};

const PSK: Psk = [0xAB; 32];
const OTHER_PSK: Psk = [0xCD; 32];

async fn echo_server() -> (String, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("echo bind");
    let addr = listener.local_addr().expect("echo addr").to_string();
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                while let Ok(n) = socket.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    if socket.write_all(b"PONG:").await.is_err()
                        || socket.write_all(&buf[..n]).await.is_err()
                    {
                        break;
                    }
                }
            });
        }
    });
    (addr, handle)
}

async fn free_addr() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("free bind");
    listener.local_addr().expect("free addr").to_string()
}

async fn roundtrip(addr: &str, payload: &[u8]) -> String {
    let mut socket = TcpStream::connect(addr).await.expect("connect forward");
    socket.write_all(payload).await.expect("write");
    let mut response = vec![0u8; 64 + payload.len()];
    let n = tokio::time::timeout(Duration::from_secs(3), socket.read(&mut response))
        .await
        .expect("read timeout")
        .expect("read");
    String::from_utf8_lossy(&response[..n]).to_string()
}

async fn wait_for_sessions(engine: &Engine, count: usize) {
    for _ in 0..100 {
        if engine.list_sessions().await.len() >= count {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("expected {count} sessions");
}

#[tokio::test]
async fn ws_tunnel_forward_and_decoy() {
    let profile = load_profile(None, Some("ws")).expect("profile");
    let (echo_addr, _echo) = echo_server().await;
    let proxy_addr = free_addr().await;
    let proxy_socket: std::net::SocketAddr = proxy_addr.parse().expect("addr");
    let identity = ServerIdentity::generate();
    let pinned = identity.public;

    let listener = tunooli_transport::serve(ServerOptions {
        bind: proxy_socket,
        profile: profile.clone(),
        psk: PSK,
        tls: None,
        decoy_body: DEFAULT_DECOY.to_vec(),
    })
    .await
    .expect("serve ws");

    let proxy = Engine::new(Role::Proxy, profile.clone());
    tokio::spawn({
        let proxy = Arc::clone(&proxy);
        async move {
            let _ = proxy.serve_forever(listener, identity, PSK).await;
        }
    });

    let agent_profile = load_profile(None, Some("ws")).expect("agent profile");
    let host = proxy_socket.ip().to_string();
    let stream = tunooli_transport::connect(ClientOptions {
        host,
        port: proxy_socket.port(),
        profile: agent_profile.clone(),
        psk: PSK,
        use_tls: false,
        insecure: false,
    })
    .await
    .expect("agent connect");
    let agent = Engine::new(Role::Agent, agent_profile);
    agent
        .attach_agent(stream, pinned, &PSK, "test-agent".into())
        .await
        .expect("attach");
    wait_for_sessions(&proxy, 1).await;

    let forward_addr = free_addr().await;
    proxy
        .add_local_listener(forward_addr.clone(), echo_addr.clone())
        .await
        .expect("forward");
    assert_eq!(roundtrip(&forward_addr, b"HELLO").await, "PONG:HELLO");

    // Unauthenticated HTTP request receives the decoy document.
    let mut socket = TcpStream::connect(&proxy_addr)
        .await
        .expect("decoy connect");
    socket
        .write_all(b"GET /v2/assets/chunk HTTP/1.0\r\n\r\n")
        .await
        .expect("decoy write");
    let mut body = Vec::new();
    socket.read_to_end(&mut body).await.expect("decoy read");
    let text = String::from_utf8_lossy(&body);
    assert!(text.starts_with("HTTP/1.1 200 OK"), "got {text}");
    assert!(text.contains("Static Asset CDN"), "got {text}");
}

#[tokio::test]
async fn ws_chained_listener_pivot() {
    let profile = load_profile(None, Some("ws")).expect("profile");
    let (echo_addr, _echo) = echo_server().await;
    let proxy_addr = free_addr().await;
    let proxy_socket: std::net::SocketAddr = proxy_addr.parse().expect("addr");
    let identity = ServerIdentity::generate();
    let pinned = identity.public;

    let listener = tunooli_transport::serve(ServerOptions {
        bind: proxy_socket,
        profile: profile.clone(),
        psk: PSK,
        tls: None,
        decoy_body: DEFAULT_DECOY.to_vec(),
    })
    .await
    .expect("serve ws");
    let proxy = Engine::new(Role::Proxy, profile.clone());
    tokio::spawn({
        let proxy = Arc::clone(&proxy);
        async move {
            let _ = proxy.serve_forever(listener, identity, PSK).await;
        }
    });

    let agent_profile = load_profile(None, Some("ws")).expect("agent profile");
    let host = proxy_socket.ip().to_string();
    let stream = tunooli_transport::connect(ClientOptions {
        host: host.clone(),
        port: proxy_socket.port(),
        profile: agent_profile.clone(),
        psk: PSK,
        use_tls: false,
        insecure: false,
    })
    .await
    .expect("agent A connect");
    let agent_a = Engine::new(Role::Agent, agent_profile.clone());
    agent_a
        .attach_agent(stream, pinned, &PSK, "test-agent".into())
        .await
        .expect("attach A");
    wait_for_sessions(&proxy, 1).await;

    // Tell agent A to listen locally and relay accepted peers back to the proxy.
    let pivot_addr = free_addr().await;
    let id = proxy
        .next_listener_id()
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    proxy
        .active_tunnel()
        .await
        .expect("tunnel A")
        .send(Message::ListenerAdd {
            id,
            bind: pivot_addr.clone(),
            target: proxy_addr.clone(),
        })
        .expect("send listener_add");

    // Wait for agent A to bind the pivot listener.
    let mut bound = false;
    for _ in 0..100 {
        if TcpStream::connect(&pivot_addr).await.is_ok() {
            // This probe opens a flow to the proxy listener and fails the
            // handshake; harmless, and confirms the listener is active.
            bound = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(bound, "pivot listener did not bind");

    let stream_b = tunooli_transport::connect(ClientOptions {
        host: proxy_socket.ip().to_string(),
        port: pivot_addr
            .parse::<std::net::SocketAddr>()
            .expect("addr")
            .port(),
        profile: agent_profile.clone(),
        psk: PSK,
        use_tls: false,
        insecure: false,
    })
    .await
    .expect("agent B connect through pivot");
    let agent_b = Engine::new(Role::Agent, agent_profile);
    agent_b
        .attach_agent(stream_b, pinned, &PSK, "test-agent-b".into())
        .await
        .expect("attach B");
    wait_for_sessions(&proxy, 2).await;

    let forward_addr = free_addr().await;
    proxy
        .add_local_listener(forward_addr.clone(), echo_addr)
        .await
        .expect("forward through chain");
    assert_eq!(roundtrip(&forward_addr, b"CHAIN").await, "PONG:CHAIN");
}

#[tokio::test]
async fn ws_three_hop_chain() {
    let profile = load_profile(None, Some("ws")).expect("profile");
    let (echo_addr, _echo) = echo_server().await;
    let proxy_addr = free_addr().await;
    let proxy_socket: std::net::SocketAddr = proxy_addr.parse().expect("addr");
    let identity = ServerIdentity::generate();
    let pinned = identity.public;

    let listener = tunooli_transport::serve(ServerOptions {
        bind: proxy_socket,
        profile: profile.clone(),
        psk: PSK,
        tls: None,
        decoy_body: DEFAULT_DECOY.to_vec(),
    })
    .await
    .expect("serve ws");
    let proxy = Engine::new(Role::Proxy, profile.clone());
    tokio::spawn({
        let proxy = Arc::clone(&proxy);
        async move {
            let _ = proxy.serve_forever(listener, identity, PSK).await;
        }
    });

    let host = proxy_socket.ip().to_string();
    let agents = [
        Engine::new(
            Role::Agent,
            load_profile(None, Some("ws")).expect("profile"),
        ),
        Engine::new(
            Role::Agent,
            load_profile(None, Some("ws")).expect("profile"),
        ),
        Engine::new(
            Role::Agent,
            load_profile(None, Some("ws")).expect("profile"),
        ),
    ];
    let mut listen_addr = proxy_addr.clone();
    for (hop, agent) in agents.iter().enumerate() {
        let port: u16 = listen_addr
            .rsplit_once(':')
            .expect("port")
            .1
            .parse()
            .expect("port");
        let stream = tunooli_transport::connect(ClientOptions {
            host: host.clone(),
            port,
            profile: load_profile(None, Some("ws")).expect("profile"),
            psk: PSK,
            use_tls: false,
            insecure: false,
        })
        .await
        .expect("agent connect");
        agent
            .attach_agent(stream, pinned, &PSK, "test-agent".into())
            .await
            .expect("attach agent");
        wait_for_sessions(&proxy, hop + 1).await;

        if hop < 2 {
            let next_addr = free_addr().await;
            let tunnel = proxy
                .tunnel_for((hop + 1) as u32)
                .await
                .expect("session tunnel");
            let id = proxy
                .next_listener_id()
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            tunnel
                .send(Message::ListenerAdd {
                    id,
                    bind: next_addr.clone(),
                    target: proxy_addr.clone(),
                })
                .expect("send listener_add");
            let mut bound = false;
            for _ in 0..100 {
                if TcpStream::connect(&next_addr).await.is_ok() {
                    bound = true;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            assert!(bound, "pivot listener {hop} did not bind");
            listen_addr = next_addr;
        }
    }

    proxy.select_session(3).await.expect("select agent C");
    let forward_addr = free_addr().await;
    proxy
        .add_local_listener(forward_addr.clone(), echo_addr)
        .await
        .expect("forward through 3 hops");
    assert_eq!(
        roundtrip(&forward_addr, b"THREE_HOPS").await,
        "PONG:THREE_HOPS"
    );
}

#[tokio::test]
async fn h3_tunnel_forward() {
    let profile = load_profile(None, Some("h3")).expect("profile");
    let (echo_addr, _echo) = echo_server().await;
    let proxy_addr = free_addr().await;
    let proxy_socket: std::net::SocketAddr = proxy_addr.parse().expect("addr");
    let identity = ServerIdentity::generate();
    let pinned = identity.public;

    let listener = tunooli_transport::serve(ServerOptions {
        bind: proxy_socket,
        profile: profile.clone(),
        psk: PSK,
        tls: None,
        decoy_body: DEFAULT_DECOY.to_vec(),
    })
    .await
    .expect("serve h3");
    let proxy = Engine::new(Role::Proxy, profile.clone());
    tokio::spawn({
        let proxy = Arc::clone(&proxy);
        async move {
            let _ = proxy.serve_forever(listener, identity, PSK).await;
        }
    });

    let stream = tunooli_transport::connect(ClientOptions {
        host: proxy_socket.ip().to_string(),
        port: proxy_socket.port(),
        profile: load_profile(None, Some("h3")).expect("profile"),
        psk: PSK,
        use_tls: true,
        insecure: true,
    })
    .await
    .expect("agent h3 connect");
    let agent = Engine::new(
        Role::Agent,
        load_profile(None, Some("h3")).expect("profile"),
    );
    agent
        .attach_agent(stream, pinned, &PSK, "test-agent".into())
        .await
        .expect("attach h3");
    wait_for_sessions(&proxy, 1).await;

    let forward_addr = free_addr().await;
    proxy
        .add_local_listener(forward_addr.clone(), echo_addr)
        .await
        .expect("forward h3");
    assert_eq!(roundtrip(&forward_addr, b"QUIC").await, "PONG:QUIC");
}

#[tokio::test]
async fn carrier_rejects_wrong_psk() {
    let profile = load_profile(None, Some("ws")).expect("profile");
    let proxy_addr = free_addr().await;
    let proxy_socket: std::net::SocketAddr = proxy_addr.parse().expect("addr");
    let identity = ServerIdentity::generate();
    let listener = tunooli_transport::serve(ServerOptions {
        bind: proxy_socket,
        profile: profile.clone(),
        psk: PSK,
        tls: None,
        decoy_body: DEFAULT_DECOY.to_vec(),
    })
    .await
    .expect("serve ws");
    let proxy = Engine::new(Role::Proxy, profile);
    tokio::spawn(async move {
        let _ = proxy.serve_forever(listener, identity, PSK).await;
    });

    let result = tunooli_transport::connect(ClientOptions {
        host: proxy_socket.ip().to_string(),
        port: proxy_socket.port(),
        profile: load_profile(None, Some("ws")).expect("profile"),
        psk: OTHER_PSK,
        use_tls: false,
        insecure: false,
    })
    .await;
    assert!(result.is_err(), "wrong PSK must be rejected");
}
