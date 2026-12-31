//! Minimal SOCKS5 server on the proxy host, routing CONNECT via a tunnel.

use crate::{Engine, FlowHandle};
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const REPLY_SUCCESS: [u8; 10] = [5, 0, 0, 1, 0, 0, 0, 0, 0, 0];
const REPLY_HOST_UNREACHABLE: [u8; 10] = [5, 5, 0, 1, 0, 0, 0, 0, 0, 0];
const REPLY_CMD_UNSUPPORTED: [u8; 10] = [5, 7, 0, 1, 0, 0, 0, 0, 0, 0];

pub async fn serve_socks5(engine: Arc<Engine>, bind: SocketAddr) -> std::io::Result<()> {
    let listener = TcpListener::bind(bind).await?;
    tracing::info!(addr = %listener.local_addr()?, "socks5 listening");
    loop {
        let Ok((socket, _)) = listener.accept().await else {
            break;
        };
        let engine = Arc::clone(&engine);
        tokio::spawn(async move {
            if let Err(err) = handle_client(socket, engine).await {
                tracing::debug!("socks5 client error: {err}");
            }
        });
    }
    Ok(())
}

async fn handle_client(mut socket: TcpStream, engine: Arc<Engine>) -> std::io::Result<()> {
    let mut header = [0u8; 2];
    socket.read_exact(&mut header).await?;
    if header[0] != 5 {
        return Ok(());
    }
    let mut methods = vec![0u8; header[1] as usize];
    socket.read_exact(&mut methods).await?;
    socket.write_all(&[5, 0]).await?;

    let mut request = [0u8; 4];
    socket.read_exact(&mut request).await?;
    if request[0] != 5 || request[1] != 1 {
        socket.write_all(&REPLY_CMD_UNSUPPORTED).await?;
        return Ok(());
    }
    let host = match request[3] {
        1 => {
            let mut ip = [0u8; 4];
            socket.read_exact(&mut ip).await?;
            format!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3])
        }
        3 => {
            let mut len = [0u8; 1];
            socket.read_exact(&mut len).await?;
            let mut bytes = vec![0u8; len[0] as usize];
            socket.read_exact(&mut bytes).await?;
            String::from_utf8(bytes).unwrap_or_default()
        }
        4 => {
            let mut ip = [0u8; 16];
            socket.read_exact(&mut ip).await?;
            let groups: Vec<String> = ip
                .chunks(2)
                .map(|c| format!("{:x}{:x}", c[0], c[1]))
                .collect();
            format!("[{}]", groups.join(":"))
        }
        _ => {
            socket.write_all(&REPLY_HOST_UNREACHABLE).await?;
            return Ok(());
        }
    };
    let mut port_bytes = [0u8; 2];
    socket.read_exact(&mut port_bytes).await?;
    let port = u16::from_be_bytes(port_bytes);

    let tunnel = match engine.active_tunnel().await {
        Ok(tunnel) => tunnel,
        Err(_) => {
            socket.write_all(&REPLY_HOST_UNREACHABLE).await?;
            return Ok(());
        }
    };
    let mut handle: FlowHandle = match engine.open_flow(&host, port, &tunnel).await {
        Ok(handle) => handle,
        Err(err) => {
            tracing::debug!(%host, port, "socks5 dial failed: {err}");
            socket.write_all(&REPLY_HOST_UNREACHABLE).await?;
            return Ok(());
        }
    };
    socket.write_all(&REPLY_SUCCESS).await?;
    let _ = tokio::io::copy_bidirectional(&mut socket, &mut handle).await;
    Ok(())
}
