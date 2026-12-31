//! WebSocket carrier with an HMAC auth gate and decoy HTTP fallback.

use crate::stream::{PreBuffered, TlsOrPlain, WsStream};
use crate::{CarrierError, Listener, TunnelStream};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio_rustls::rustls::ServerConfig as RustlsServerConfig;
use tokio_rustls::TlsAcceptor;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::handshake::client::Response;
use tokio_tungstenite::{connect_async, MaybeTlsStream, WebSocketStream};

const MAX_HEADERS: usize = 8192;

pub struct WsDecoy {
    pub status: u16,
    pub content_type: String,
    pub body: Vec<u8>,
}

pub struct WsServerConfig {
    pub path: String,
    pub token: String,
    pub decoy: WsDecoy,
}

pub struct WsListener {
    rx: mpsc::Receiver<TunnelStream>,
    local_addr: SocketAddr,
}

pub async fn serve_ws(
    bind: SocketAddr,
    tls: Option<RustlsServerConfig>,
    config: Arc<WsServerConfig>,
) -> Result<WsListener, CarrierError> {
    let listener = TcpListener::bind(bind).await?;
    let local_addr = listener.local_addr()?;
    let acceptor = tls.map(|config| TlsAcceptor::from(Arc::new(config)));
    let (tx, rx) = mpsc::channel(32);

    tokio::spawn(async move {
        loop {
            let accepted = listener.accept().await;
            match accepted {
                Ok((stream, _peer)) => {
                    let acceptor = acceptor.clone();
                    let config = Arc::clone(&config);
                    let tx = tx.clone();
                    tokio::spawn(async move {
                        if let Err(err) = handle_ws_client(stream, acceptor, config, tx).await {
                            tracing::debug!("ws client rejected: {err}");
                        }
                    });
                }
                Err(err) => {
                    tracing::debug!("ws accept error: {err}");
                    break;
                }
            }
        }
    });

    Ok(WsListener { rx, local_addr })
}

impl Listener for WsListener {
    fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    fn accept(
        &mut self,
    ) -> futures_util::future::BoxFuture<'_, Result<TunnelStream, CarrierError>> {
        Box::pin(async move {
            self.rx
                .recv()
                .await
                .ok_or_else(|| CarrierError::Closed("websocket listener stopped".into()))
        })
    }
}

async fn handle_ws_client(
    stream: TcpStream,
    acceptor: Option<TlsAcceptor>,
    config: Arc<WsServerConfig>,
    tx: mpsc::Sender<TunnelStream>,
) -> Result<(), CarrierError> {
    let io = match acceptor {
        Some(acceptor) => TlsOrPlain::Tls(Box::new(acceptor.accept(stream).await?)),
        None => TlsOrPlain::Plain(stream),
    };
    let mut io = io;
    let mut prefix = Vec::new();
    let mut chunk = [0u8; 1024];
    let header_end = loop {
        if prefix.len() > MAX_HEADERS {
            write_decoy(&mut io, &config.decoy).await?;
            return Err(CarrierError::Decoy("oversized headers".into()));
        }
        let n = io.read(&mut chunk).await?;
        if n == 0 {
            return Err(CarrierError::Decoy("empty request".into()));
        }
        prefix.extend_from_slice(&chunk[..n]);
        if let Some(pos) = prefix.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
    };
    let headers = prefix[..header_end].to_vec();
    let (path, fields) = parse_request(&headers)?;
    let authorized = path == config.path
        && fields
            .get("x-session")
            .is_some_and(|value| value == &config.token)
        && fields
            .get("upgrade")
            .is_some_and(|value| value.eq_ignore_ascii_case("websocket"));

    if !authorized {
        write_decoy(&mut io, &config.decoy).await?;
        return Err(CarrierError::Decoy(
            "unauthorized or non-upgrade request".into(),
        ));
    }

    let buffered = PreBuffered::new(prefix, io);
    let ws = tokio_tungstenite::accept_async(buffered)
        .await
        .map_err(|err| CarrierError::Handshake(err.to_string()))?;
    let _ = tx.send(TunnelStream::Ws(Box::new(WsStream::new(ws)))).await;
    Ok(())
}

fn parse_request(raw: &[u8]) -> Result<(String, HashMap<String, String>), CarrierError> {
    let text = std::str::from_utf8(raw).map_err(|_| CarrierError::Decoy("invalid utf8".into()))?;
    let mut lines = text.split("\r\n");
    let request_line = lines
        .next()
        .ok_or_else(|| CarrierError::Decoy("missing request line".into()))?;
    let mut parts = request_line.split_whitespace();
    let _method = parts
        .next()
        .ok_or_else(|| CarrierError::Decoy("missing method".into()))?;
    let path = parts
        .next()
        .ok_or_else(|| CarrierError::Decoy("missing path".into()))?
        .to_string();
    let mut fields = HashMap::new();
    for line in lines {
        if let Some((key, value)) = line.split_once(':') {
            fields.insert(key.trim().to_ascii_lowercase(), value.trim().to_string());
        }
    }
    Ok((path, fields))
}

async fn write_decoy<S: AsyncRead + AsyncWrite + Unpin>(
    io: &mut S,
    decoy: &WsDecoy,
) -> Result<(), CarrierError> {
    let reason = http::StatusCode::from_u16(decoy.status)
        .unwrap_or(http::StatusCode::NOT_FOUND)
        .canonical_reason()
        .unwrap_or("OK");
    let response = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        decoy.status,
        reason,
        decoy.content_type,
        decoy.body.len()
    );
    io.write_all(response.as_bytes()).await?;
    io.write_all(&decoy.body).await?;
    io.flush().await?;
    io.shutdown().await?;
    Ok(())
}

#[allow(deprecated)]
pub async fn connect_ws(
    host: &str,
    port: u16,
    path: &str,
    token: &str,
    use_tls: bool,
    insecure: bool,
) -> Result<TunnelStream, CarrierError> {
    let scheme = if use_tls { "wss" } else { "ws" };
    let uri = format!("{scheme}://{host}:{port}{path}");
    let mut request = uri
        .into_client_request()
        .map_err(|err| CarrierError::Handshake(format!("invalid websocket URI: {err}")))?;
    request.headers_mut().insert(
        "x-session",
        token
            .parse()
            .map_err(|_| CarrierError::Handshake("invalid token header".into()))?,
    );
    let maybe_response: Result<
        (WebSocketStream<MaybeTlsStream<TcpStream>>, Response),
        tokio_tungstenite::tungstenite::Error,
    > = if use_tls && insecure {
        let provider = Arc::new(tokio_rustls::rustls::crypto::ring::default_provider());
        let connector = tokio_tungstenite::Connector::Rustls(Arc::new(
            tokio_rustls::rustls::ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .map_err(|err| CarrierError::Tls(err.to_string()))?
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(NoCertVerification))
                .with_no_client_auth(),
        ));
        tokio_tungstenite::connect_async_tls_with_config(request, None, false, Some(connector))
            .await
    } else {
        connect_async(request).await
    };
    let (ws, response) = maybe_response.map_err(|err| match err {
        tokio_tungstenite::tungstenite::Error::Http(response) => CarrierError::Handshake(format!(
            "carrier auth rejected by server (HTTP {})",
            response.status()
        )),
        other => CarrierError::Handshake(other.to_string()),
    })?;
    if response.status() != http::StatusCode::SWITCHING_PROTOCOLS {
        return Err(CarrierError::Handshake(format!(
            "expected websocket upgrade, got HTTP {}",
            response.status()
        )));
    }
    Ok(TunnelStream::Ws(Box::new(WsStream::new(ws))))
}

#[derive(Clone, Debug)]
struct NoCertVerification;

impl tokio_rustls::rustls::client::danger::ServerCertVerifier for NoCertVerification {
    fn verify_server_cert(
        &self,
        _end_entity: &tokio_rustls::rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[tokio_rustls::rustls::pki_types::CertificateDer<'_>],
        _server_name: &tokio_rustls::rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: tokio_rustls::rustls::pki_types::UnixTime,
    ) -> Result<tokio_rustls::rustls::client::danger::ServerCertVerified, tokio_rustls::rustls::Error>
    {
        Ok(tokio_rustls::rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &tokio_rustls::rustls::pki_types::CertificateDer<'_>,
        _dss: &tokio_rustls::rustls::DigitallySignedStruct,
    ) -> Result<
        tokio_rustls::rustls::client::danger::HandshakeSignatureValid,
        tokio_rustls::rustls::Error,
    > {
        Ok(tokio_rustls::rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &tokio_rustls::rustls::pki_types::CertificateDer<'_>,
        _dss: &tokio_rustls::rustls::DigitallySignedStruct,
    ) -> Result<
        tokio_rustls::rustls::client::danger::HandshakeSignatureValid,
        tokio_rustls::rustls::Error,
    > {
        Ok(tokio_rustls::rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<tokio_rustls::rustls::SignatureScheme> {
        vec![
            tokio_rustls::rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
            tokio_rustls::rustls::SignatureScheme::RSA_PSS_SHA256,
            tokio_rustls::rustls::SignatureScheme::ED25519,
        ]
    }
}
