//! Stealth-oriented carriers for the Tunooli tunnel.
//!
//! Both carriers share the same HMAC auth token derived from the PSK, enforce
//! the profile's HTTP path, and serve a decoy document to unauthenticated
//! probes. Authenticated connections expose a single ordered byte stream for
//! `tunooli-proto`'s encrypted frames.

mod h3;
mod stream;
mod ws;

use futures_util::future::BoxFuture;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::io;
use std::net::SocketAddr;
use std::path::Path;
use std::pin::Pin;
use std::task::{Context, Poll};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio_rustls::rustls::{RootCertStore, ServerConfig as RustlsServerConfig};
use tunooli_profile::{CarrierKind, Profile};
use tunooli_proto::Psk;
use wtransport::tls::{Certificate, CertificateChain, Identity, PrivateKey};

pub use ws::WsDecoy;

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Error)]
pub enum CarrierError {
    #[error("io error: {0}")]
    Io(#[from] io::Error),
    #[error("tls error: {0}")]
    Tls(String),
    #[error("handshake error: {0}")]
    Handshake(String),
    #[error("http3 error: {0}")]
    H3(String),
    #[error("decoy served: {0}")]
    Decoy(String),
    #[error("listener closed: {0}")]
    Closed(String),
}

/// Deterministic carrier-level auth token so the CLI only needs one shared `-psk`.
pub fn auth_token(psk: &Psk) -> String {
    let mut mac =
        <HmacSha256 as Mac>::new_from_slice(psk).expect("HMAC-SHA256 accepts keys of any length");
    mac.update(b"tunooli-carrier-auth-v1");
    hex::encode(mac.finalize().into_bytes())
}

pub trait AsyncIo: AsyncRead + AsyncWrite + Send + Unpin {}

impl<T: AsyncRead + AsyncWrite + Send + Unpin> AsyncIo for T {}

type BoxedStream = Box<dyn AsyncIo>;

/// Keeps the parent WebTransport connection alive for the lifetime of its stream.
pub struct H3Stream {
    bi: wtransport::stream::BiStream,
    _conn: std::sync::Arc<wtransport::Connection>,
}

impl H3Stream {
    pub fn new(
        bi: wtransport::stream::BiStream,
        conn: std::sync::Arc<wtransport::Connection>,
    ) -> Self {
        Self { bi, _conn: conn }
    }
}

impl AsyncRead for H3Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        dst: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.bi).poll_read(cx, dst)
    }
}

impl AsyncWrite for H3Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.bi).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.bi).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.bi).poll_shutdown(cx)
    }
}

pub enum TunnelStream {
    Ws(BoxedStream),
    H3(H3Stream),
}

pub enum TunnelReader {
    Ws(tokio::io::ReadHalf<BoxedStream>),
    H3(tokio::io::ReadHalf<H3Stream>),
}

pub enum TunnelWriter {
    Ws(tokio::io::WriteHalf<BoxedStream>),
    H3(tokio::io::WriteHalf<H3Stream>),
}

impl TunnelStream {
    pub fn split(self) -> (TunnelReader, TunnelWriter) {
        match self {
            Self::Ws(stream) => {
                let (r, w) = tokio::io::split(stream);
                (TunnelReader::Ws(r), TunnelWriter::Ws(w))
            }
            Self::H3(stream) => {
                let (r, w) = tokio::io::split(stream);
                (TunnelReader::H3(r), TunnelWriter::H3(w))
            }
        }
    }
}

impl AsyncRead for TunnelReader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        dst: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Ws(inner) => Pin::new(inner).poll_read(cx, dst),
            Self::H3(inner) => Pin::new(inner).poll_read(cx, dst),
        }
    }
}

impl AsyncWrite for TunnelWriter {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match &mut *self {
            Self::Ws(inner) => Pin::new(inner).poll_write(cx, buf),
            Self::H3(inner) => Pin::new(inner).poll_write(cx, buf),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Ws(inner) => Pin::new(inner).poll_flush(cx),
            Self::H3(inner) => Pin::new(inner).poll_flush(cx),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Ws(inner) => Pin::new(inner).poll_shutdown(cx),
            Self::H3(inner) => Pin::new(inner).poll_shutdown(cx),
        }
    }
}

impl AsyncRead for TunnelStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        dst: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Ws(inner) => Pin::new(inner).poll_read(cx, dst),
            Self::H3(inner) => Pin::new(inner).poll_read(cx, dst),
        }
    }
}

impl AsyncWrite for TunnelStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match &mut *self {
            Self::Ws(inner) => Pin::new(inner).poll_write(cx, buf),
            Self::H3(inner) => Pin::new(inner).poll_write(cx, buf),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Ws(inner) => Pin::new(inner).poll_flush(cx),
            Self::H3(inner) => Pin::new(inner).poll_flush(cx),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Ws(inner) => Pin::new(inner).poll_shutdown(cx),
            Self::H3(inner) => Pin::new(inner).poll_shutdown(cx),
        }
    }
}

pub trait Listener: Send {
    fn local_addr(&self) -> SocketAddr;
    fn accept(&mut self) -> BoxFuture<'_, Result<TunnelStream, CarrierError>>;
}

pub struct ServerOptions {
    pub bind: SocketAddr,
    pub profile: Profile,
    pub psk: Psk,
    /// PEM cert + key; if omitted, a self-signed identity is generated.
    pub tls: Option<(Vec<u8>, Vec<u8>)>,
    pub decoy_body: Vec<u8>,
}

pub struct ClientOptions {
    pub host: String,
    pub port: u16,
    pub profile: Profile,
    pub psk: Psk,
    pub use_tls: bool,
    pub insecure: bool,
}

pub async fn serve(opts: ServerOptions) -> Result<Box<dyn Listener>, CarrierError> {
    match opts.profile.profile.carrier {
        CarrierKind::Webtransport => {
            let identity = match opts.tls {
                Some((cert, key)) => Some(load_wt_identity(&cert, &key)?),
                None => None,
            };
            Ok(Box::new(
                h3::serve_h3(opts.bind, &opts.profile, &opts.psk, identity).await?,
            ))
        }
        CarrierKind::WsH2 => {
            let tls = match opts.tls {
                Some((cert, key)) => Some(load_rustls_server(&cert, &key)?),
                None => None,
            };
            let config = std::sync::Arc::new(ws::WsServerConfig {
                path: opts.profile.profile.path.clone(),
                token: auth_token(&opts.psk),
                decoy: WsDecoy {
                    status: opts.profile.decoy.status,
                    content_type: opts.profile.decoy.content_type.clone(),
                    body: opts.decoy_body,
                },
            });
            Ok(Box::new(ws::serve_ws(opts.bind, tls, config).await?))
        }
        CarrierKind::Doh => Err(CarrierError::Handshake(
            "doh carrier is not implemented yet".into(),
        )),
    }
}

pub async fn connect(opts: ClientOptions) -> Result<TunnelStream, CarrierError> {
    match opts.profile.profile.carrier {
        CarrierKind::Webtransport => {
            h3::connect_h3(
                &opts.host,
                opts.port,
                &opts.profile,
                &opts.psk,
                opts.insecure,
            )
            .await
        }
        CarrierKind::WsH2 => {
            ws::connect_ws(
                &opts.host,
                opts.port,
                &opts.profile.profile.path,
                &auth_token(&opts.psk),
                opts.use_tls,
                opts.insecure,
            )
            .await
        }
        CarrierKind::Doh => Err(CarrierError::Handshake(
            "doh carrier is not implemented yet".into(),
        )),
    }
}

#[allow(deprecated)]
fn load_rustls_server(cert_pem: &[u8], key_pem: &[u8]) -> Result<RustlsServerConfig, CarrierError> {
    let certs = load_certs(cert_pem)?;
    let key = load_private_key(key_pem)?;
    RustlsServerConfig::builder_with_provider(std::sync::Arc::new(
        tokio_rustls::rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|err| CarrierError::Tls(err.to_string()))?
    .with_no_client_auth()
    .with_single_cert(certs, key)
    .map_err(|err| CarrierError::Tls(err.to_string()))
}

fn load_wt_identity(cert_pem: &[u8], key_pem: &[u8]) -> Result<Identity, CarrierError> {
    let cert_der = rustls_pemfile::certs(&mut std::io::Cursor::new(cert_pem))
        .next()
        .ok_or_else(|| CarrierError::Tls("no certificate in PEM".into()))?
        .map_err(|err| CarrierError::Tls(err.to_string()))?;
    let key_der = rustls_pemfile::private_key(&mut std::io::Cursor::new(key_pem))
        .map_err(|err| CarrierError::Tls(err.to_string()))?
        .ok_or_else(|| CarrierError::Tls("no private key in PEM".into()))?;
    let cert = Certificate::from_der(cert_der.to_vec())
        .map_err(|err| CarrierError::Tls(err.to_string()))?;
    let key = PrivateKey::from_der_pkcs8(key_der.secret_der().to_vec());
    Ok(Identity::new(CertificateChain::single(cert), key))
}

fn load_certs(pem: &[u8]) -> Result<Vec<CertificateDer<'static>>, CarrierError> {
    rustls_pemfile::certs(&mut std::io::Cursor::new(pem))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|err| CarrierError::Tls(err.to_string()))
}

fn load_private_key(pem: &[u8]) -> Result<PrivateKeyDer<'static>, CarrierError> {
    rustls_pemfile::private_key(&mut std::io::Cursor::new(pem))
        .map_err(|err| CarrierError::Tls(err.to_string()))?
        .ok_or_else(|| CarrierError::Tls("no private key in PEM".into()))
}

pub fn public_suffix_root_store() -> RootCertStore {
    RootCertStore::empty()
}

pub fn decoy_from_file(path: impl AsRef<Path>) -> Result<Vec<u8>, CarrierError> {
    Ok(std::fs::read(path)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auth_token_is_stable_and_psk_bound() {
        assert_eq!(auth_token(&[1u8; 32]), auth_token(&[1u8; 32]));
        assert_ne!(auth_token(&[1u8; 32]), auth_token(&[2u8; 32]));
        assert_eq!(auth_token(&[1u8; 32]).len(), 64);
    }
}
