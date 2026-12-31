//! HTTP/3 WebTransport carrier (QUIC + TLS 1.3) with a decoy-gated session path.

use crate::{CarrierError, H3Stream, Listener, TunnelStream};
use futures_util::future::BoxFuture;
use std::net::{SocketAddr, SocketAddrV4};
use std::sync::Arc;
use tokio::sync::mpsc;
use tunooli_profile::Profile;
use tunooli_proto::Psk;
use wtransport::endpoint::{ConnectOptions, IncomingSession};
use wtransport::stream::BiStream;
use wtransport::{ClientConfig, Endpoint, Identity, ServerConfig};

pub struct H3Listener {
    rx: mpsc::Receiver<TunnelStream>,
    local_addr: SocketAddr,
}

pub async fn serve_h3(
    bind: SocketAddr,
    profile: &Profile,
    psk: &Psk,
    identity: Option<Identity>,
) -> Result<H3Listener, CarrierError> {
    let identity = match identity {
        Some(identity) => identity,
        None => Identity::self_signed([profile.profile.sni.as_str()])
            .map_err(|err| CarrierError::Tls(format!("self-signed identity: {err}")))?,
    };
    let port = bind.port();
    let config = ServerConfig::builder()
        .with_bind_default(port)
        .with_identity(identity)
        .keep_alive_interval(Some(std::time::Duration::from_secs(10)))
        .build();
    let endpoint =
        Endpoint::server(config).map_err(|err| CarrierError::H3(format!("endpoint: {err}")))?;
    let local_addr = SocketAddrV4::new(
        std::net::Ipv4Addr::UNSPECIFIED,
        endpoint.local_addr()?.port(),
    )
    .into();
    let token = crate::auth_token(psk);
    let expected_path = profile.profile.path.clone();
    let (tx, rx) = mpsc::channel(32);

    tokio::spawn(async move {
        loop {
            let incoming: IncomingSession = endpoint.accept().await;
            let tx = tx.clone();
            let token = token.clone();
            let path = expected_path.clone();
            tokio::spawn(async move {
                if let Err(err) = handle_session(incoming, &path, &token, tx).await {
                    tracing::debug!("h3 session rejected: {err}");
                }
            });
        }
    });

    Ok(H3Listener { rx, local_addr })
}

async fn handle_session(
    incoming: IncomingSession,
    expected_path: &str,
    expected_token: &str,
    tx: mpsc::Sender<TunnelStream>,
) -> Result<(), CarrierError> {
    let request = incoming
        .await
        .map_err(|err| CarrierError::H3(format!("session request: {err}")))?;
    let authorized = request.path() == expected_path
        && request
            .headers()
            .get("x-session")
            .is_some_and(|value| value == expected_token);
    if !authorized {
        request.not_found().await;
        return Err(CarrierError::Decoy("unauthorized h3 session".into()));
    }
    let connection = request
        .accept()
        .await
        .map_err(|err| CarrierError::H3(format!("accept session: {err}")))?;
    let bi = connection
        .accept_bi()
        .await
        .map_err(|err| CarrierError::H3(format!("accept_bi: {err}")))?;
    let _ = tx
        .send(TunnelStream::H3(H3Stream::new(
            BiStream::from(bi),
            Arc::new(connection),
        )))
        .await;
    Ok(())
}

impl Listener for H3Listener {
    fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    fn accept(&mut self) -> BoxFuture<'_, Result<TunnelStream, CarrierError>> {
        Box::pin(async move {
            self.rx
                .recv()
                .await
                .ok_or_else(|| CarrierError::Closed("h3 listener stopped".into()))
        })
    }
}

pub async fn connect_h3(
    host: &str,
    port: u16,
    profile: &Profile,
    psk: &Psk,
    insecure: bool,
) -> Result<TunnelStream, CarrierError> {
    let builder = ClientConfig::builder().with_bind_default();
    let config = if insecure {
        builder.with_no_cert_validation().build()
    } else {
        builder.with_native_certs().build()
    };
    let endpoint = Endpoint::client(config)
        .map_err(|err| CarrierError::H3(format!("client endpoint: {err}")))?;
    let url = format!("https://{host}:{port}{}", profile.profile.path);
    let options = ConnectOptions::builder(url)
        .add_header("x-session", crate::auth_token(psk))
        .build();
    let connection = endpoint
        .connect(options)
        .await
        .map_err(|err| CarrierError::H3(format!("connect: {err}")))?;
    let bi = connection
        .open_bi()
        .await
        .map_err(|err| CarrierError::H3(format!("open_bi: {err}")))?
        .await
        .map_err(|err| CarrierError::H3(format!("open_bi ready: {err}")))?;
    Ok(TunnelStream::H3(H3Stream::new(
        BiStream::from(bi),
        Arc::new(connection),
    )))
}
