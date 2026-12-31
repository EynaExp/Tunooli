//! Tunooli agent: reverse-connects (or binds) and relays flows for the proxy.
//!
//! No root required: L3 traffic is handled by an in-process userspace TCP/IP
//! stack when the proxy sends raw IP packets.

use clap::Parser;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use tunooli_core::cli::{load_profile, parse_pin, parse_psk};
use tunooli_core::{Engine, Role};
use tunooli_transport::ClientOptions;

#[derive(Parser, Debug)]
#[command(name = "tunooli-agent", version, about = "Reverse tunneling agent")]
struct Args {
    /// Proxy host:port to reverse-connect to
    #[arg(short = 'c', long)]
    connect: Option<SocketAddr>,

    /// Listen for the proxy to connect instead (pair with proxy 'connect_agent')
    #[arg(short = 'b', long)]
    bind: Option<SocketAddr>,

    /// Shared 64-char hex pre-shared key
    #[arg(short = 'p', long, env = "TUNOOLI_PSK")]
    psk: String,

    /// Pinned proxy public key (64 hex chars, printed by tunooli-proxy)
    #[arg(long, env = "TUNOOLI_PIN")]
    pin: String,

    /// Label shown in the proxy's `sessions` list (default user@hostname)
    #[arg(long)]
    name: Option<String>,

    /// Profile TOML file
    #[arg(long)]
    profile: Option<PathBuf>,

    /// Override profile carrier: h3 or ws
    #[arg(long)]
    carrier: Option<String>,

    /// Use TLS for the ws carrier
    #[arg(long)]
    tls: bool,

    /// Skip TLS certificate validation (outer camouflage only; the tunnel is
    /// authenticated by the pinned key and PSK)
    #[arg(long)]
    insecure: bool,

    /// Reduce log output
    #[arg(short, long)]
    quiet: bool,
}

#[tokio::main]
async fn main() {
    let args = Args::parse();
    let level = if args.quiet { "warn" } else { "info" };
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new(level)),
        )
        .with_target(false)
        .init();

    if let Err(err) = run(args).await {
        eprintln!("error: {err}");
        std::process::exit(1);
    }
}

fn default_name() -> String {
    let user = std::env::var("USER").unwrap_or_else(|_| "user".into());
    let host = std::env::var("HOSTNAME").unwrap_or_else(|_| "host".into());
    format!("{user}@{host}")
}

async fn run(args: Args) -> Result<(), String> {
    if args.connect.is_some() == args.bind.is_some() {
        return Err("pass exactly one of -c/--connect or -b/--bind".into());
    }
    let psk = parse_psk(&args.psk)?;
    let pin = parse_pin(&args.pin)?;
    let profile = load_profile(args.profile.as_deref(), args.carrier.as_deref())
        .map_err(|err| err.to_string())?;
    let name = args.name.unwrap_or_else(default_name);
    let use_tls = args.tls || profile.profile.carrier == tunooli_profile::CarrierKind::Webtransport;
    let insecure = args.insecure || use_tls;

    let engine = Engine::new(Role::Agent, profile.clone());

    if let Some(bind) = args.bind {
        let mut listener = tunooli_transport::serve(tunooli_transport::ServerOptions {
            bind,
            profile: profile.clone(),
            psk,
            tls: None,
            decoy_body: tunooli_core::cli::DEFAULT_DECOY.to_vec(),
        })
        .await
        .map_err(|err| err.to_string())?;
        println!(
            "agent listening on {} (use proxy 'connect_agent <addr>')",
            listener.local_addr()
        );
        loop {
            let stream = listener.accept().await.map_err(|err| err.to_string())?;
            let engine = Arc::clone(&engine);
            let name = name.clone();
            tokio::spawn(async move {
                if let Err(err) = engine.attach_agent(stream, pin, &psk, name).await {
                    tracing::warn!("bind handshake failed: {err}");
                }
            });
        }
    }

    let target = args.connect.expect("checked above");
    let host = target.ip().to_string();
    let mut backoff = 500u64;
    loop {
        match tunooli_transport::connect(ClientOptions {
            host: host.clone(),
            port: target.port(),
            profile: profile.clone(),
            psk,
            use_tls,
            insecure,
        })
        .await
        {
            Ok(stream) => {
                backoff = 500;
                if let Err(err) = engine.attach_agent(stream, pin, &psk, name.clone()).await {
                    tracing::warn!("handshake failed: {err}");
                } else {
                    println!("connected to {host}:{}", target.port());
                    let epoch = engine.current_epoch();
                    tokio::select! {
                        _ = engine.wait_close(epoch) => {
                            tracing::warn!("session lost, reconnecting");
                        }
                        _ = tokio::signal::ctrl_c() => return Ok(()),
                    }
                }
            }
            Err(err) => tracing::warn!("connect {host}:{} failed: {err}", target.port()),
        }
        tracing::info!(backoff_ms = backoff, "reconnecting");
        tokio::time::sleep(std::time::Duration::from_millis(backoff)).await;
        backoff = (backoff * 2).min(10_000);
    }
}
