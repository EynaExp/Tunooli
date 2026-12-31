//! Tunooli proxy: accepts reverse agent connections and exposes a console,
//! SOCKS5 proxy, local TCP forwards, and a privileged TUN interface for L3.

mod style;

use clap::Parser;
use colored::Colorize;
use rustyline::completion::{Completer, Pair};
use rustyline::error::ReadlineError;
use rustyline::highlight::Highlighter;
use rustyline::hint::Hinter;
use rustyline::validate::Validator;
use rustyline::ExternalPrinter;
use rustyline::{Config, Context as RlContext, Editor, Helper};
use std::io::IsTerminal;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use tunooli_core::cli::{load_profile, parse_psk, random_psk, DEFAULT_DECOY};
use tunooli_core::{Engine, Role};
use tunooli_profile::Profile;
use tunooli_proto::{Message, Psk, ServerIdentity};
use tunooli_transport::{ClientOptions, ServerOptions};

#[derive(Parser, Debug)]
#[command(name = "tunooli-proxy", version, about = "Reverse tunneling proxy")]
struct Args {
    /// Address to listen for agent connections
    #[arg(short = 'l', long, default_value = "0.0.0.0:443")]
    listen: SocketAddr,

    /// Shared 64-char hex pre-shared key (generated if omitted)
    #[arg(short = 'p', long, env = "TUNOOLI_PSK")]
    psk: Option<String>,

    /// Fixed 64-char hex X25519 server private key (generated if omitted)
    #[arg(long)]
    server_key: Option<String>,

    /// Profile TOML file
    #[arg(long)]
    profile: Option<PathBuf>,

    /// Override profile carrier: h3 or ws
    #[arg(long)]
    carrier: Option<String>,

    /// TLS certificate PEM (optional; H3 auto-generates a self-signed cert)
    #[arg(long)]
    cert: Option<PathBuf>,

    /// TLS private key PEM
    #[arg(long)]
    key: Option<PathBuf>,

    /// Start a SOCKS5 listener on this address, e.g. 127.0.0.1:1080
    #[arg(long)]
    socks: Option<SocketAddr>,

    /// Local forward "127.0.0.1:8080=10.0.0.5:80" (repeatable)
    #[arg(long = "forward")]
    forwards: Vec<String>,

    /// Create a TUN interface for L3 mode (requires root/sudo)
    #[arg(long)]
    tun: Option<String>,

    /// TUN interface address/prefix (default 10.10.0.1/30)
    #[arg(long, default_value = "10.10.0.1/30")]
    tun_addr: String,

    /// Route CIDR through the active agent in TUN mode (repeatable)
    #[arg(long = "route")]
    routes: Vec<String>,

    /// Do not read console commands from stdin (run until terminated)
    #[arg(short = 'n', long)]
    no_console: bool,

    /// Run console commands non-interactively (separated by ';' or newline)
    #[arg(long)]
    exec: Option<String>,

    /// Reduce log output
    #[arg(short, long)]
    quiet: bool,
}

struct Context {
    engine: Arc<Engine>,
    identity: ServerIdentity,
    profile: Profile,
    psk: Psk,
    tls_enabled: bool,
}

#[tokio::main]
async fn main() {
    let args = Args::parse();
    let (status_tx, status_rx) = tokio::sync::mpsc::unbounded_channel();
    style::init_tracing(args.quiet, status_tx);

    if let Err(err) = run(args, status_rx).await {
        eprintln!("{}", style::err(&err));
        std::process::exit(1);
    }
}

const COMMANDS: &[&str] = &[
    "sessions",
    "session",
    "socks",
    "forward",
    "listener_add",
    "listener_list",
    "listener_stop",
    "connect_agent",
    "route_add",
    "route_del",
    "routes",
    "tun_stop",
    "help",
    "quit",
];

struct PanelHelper {
    completions: Arc<Mutex<Vec<String>>>,
}

impl Completer for PanelHelper {
    type Candidate = Pair;

    fn complete(
        &self,
        line: &str,
        pos: usize,
        _ctx: &RlContext<'_>,
    ) -> rustyline::Result<(usize, Vec<Pair>)> {
        let upto = &line[..pos];
        let trailing_space = upto.ends_with(char::is_whitespace);
        let words: Vec<&str> = upto.split_whitespace().collect();
        let extra = self
            .completions
            .lock()
            .map_or_else(|_| Vec::new(), |c| c.clone());
        if words.is_empty() || (!trailing_space && words.len() == 1) {
            let prefix = if trailing_space { "" } else { words[0] };
            let mut out = Vec::new();
            for cmd in COMMANDS {
                if cmd.starts_with(prefix) {
                    out.push(Pair {
                        display: (*cmd).to_string(),
                        replacement: (*cmd).to_string(),
                    });
                }
            }
            for item in &extra {
                if item.starts_with(prefix) {
                    out.push(Pair {
                        display: item.clone(),
                        replacement: item.clone(),
                    });
                }
            }
            return Ok((0, out));
        }
        let prefix = if trailing_space {
            ""
        } else {
            words.last().unwrap_or(&"")
        };
        let start = upto.len() - prefix.len();
        let out = extra
            .iter()
            .filter(|item| item.starts_with(prefix))
            .map(|item| Pair {
                display: item.clone(),
                replacement: item.clone(),
            })
            .collect();
        Ok((start, out))
    }
}

impl Hinter for PanelHelper {
    type Hint = String;
}

impl Highlighter for PanelHelper {}

impl Validator for PanelHelper {}

impl Helper for PanelHelper {}

async fn run(
    args: Args,
    status_rx: tokio::sync::mpsc::UnboundedReceiver<String>,
) -> Result<(), String> {
    let psk = match args.psk {
        Some(hex) => parse_psk(&hex)?,
        None => random_psk(),
    };
    let profile = load_profile(args.profile.as_deref(), args.carrier.as_deref())
        .map_err(|err| err.to_string())?;
    let identity = match args.server_key {
        Some(hex) => {
            let bytes =
                hex::decode(hex.trim()).map_err(|err| format!("invalid server key: {err}"))?;
            let arr: [u8; 32] = bytes
                .try_into()
                .map_err(|_| "server key must be 32 bytes (64 hex chars)".to_string())?;
            ServerIdentity::from_secret(x25519_dalek::StaticSecret::from(arr))
        }
        None => ServerIdentity::generate(),
    };
    let tls = match (args.cert, args.key) {
        (Some(cert), Some(key)) => Some((
            std::fs::read(cert).map_err(|err| format!("cert: {err}"))?,
            std::fs::read(key).map_err(|err| format!("key: {err}"))?,
        )),
        (None, None) => None,
        _ => return Err("pass both --cert and --key".into()),
    };
    let has_tls = tls.is_some();
    let decoy_body =
        std::fs::read(&profile.decoy.body_file).unwrap_or_else(|_| DEFAULT_DECOY.to_vec());

    let listener = tunooli_transport::serve(ServerOptions {
        bind: args.listen,
        profile: profile.clone(),
        psk,
        tls,
        decoy_body,
    })
    .await
    .map_err(|err| {
        if args.listen.port() < 1024 && err.to_string().contains("Permission denied") {
            format!(
                "cannot bind privileged port {} as a normal user: run with sudo, use -l 0.0.0.0:8443, or grant CAP_NET_BIND_SERVICE (sudo setcap cap_net_bind_service=+ep ./target/release/tunooli-proxy); details: {err}",
                args.listen.port()
            )
        } else {
            err.to_string()
        }
    })?;

    let engine = Engine::new(Role::Proxy, profile.clone());
    let interactive = std::io::stdout().is_terminal() && args.exec.is_none() && !args.no_console;
    if interactive {
        style::banner();
    }
    let psk_hex = hex::encode(psk);
    let server_key_hex = hex::encode(identity.public.as_bytes());
    let addr = listener.local_addr().to_string();
    let carrier = format!("{:?}", profile.profile.carrier);
    style::credential_box(&addr, &carrier, &psk_hex, &server_key_hex);
    if interactive {
        style::top_bar(&addr, &carrier);
    }
    if profile.profile.carrier == tunooli_profile::CarrierKind::WsH2 && !has_tls {
        eprintln!(
            "{}",
            style::warn("ws carrier without TLS is for local/lab use only")
        );
    }

    let ctx = Context {
        engine: Arc::clone(&engine),
        identity: identity.clone(),
        profile: profile.clone(),
        psk,
        tls_enabled: has_tls,
    };

    let serve_engine = Arc::clone(&engine);
    tokio::spawn(async move {
        if let Err(err) = serve_engine.serve_forever(listener, identity, psk).await {
            tracing::error!("proxy listener stopped: {err}");
        }
    });

    if let Some(addr) = args.socks {
        let socks_engine = Arc::clone(&engine);
        tokio::spawn(async move {
            if let Err(err) = tunooli_core::socks5::serve_socks5(socks_engine, addr).await {
                tracing::error!("socks5: {err}");
            }
        });
    }

    if let Some(name) = args.tun {
        let (addr, prefix) = parse_cidr(&args.tun_addr)?;
        engine
            .start_proxy_tun(&name, addr, prefix)
            .await
            .map_err(|err| err.to_string())?;
        println!("TUN {name} up at {addr}/{prefix} (use 'route_add <cidr>' after agent connects)");
    }

    for route in &args.routes {
        let (network, prefix) = parse_cidr(route)?;
        let engine = Arc::clone(&engine);
        let route = route.clone();
        tokio::spawn(async move {
            loop {
                if let Some(sid) = engine.active_session_id().await {
                    engine.routes.lock().await.add(network, prefix, sid);
                    println!(
                        "{}",
                        style::ok(&format!("route {} -> [{}]", route.cyan(), sid))
                    );
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
        });
    }

    for forward in &args.forwards {
        let (bind, target) = forward
            .split_once('=')
            .ok_or_else(|| format!("invalid --forward '{forward}', expected LOCAL=TARGET"))?;
        let engine = Arc::clone(&engine);
        let bind = bind.to_string();
        let target = target.to_string();
        tokio::spawn(async move {
            loop {
                if engine.active_tunnel().await.is_ok() {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
            if let Err(err) = engine
                .add_local_listener(bind.clone(), target.clone())
                .await
            {
                tracing::error!("forward {bind}={target}: {err}");
            } else {
                println!(
                    "{}",
                    style::ok(&format!("forward {} -> {}", bind.cyan(), target.yellow()))
                );
            }
        });
    }

    if args.no_console {
        tokio::signal::ctrl_c()
            .await
            .map_err(|err| format!("signal: {err}"))?;
    } else {
        console_loop(ctx, args.exec, interactive, status_rx).await;
    }
    Ok(())
}

fn parse_cidr(input: &str) -> Result<(Ipv4Addr, u8), String> {
    let (ip, prefix) = input
        .split_once('/')
        .ok_or_else(|| format!("invalid CIDR '{input}', expected IP/PREFIX"))?;
    let addr: Ipv4Addr = ip.parse().map_err(|_| format!("invalid IPv4 '{ip}'"))?;
    let prefix: u8 = prefix
        .parse()
        .map_err(|_| format!("invalid prefix '{prefix}'"))?;
    if prefix > 32 {
        return Err("prefix must be <= 32".into());
    }
    Ok((addr, prefix))
}

type Printer = Option<Box<dyn ExternalPrinter + Send>>;

macro_rules! emitln {
    ($p:expr, $($arg:tt)*) => {{
        let text = format!($($arg)*);
        if let Some(printer) = $p.as_mut() {
            let _ = printer.print(format!("{text}\n"));
        } else {
            println!("{text}");
        }
    }};
}

async fn console_loop(
    ctx: Context,
    exec: Option<String>,
    interactive: bool,
    mut status_rx: tokio::sync::mpsc::UnboundedReceiver<String>,
) {
    let mut printer: Printer = None;
    let completions: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let (line_tx, mut line_rx) = tokio::sync::mpsc::unbounded_channel::<String>();

    if let Some(commands) = exec {
        for raw in commands.split([';', '\n']) {
            let line = raw.trim();
            if line.is_empty() {
                continue;
            }
            match execute(&ctx, line, &mut printer).await {
                Ok(true) => break,
                Ok(false) => {}
                Err(err) => eprintln!("{}", style::err(&err)),
            }
        }
        return;
    }

    let (prompt_tx, prompt_rx) = std::sync::mpsc::channel::<String>();
    if interactive {
        let (printer_tx, printer_rx) = tokio::sync::oneshot::channel::<Printer>();
        let completions = Arc::clone(&completions);
        std::thread::spawn(move || {
            let cfg = Config::builder()
                .completion_type(rustyline::CompletionType::List)
                .auto_add_history(true)
                .build();
            let mut rl = match Editor::<PanelHelper, _>::with_config(cfg) {
                Ok(rl) => rl,
                Err(err) => {
                    eprintln!("console: {err}");
                    let _ = printer_tx.send(None);
                    return;
                }
            };
            rl.set_helper(Some(PanelHelper { completions }));
            let ext = rl
                .create_external_printer()
                .ok()
                .map(|p| Box::new(p) as Box<dyn ExternalPrinter + Send>);
            let _ = printer_tx.send(ext);
            let history =
                std::env::var("HOME").unwrap_or_else(|_| ".".into()) + "/.tunooli_history";
            let _ = rl.load_history(&history);
            for prompt in prompt_rx {
                match rl.readline(&prompt) {
                    Ok(line) => {
                        if !line.trim().is_empty() {
                            let _ = rl.add_history_entry(line.as_str());
                        }
                        if line_tx.send(line).is_err() {
                            break;
                        }
                    }
                    Err(ReadlineError::Interrupted | ReadlineError::Eof) => {
                        let _ = line_tx.send("quit".to_string());
                        break;
                    }
                    Err(err) => {
                        eprintln!("readline: {err}");
                        break;
                    }
                }
            }
            let _ = rl.save_history(&history);
        });
        printer = printer_rx.await.ok().flatten();
    } else {
        std::thread::spawn(move || {
            use std::io::BufRead;
            let stdin = std::io::stdin();
            for line in stdin.lock().lines().map_while(Result::ok) {
                if line_tx.send(line).is_err() {
                    break;
                }
            }
        });
    }

    emitln!(&mut printer, "{}", style::info("type 'help' for commands"));
    let mut last: String;

    loop {
        {
            let mut items = vec![
                "127.0.0.1:1080".to_string(),
                "0.0.0.0:11601".to_string(),
                "10.0.0.0/24".to_string(),
            ];
            for (id, _) in ctx.engine.list_sessions().await {
                items.push(id.to_string());
            }
            for (id, _, _) in ctx.engine.list_listeners().await {
                items.push(id.to_string());
            }
            if let Ok(mut guard) = completions.lock() {
                *guard = items;
            }
        }

        let active_name = match ctx.engine.active_session_id().await {
            Some(id) => ctx
                .engine
                .list_sessions()
                .await
                .into_iter()
                .find(|(sid, _)| *sid == id)
                .map(|(_, name)| name),
            None => None,
        };
        if interactive {
            let _ = prompt_tx.send(style::prompt(active_name.as_deref()));
        }

        tokio::select! {
            Some(msg) = status_rx.recv() => {
                last = msg;
                if interactive {
                    emitln!(&mut printer, "{}", style::bottom_bar(&last));
                    let _ = prompt_tx.send(style::prompt(active_name.as_deref()));
                } else {
                    eprintln!("{last}");
                }
            }
            line = line_rx.recv() => {
                let Some(line) = line else { break };
                match execute(&ctx, line.trim(), &mut printer).await {
                    Ok(true) => break,
                    Ok(false) => {
                        let summary = format!("ok: {}", line.trim());
                        last = summary;
                    }
                    Err(err) => {
                        last = format!("error: {err}");
                        emitln!(&mut printer, "{}", style::err(&err));
                    }
                }
                if interactive {
                    emitln!(&mut printer, "{}", style::bottom_bar(&last));
                }
            }
        }
    }
}

async fn execute(ctx: &Context, line: &str, printer: &mut Printer) -> Result<bool, String> {
    let mut parts = line.split_whitespace();
    let Some(cmd) = parts.next() else {
        return Ok(false);
    };
    let args: Vec<&str> = parts.collect();
    match cmd {
        "help" => {
            emitln!(printer, "{}", "Commands:".cyan().bold());
            for (cmd, desc) in [
                ("sessions", "list connected agents"),
                ("session <id>", "select active agent"),
                ("socks <addr>", "start SOCKS5 listener"),
                ("forward <local> <host:port>", "local TCP forward"),
                ("listener_add <bind> <to>", "chained pivot listener"),
                ("listener_list", "list listeners"),
                ("listener_stop <id>", "stop listener"),
                ("connect_agent <host:port>", "dial a -bind agent"),
                ("route_add <cidr>", "route subnet through active agent"),
                ("route_del <cidr>", "remove route"),
                ("routes", "list routes"),
                ("tun_stop", "stop TUN interface"),
                ("quit", "exit console"),
            ] {
                emitln!(printer, "  {:<30} {}", cmd.green().bold(), desc.dimmed());
            }
        }
        "sessions" => {
            let sessions = ctx.engine.list_sessions().await;
            if sessions.is_empty() {
                emitln!(printer, "{}", style::info("no sessions"));
            }
            for (id, name) in sessions {
                emitln!(
                    printer,
                    "  {} {}",
                    format!("[{id}]").green().bold(),
                    name.yellow().bold()
                );
            }
        }
        "session" => {
            let id: u32 = args
                .first()
                .ok_or("usage: session <id>")?
                .parse()
                .map_err(|_| "invalid session id")?;
            ctx.engine
                .select_session(id)
                .await
                .map_err(|_| "unknown session")?;
            emitln!(printer, "{}", style::ok(&format!("active session: [{id}]")));
        }
        "socks" => {
            let addr: SocketAddr = args
                .first()
                .ok_or("usage: socks <addr>")?
                .parse()
                .map_err(|_| "invalid address")?;
            let engine = Arc::clone(&ctx.engine);
            tokio::spawn(async move {
                if let Err(err) = tunooli_core::socks5::serve_socks5(engine, addr).await {
                    eprintln!("socks5: {err}");
                }
            });
            emitln!(
                printer,
                "{}",
                style::ok(&format!("socks5 listening on {addr}"))
            );
        }
        "forward" => {
            if args.len() != 2 {
                return Err("usage: forward <local_addr> <host:port>".into());
            }
            let id = ctx
                .engine
                .add_local_listener(args[0].to_string(), args[1].to_string())
                .await
                .map_err(|err| err.to_string())?;
            emitln!(
                printer,
                "{}",
                style::ok(&format!(
                    "forward #{id}: {} -> {}",
                    args[0].cyan(),
                    args[1].yellow()
                ))
            );
        }
        "listener_add" => {
            if args.len() != 2 {
                return Err("usage: listener_add <agent_bind_addr> <proxy_side_to>".into());
            }
            let tunnel = ctx
                .engine
                .active_tunnel()
                .await
                .map_err(|_| "no active session")?;
            let id = ctx
                .engine
                .next_listener_id()
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            tunnel
                .send_async(Message::ListenerAdd {
                    id,
                    bind: args[0].to_string(),
                    target: args[1].to_string(),
                })
                .await
                .map_err(|err| err.to_string())?;
            emitln!(
                printer,
                "{}",
                style::ok(&format!(
                    "listener #{id} requested on agent: {} -> {}",
                    args[0].cyan(),
                    args[1].yellow()
                ))
            );
        }
        "listener_list" => {
            for (id, bind, target) in ctx.engine.list_listeners().await {
                emitln!(
                    printer,
                    "  {} {} {} {}",
                    format!("[{id}]").green().bold(),
                    bind.cyan(),
                    "->".dimmed(),
                    target.yellow()
                );
            }
        }
        "listener_stop" => {
            let id: u32 = args
                .first()
                .ok_or("usage: listener_stop <id>")?
                .parse()
                .map_err(|_| "invalid listener id")?;
            if !ctx.engine.stop_listener(id).await {
                return Err("unknown listener".into());
            }
            emitln!(printer, "{}", style::ok(&format!("stopped listener #{id}")));
        }
        "connect_agent" => {
            let addr: SocketAddr = args
                .first()
                .ok_or("usage: connect_agent <host:port>")?
                .parse()
                .map_err(|_| "invalid address")?;
            let stream = tunooli_transport::connect(ClientOptions {
                host: addr.ip().to_string(),
                port: addr.port(),
                profile: ctx.profile.clone(),
                psk: ctx.psk,
                use_tls: ctx.profile.profile.carrier == tunooli_profile::CarrierKind::Webtransport
                    || ctx.tls_enabled,
                insecure: true,
            })
            .await
            .map_err(|err| err.to_string())?;
            let id = ctx
                .engine
                .attach(stream, &ctx.identity, &ctx.psk, Some("bind-agent".into()))
                .await
                .map_err(|err| err.to_string())?;
            emitln!(
                printer,
                "{}",
                style::ok(&format!("connected to bind agent (session {id})"))
            );
        }
        "route_add" => {
            if args.len() != 1 {
                return Err("usage: route_add <cidr>".into());
            }
            let (network, prefix) = parse_cidr(args[0])?;
            let sid = ctx
                .engine
                .active_session_id()
                .await
                .ok_or("no active session")?;
            ctx.engine.routes.lock().await.add(network, prefix, sid);
            emitln!(
                printer,
                "{}",
                style::ok(&format!("route {} -> [{}]", args[0].cyan(), sid))
            );
        }
        "route_del" => {
            if args.len() != 1 {
                return Err("usage: route_del <cidr>".into());
            }
            let (network, prefix) = parse_cidr(args[0])?;
            if !ctx.engine.routes.lock().await.remove(network, prefix) {
                return Err("unknown route".into());
            }
            emitln!(
                printer,
                "{}",
                style::ok(&format!("removed route {}", args[0].cyan()))
            );
        }
        "routes" => {
            for (network, prefix, sid) in ctx.engine.routes.lock().await.list() {
                emitln!(
                    printer,
                    "  {} {} [{}]",
                    format!("{network}/{prefix}").cyan(),
                    "->".dimmed(),
                    format!("{sid}").green().bold()
                );
            }
        }
        "tun_stop" => {
            if !ctx.engine.stop_proxy_tun().await {
                return Err("tun is not running".into());
            }
            emitln!(printer, "{}", style::ok("tun stopped"));
        }
        "quit" | "exit" => return Ok(true),
        other => return Err(format!("unknown command '{other}' (try 'help')")),
    }
    Ok(false)
}
