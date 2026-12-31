//! Colored terminal-style console panel inspired by ligolo-ng.

use colored::Colorize;
use std::fmt;
use std::io;
use tokio::sync::mpsc;
use tracing::{Event, Level, Subscriber};
use tracing_subscriber::fmt::format::Writer;
use tracing_subscriber::fmt::{FormatEvent, MakeWriter};

pub struct PanelFormat {
    start: std::time::Instant,
}

impl PanelFormat {
    pub fn new() -> Self {
        Self {
            start: std::time::Instant::now(),
        }
    }
}

struct FieldVisitor {
    message: String,
    fields: Vec<String>,
}

impl tracing::field::Visit for FieldVisitor {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn fmt::Debug) {
        if field.name() == "message" {
            self.message = format!("{value:?}");
        } else {
            self.fields.push(format!("{}={:?}", field.name(), value));
        }
    }
}

impl<S, N> FormatEvent<S, N> for PanelFormat
where
    S: Subscriber + for<'a> tracing_subscriber::registry::LookupSpan<'a>,
    N: for<'a> tracing_subscriber::fmt::FormatFields<'a> + 'static,
{
    fn format_event(
        &self,
        _ctx: &tracing_subscriber::fmt::FmtContext<'_, S, N>,
        mut writer: Writer<'_>,
        event: &Event<'_>,
    ) -> fmt::Result {
        let secs = self.start.elapsed().as_secs();
        let tag = match *event.metadata().level() {
            Level::ERROR => "ERROR".red().bold().to_string(),
            Level::WARN => "WARN ".yellow().bold().to_string(),
            Level::INFO => "INFO ".green().bold().to_string(),
            Level::DEBUG => "DEBUG".blue().to_string(),
            Level::TRACE => "TRACE".dimmed().to_string(),
        };
        write!(writer, "{}[{:04}] {} ", tag, secs, "│".dimmed())?;
        let mut visitor = FieldVisitor {
            message: String::new(),
            fields: Vec::new(),
        };
        event.record(&mut visitor);
        write!(writer, "{}", visitor.message)?;
        if !visitor.fields.is_empty() {
            write!(
                writer,
                " {}",
                format!("({})", visitor.fields.join(", ")).dimmed()
            )?;
        }
        Ok(())
    }
}

#[derive(Clone)]
pub struct StatusWriter(pub mpsc::UnboundedSender<String>);

impl io::Write for StatusWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let text = String::from_utf8_lossy(buf).trim_end().to_string();
        if !text.is_empty() {
            let _ = self.0.send(text);
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<'a> MakeWriter<'a> for StatusWriter {
    type Writer = StatusWriter;

    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

pub fn banner() {
    let art = [
        r#" ██████╗  ██╗   ██╗ ███╗   ██╗  █████╗   █████╗  ██╗      ██╗"#,
        r#" ╚═██╔═╝  ██║   ██║ ████╗  ██║ ██╔══██╗ ██╔══██╗ ██║      ██║"#,
        r#"   ██║    ██║   ██║ ██╔██╗ ██║ ██║  ██║ ██║  ██║ ██║      ██║"#,
        r#"   ██║    ██║   ██║ ██║╚██╗██║ ██║  ██║ ██║  ██║ ██║      ██║"#,
        r#"   ██║    ╚██████╔╝ ██║ ╚████║ ╚█████╔╝ ╚█████╔╝ ██║      ██║"#,
        r#"   ╚═╝     ╚═════╝  ╚═╝  ╚═══╝  ╚════╝   ╚════╝  ╚██████╗ ╚═╝"#,
    ];
    let colors = [
        |s: &str| s.bright_cyan().bold().to_string(),
        |s: &str| s.cyan().bold().to_string(),
        |s: &str| s.cyan().to_string(),
        |s: &str| s.blue().to_string(),
        |s: &str| s.magenta().to_string(),
        |s: &str| s.magenta().bold().to_string(),
    ];
    for (line, paint) in art.iter().zip(colors.iter()) {
        println!("{}", paint(line));
    }
    println!(
        "  {} {}",
        "profile-driven stealth reverse tunneling".dimmed(),
        format!("v{}", env!("CARGO_PKG_VERSION")).yellow().bold()
    );
}

/// Top terminal status bar.
pub fn top_bar(addr: &str, carrier: &str) {
    let line = "═".repeat(58);
    println!("{}", format!("╔{line}╗").cyan().dimmed());
    println!(
        "{} {} {} {} {} {} {} {}",
        "║".cyan().dimmed(),
        format!("Tunooli v{}", env!("CARGO_PKG_VERSION"))
            .cyan()
            .bold(),
        "│".dimmed(),
        format!("LISTEN {addr}").yellow().bold(),
        "│".dimmed(),
        carrier.cyan(),
        "│".dimmed(),
        "Tab: complete · ↑↓: history".dimmed()
    );
    println!("{}", format!("╚{line}╝").cyan().dimmed());
}

/// Bottom terminal status bar showing the last event/message.
pub fn bottom_bar(last: &str) -> String {
    let summary = last.lines().last().unwrap_or(last);
    format!("{} {}", "┄ last:".cyan().dimmed(), summary.dimmed())
}

pub fn credential_box(addr: &str, carrier: &str, psk: &str, server_key: &str) {
    let line = "─".repeat(56);
    println!("{}", format!("┌─ Tunooli {line}").cyan().dimmed());
    println!(
        "{} {} {}",
        "│".cyan().dimmed(),
        format!("{:<11}", "LISTEN").cyan().bold(),
        addr.yellow().bold()
    );
    println!(
        "{} {} {}",
        "│".cyan().dimmed(),
        format!("{:<11}", "CARRIER").cyan().bold(),
        carrier.yellow().bold()
    );
    println!(
        "{} {} {}",
        "│".cyan().dimmed(),
        format!("{:<11}", "PSK").cyan().bold(),
        psk.yellow().bold()
    );
    println!(
        "{} {} {}",
        "│".cyan().dimmed(),
        format!("{:<11}", "SERVER_KEY").cyan().bold(),
        server_key.yellow().bold()
    );
    println!("{}", format!("└{line}").cyan().dimmed());
}

pub fn prompt(active: Option<&str>) -> String {
    let lead = "»".magenta().bold();
    match active {
        Some(name) => {
            let label = format!("{}]", name.yellow().bold());
            format!("{}{} {} ", "[Agent : ".cyan().bold(), label, lead)
        }
        None => format!("{} {} ", "Tunooli".cyan().bold(), lead),
    }
}

pub fn ok(msg: &str) -> String {
    format!("{} {}", "[+]".green().bold(), msg)
}

pub fn info(msg: &str) -> String {
    format!("{} {}", "[*]".cyan().bold(), msg)
}

pub fn warn(msg: &str) -> String {
    format!("{} {}", "[!]".yellow().bold(), msg)
}

pub fn err(msg: &str) -> String {
    format!("{} {}", "[-]".red().bold(), msg)
}

pub fn init_tracing(quiet: bool, tx: mpsc::UnboundedSender<String>) {
    let level = if quiet { "warn" } else { "info" };
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new(level));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .event_format(PanelFormat::new())
        .with_writer(StatusWriter(tx))
        .init();
}
