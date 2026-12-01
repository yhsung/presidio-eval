#![allow(clippy::print_stdout)]

use std::io::{self, Read};
use std::path::PathBuf;

use clap::{Parser, Subcommand, ValueEnum};
use gw_core::{SessionVault, SurrogateStyle};
use gw_presidio::{Detector, Stage1Detector};
use gw_proxy::{serve, ProxyConfig};
use serde_json::json;
use tracing_subscriber::EnvFilter;

#[derive(Debug, Parser)]
#[command(
    name = "presidio-gw",
    version,
    about = "Local Reversible Surrogate Gateway for AI coding CLIs"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliSurrogateStyle {
    Token,
    FormatPreserving,
}

impl From<CliSurrogateStyle> for SurrogateStyle {
    fn from(value: CliSurrogateStyle) -> Self {
        match value {
            CliSurrogateStyle::Token => SurrogateStyle::Token,
            CliSurrogateStyle::FormatPreserving => SurrogateStyle::FormatPreserving,
        }
    }
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Start the local HTTP/SSE reversible surrogate reverse proxy.
    Serve {
        #[arg(long)]
        bind: Option<String>,
        #[arg(long)]
        anthropic_upstream: Option<String>,
        #[arg(long)]
        openai_upstream: Option<String>,
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long, value_enum)]
        surrogate_style: Option<CliSurrogateStyle>,
        #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
        exfil_guard: bool,
    },
    /// Run Stage-1 detection and reversible masking on a file or stdin.
    Check {
        #[arg(long)]
        file: Option<PathBuf>,
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long, value_enum, default_value_t = CliSurrogateStyle::Token)]
        surrogate_style: CliSurrogateStyle,
        #[arg(long)]
        json: bool,
    },
    /// Local CLI hook handler (reserved for Phase 4).
    Hook,
    /// Stdio MCP server with bidirectional masking (reserved for Phase 4).
    Mcp,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Serve {
            bind,
            anthropic_upstream,
            openai_upstream,
            config,
            surrogate_style,
            exfil_guard,
        } => {
            tracing_subscriber::fmt()
                .with_env_filter(
                    EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
                )
                .init();

            let mut proxy_cfg = load_config(config.as_deref())?;
            if let Some(b) = bind {
                proxy_cfg.bind_addr = b;
            }
            if let Some(au) = anthropic_upstream {
                proxy_cfg.anthropic_upstream = au;
            }
            if let Some(ou) = openai_upstream {
                proxy_cfg.openai_upstream = ou;
            }
            if let Some(style) = surrogate_style {
                proxy_cfg.surrogate_style = style.into();
            }
            proxy_cfg.exfil_guard = exfil_guard;

            let bind_addr = proxy_cfg.bind_addr.clone();
            let listener = tokio::net::TcpListener::bind(&bind_addr).await?;
            tracing::info!(bind = %bind_addr, "presidio-gw listening");
            serve(listener, proxy_cfg).await?;
        }
        Commands::Check {
            file,
            config,
            surrogate_style,
            json: as_json,
        } => {
            let proxy_cfg = load_config(config.as_deref())?;
            let input = match file {
                Some(path) => std::fs::read_to_string(path)?,
                None => {
                    let mut buf = String::new();
                    io::stdin().read_to_string(&mut buf)?;
                    buf
                }
            };

            let detector = Stage1Detector::new(proxy_cfg.detector);
            let spans = detector.detect(&input);
            let mut vault = SessionVault::new("cli-check", surrogate_style.into());
            let masked = vault.mask_text(&input, &spans)?;

            if as_json {
                let kinds: Vec<_> = spans.iter().map(|s| s.kind).collect();
                let out = json!({
                    "detected_count": spans.len(),
                    "kinds": kinds,
                    "masked": masked,
                });
                println!("{}", serde_json::to_string_pretty(&out)?);
            } else {
                println!("Detected spans: {}", spans.len());
                for span in &spans {
                    println!(
                        "  - {:?} ({}..{}, score={:.2})",
                        span.kind, span.start, span.end, span.score
                    );
                }
                println!("--- Masked ---\n{masked}");
            }
        }
        Commands::Hook => {
            println!("presidio-gw hook is scheduled for Phase 4 (agy / codex PreToolUse & PreInvocation).");
        }
        Commands::Mcp => {
            println!("presidio-gw mcp is scheduled for Phase 4 (stdio MCP server with reversible masking).");
        }
    }

    Ok(())
}

fn load_config(path: Option<&std::path::Path>) -> Result<ProxyConfig, Box<dyn std::error::Error>> {
    match path {
        Some(p) => {
            let raw = std::fs::read_to_string(p)?;
            let cfg: ProxyConfig = toml::from_str(&raw)?;
            Ok(cfg)
        }
        None => Ok(ProxyConfig::default()),
    }
}
