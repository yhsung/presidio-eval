#![allow(clippy::print_stdout)]

mod hook;
mod mcp;

use std::io::{self, Read};
use std::path::PathBuf;
use std::time::Instant;

use clap::{Parser, Subcommand, ValueEnum};
use gw_core::{DetectionSource, EntityKind, SessionVault, SurrogateStyle};
use gw_presidio::{AsyncDetector, HybridDetector};
use gw_proxy::{serve, ProxyConfig};
use serde::{Deserialize, Serialize};
use serde_json::json;
use tracing_subscriber::EnvFilter;

use crate::hook::{run_hook, HookEventArg, HookFormatArg};
use crate::mcp::run_mcp;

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
        gemini_upstream: Option<String>,
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long, value_enum)]
        surrogate_style: Option<CliSurrogateStyle>,
        #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
        exfil_guard: bool,
        #[arg(long)]
        hybrid: bool,
        #[arg(long)]
        sidecar_url: Option<String>,
    },
    /// Run Stage-1 (or Hybrid) detection and reversible masking on a file or stdin.
    Check {
        #[arg(long)]
        file: Option<PathBuf>,
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long, value_enum, default_value_t = CliSurrogateStyle::Token)]
        surrogate_style: CliSurrogateStyle,
        #[arg(long)]
        hybrid: bool,
        #[arg(long)]
        sidecar_url: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Run detection benchmark on a synthetic corpus JSON file.
    Bench {
        #[arg(long)]
        corpus: PathBuf,
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long)]
        hybrid: bool,
        #[arg(long)]
        sidecar_url: Option<String>,
        #[arg(long)]
        sidecar_entities: Option<String>,
        #[arg(long)]
        sidecar_threshold: Option<f32>,
        #[arg(long)]
        min_score: Option<f32>,
        #[arg(long)]
        allow: Option<String>,
        #[arg(long)]
        output: Option<PathBuf>,
    },
    /// Evaluate PreInvocation / PreToolUse hook payloads from stdin (zero Tokio overhead).
    Hook {
        #[arg(long, value_enum, default_value_t = HookEventArg::Auto)]
        event: HookEventArg,
        #[arg(long, value_enum, default_value_t = HookFormatArg::Auto)]
        format: HookFormatArg,
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long = "protect-path")]
        protect_paths: Vec<String>,
    },
    /// Stdio MCP server providing surrogate-masked read, grep, and edit tools.
    Mcp {
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long)]
        root: Option<PathBuf>,
        #[arg(long, value_enum, default_value_t = CliSurrogateStyle::Token)]
        surrogate_style: CliSurrogateStyle,
    },
}

#[derive(Debug, Deserialize)]
struct CorpusSample {
    id: String,
    category: String,
    text: String,
}

#[derive(Debug, Serialize)]
struct BenchSpanOut {
    start: usize,
    end: usize,
    kind: EntityKind,
    score: f32,
    source: DetectionSource,
    text: String,
}

#[derive(Debug, Serialize)]
struct BenchSampleOut {
    id: String,
    category: String,
    latency_ms: f64,
    spans: Vec<BenchSpanOut>,
}

#[derive(Debug, Serialize)]
struct BenchReportOut {
    mode: String,
    sample_count: usize,
    samples: Vec<BenchSampleOut>,
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Hook {
            event,
            format,
            config,
            protect_paths,
        } => run_hook(event, format, config.as_deref(), protect_paths),
        Commands::Mcp {
            config,
            root,
            surrogate_style,
        } => run_mcp(config.as_deref(), root, surrogate_style.into()),
        async_cmd => {
            let rt = tokio::runtime::Runtime::new()?;
            rt.block_on(run_async_command(async_cmd))
        }
    }
}

async fn run_async_command(command: Commands) -> Result<(), Box<dyn std::error::Error>> {
    match command {
        Commands::Serve {
            bind,
            anthropic_upstream,
            openai_upstream,
            gemini_upstream,
            config,
            surrogate_style,
            exfil_guard,
            hybrid,
            sidecar_url,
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
            if let Some(gu) = gemini_upstream {
                proxy_cfg.gemini_upstream = gu;
            }
            if let Some(style) = surrogate_style {
                proxy_cfg.surrogate_style = style.into();
            }
            proxy_cfg.exfil_guard = exfil_guard;
            if hybrid {
                proxy_cfg.detector.sidecar.enabled = true;
            }
            if let Some(url) = sidecar_url {
                proxy_cfg.detector.sidecar.enabled = true;
                proxy_cfg.detector.sidecar.endpoint = url;
            }

            let bind_addr = proxy_cfg.bind_addr.clone();
            let listener = tokio::net::TcpListener::bind(&bind_addr).await?;
            tracing::info!(
                bind = %bind_addr,
                sidecar_enabled = proxy_cfg.detector.sidecar.enabled,
                "presidio-gw listening"
            );
            serve(listener, proxy_cfg).await?;
        }
        Commands::Check {
            file,
            config,
            surrogate_style,
            hybrid,
            sidecar_url,
            json: as_json,
        } => {
            let mut proxy_cfg = load_config(config.as_deref())?;
            if hybrid {
                proxy_cfg.detector.sidecar.enabled = true;
            }
            if let Some(url) = sidecar_url {
                proxy_cfg.detector.sidecar.enabled = true;
                proxy_cfg.detector.sidecar.endpoint = url;
            }

            let input = match file {
                Some(path) => std::fs::read_to_string(path)?,
                None => {
                    let mut buf = String::new();
                    io::stdin().read_to_string(&mut buf)?;
                    buf
                }
            };

            let detector = HybridDetector::from_config(proxy_cfg.detector);
            let spans = detector.detect_async(&input).await;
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
                        "  - {:?} [{:?}] ({}..{}, score={:.2})",
                        span.kind, span.source, span.start, span.end, span.score
                    );
                }
                println!("--- Masked ---\n{masked}");
            }
        }
        Commands::Bench {
            corpus,
            config,
            hybrid,
            sidecar_url,
            sidecar_entities,
            sidecar_threshold,
            min_score,
            allow,
            output,
        } => {
            let mut proxy_cfg = load_config(config.as_deref())?;
            proxy_cfg.detector.sidecar.enabled = hybrid;
            if let Some(url) = sidecar_url {
                proxy_cfg.detector.sidecar.endpoint = url;
            }
            if let Some(entities_csv) = sidecar_entities {
                let list: Vec<String> = entities_csv
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
                    .collect();
                proxy_cfg.detector.sidecar.entities = Some(list);
            }
            if let Some(th) = sidecar_threshold {
                proxy_cfg.detector.sidecar.score_threshold = Some(th);
            }
            if let Some(ms) = min_score {
                proxy_cfg.detector.min_score = ms;
            }
            if let Some(allow_csv) = allow {
                for item in allow_csv
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    proxy_cfg.detector.allow_list.push(item.to_owned());
                }
            }

            let raw_corpus = std::fs::read_to_string(&corpus)?;
            let samples: Vec<CorpusSample> = serde_json::from_str(&raw_corpus)?;
            let mode = if proxy_cfg.detector.sidecar.enabled {
                "hybrid"
            } else {
                "rust-only"
            }
            .to_owned();

            let detector = HybridDetector::from_config(proxy_cfg.detector);

            if hybrid {
                let _ = detector.detect_async("warmup check 10.0.0.1").await;
            }

            let mut results = Vec::with_capacity(samples.len());
            for sample in samples {
                let t0 = Instant::now();
                let spans = detector.detect_async(&sample.text).await;
                let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
                let span_outs = spans
                    .into_iter()
                    .map(|sp| BenchSpanOut {
                        start: sp.start,
                        end: sp.end,
                        kind: sp.kind,
                        score: sp.score,
                        source: sp.source,
                        text: sample.text[sp.start..sp.end].to_owned(),
                    })
                    .collect();
                results.push(BenchSampleOut {
                    id: sample.id,
                    category: sample.category,
                    latency_ms: elapsed_ms,
                    spans: span_outs,
                });
            }

            let report = BenchReportOut {
                mode,
                sample_count: results.len(),
                samples: results,
            };
            let encoded = serde_json::to_string_pretty(&report)?;
            if let Some(out_path) = output {
                std::fs::write(out_path, encoded)?;
            } else {
                println!("{encoded}");
            }
        }
        Commands::Hook { .. } | Commands::Mcp { .. } => unreachable!(),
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
