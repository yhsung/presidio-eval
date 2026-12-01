use std::fmt::Write as _;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};

use gw_core::{SessionVault, SurrogateStyle};
use gw_presidio::{Detector, Stage1Detector};
use gw_proxy::ProxyConfig;
use serde_json::{json, Value};

pub fn run_mcp(
    config_path: Option<&Path>,
    root: Option<PathBuf>,
    surrogate_style: SurrogateStyle,
) -> Result<(), Box<dyn std::error::Error>> {
    let proxy_cfg = match config_path {
        Some(p) => toml::from_str(&std::fs::read_to_string(p)?)?,
        None => ProxyConfig::default(),
    };
    let detector = Stage1Detector::new(proxy_cfg.detector);
    let mut vault = SessionVault::new("mcp-stdio", surrogate_style);
    let canon_root = root.map(|r| std::fs::canonicalize(&r).unwrap_or(r));

    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = io::BufWriter::new(stdout.lock());

    for line_res in stdin.lock().lines() {
        let line = line_res?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let req: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(_) => {
                let err_resp = json!({
                    "jsonrpc": "2.0",
                    "id": Value::Null,
                    "error": { "code": -32700, "message": "Parse error" }
                });
                writeln!(out, "{}", serde_json::to_string(&err_resp)?)?;
                out.flush()?;
                continue;
            }
        };

        let id = req.get("id").cloned();
        let method = req.get("method").and_then(Value::as_str).unwrap_or("");
        let params = req.get("params").cloned().unwrap_or_else(|| json!({}));

        // Notifications have no `id` (or `id: null` on notification methods) and expect no reply.
        if id.is_none() || method.starts_with("notifications/") {
            continue;
        }
        let req_id = id.unwrap_or(Value::Null);

        let resp = match method {
            "initialize" => {
                let proto = params
                    .get("protocolVersion")
                    .and_then(Value::as_str)
                    .unwrap_or("2024-11-05");
                json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "protocolVersion": proto,
                        "capabilities": { "tools": {} },
                        "serverInfo": {
                            "name": "presidio-gw-mcp",
                            "version": env!("CARGO_PKG_VERSION")
                        }
                    }
                })
            }
            "ping" => json!({ "jsonrpc": "2.0", "id": req_id, "result": {} }),
            "tools/list" => json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": { "tools": tool_definitions() }
            }),
            "tools/call" => {
                let tool_name = params.get("name").and_then(Value::as_str).unwrap_or("");
                let args = params
                    .get("arguments")
                    .cloned()
                    .unwrap_or_else(|| json!({}));
                let result = dispatch_tool_call(
                    tool_name,
                    &args,
                    canon_root.as_deref(),
                    &detector,
                    &mut vault,
                );
                json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": result
                })
            }
            _ => json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "error": { "code": -32601, "message": format!("Method not found: {method}") }
            }),
        };

        writeln!(out, "{}", serde_json::to_string(&resp)?)?;
        out.flush()?;
    }

    Ok(())
}

fn tool_definitions() -> Value {
    json!([
        {
            "name": "presidio_safe_read",
            "description": "Read a local file with sensitive values deterministically replaced by reversible surrogates.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "File path to read" },
                    "start_line": { "type": "integer", "description": "Optional 1-based start line" },
                    "end_line": { "type": "integer", "description": "Optional 1-based inclusive end line" }
                },
                "required": ["path"]
            }
        },
        {
            "name": "presidio_safe_grep",
            "description": "Search local files for a query (surrogates in query are locally rehydrated before matching) and return masked matches.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "File or directory path to search" },
                    "pattern": { "type": "string", "description": "Substring or surrogate token to search for" }
                },
                "required": ["path", "pattern"]
            }
        },
        {
            "name": "presidio_safe_edit",
            "description": "Edit a local file using surrogate-aware old_string/new_string rehydration without writing placeholders to disk.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "File path to edit" },
                    "old_string": { "type": "string", "description": "Text to replace (may contain __PII_*__ surrogates)" },
                    "new_string": { "type": "string", "description": "Replacement text (may contain __PII_*__ surrogates)" }
                },
                "required": ["path", "old_string", "new_string"]
            }
        },
        {
            "name": "presidio_vault_status",
            "description": "Inspect session surrogate vault entry count and style without exposing plaintext secrets.",
            "inputSchema": {
                "type": "object",
                "properties": {}
            }
        }
    ])
}

fn dispatch_tool_call(
    tool_name: &str,
    args: &Value,
    root: Option<&Path>,
    detector: &Stage1Detector,
    vault: &mut SessionVault,
) -> Value {
    let res = match tool_name {
        "presidio_safe_read" => tool_safe_read(args, root, detector, vault),
        "presidio_safe_grep" => tool_safe_grep(args, root, detector, vault),
        "presidio_safe_edit" => tool_safe_edit(args, root, vault),
        "presidio_vault_status" => Ok(json!({
            "entry_count": vault.len(),
            "style": vault.style(),
        })
        .to_string()),
        _ => Err(format!("Unknown tool: {tool_name}")),
    };

    match res {
        Ok(text) => json!({
            "content": [{ "type": "text", "text": text }],
            "isError": false
        }),
        Err(err_msg) => json!({
            "content": [{ "type": "text", "text": err_msg }],
            "isError": true
        }),
    }
}

fn resolve_safe_path(raw: &str, root: Option<&Path>) -> Result<PathBuf, String> {
    let candidate = match root {
        Some(r) if Path::new(raw).is_relative() => r.join(raw),
        _ => PathBuf::from(raw),
    };
    let canon = std::fs::canonicalize(&candidate)
        .map_err(|e| format!("unable to access path `{raw}`: {e}"))?;
    if let Some(r) = root {
        if !canon.starts_with(r) {
            return Err(format!("path `{raw}` escapes configured MCP root"));
        }
    }
    Ok(canon)
}

fn tool_safe_read(
    args: &Value,
    root: Option<&Path>,
    detector: &Stage1Detector,
    vault: &mut SessionVault,
) -> Result<String, String> {
    let raw_path = args
        .get("path")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing required `path` argument".to_owned())?;
    let path = resolve_safe_path(raw_path, root)?;
    let contents =
        std::fs::read_to_string(&path).map_err(|e| format!("failed reading `{raw_path}`: {e}"))?;

    let selected = match (
        args.get("start_line").and_then(Value::as_u64),
        args.get("end_line").and_then(Value::as_u64),
    ) {
        (None, None) => contents,
        (start_opt, end_opt) => {
            let start = start_opt.unwrap_or(1).max(1) as usize;
            let end = end_opt.map(|e| e as usize).unwrap_or(usize::MAX);
            contents
                .lines()
                .enumerate()
                .filter_map(|(idx, line)| {
                    let line_no = idx + 1;
                    if line_no >= start && line_no <= end {
                        Some(line)
                    } else {
                        None
                    }
                })
                .collect::<Vec<_>>()
                .join("\n")
        }
    };

    let spans = detector.detect(&selected);
    vault
        .mask_text(&selected, &spans)
        .map_err(|e| e.to_string())
}

fn tool_safe_grep(
    args: &Value,
    root: Option<&Path>,
    detector: &Stage1Detector,
    vault: &mut SessionVault,
) -> Result<String, String> {
    let raw_path = args
        .get("path")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing required `path` argument".to_owned())?;
    let raw_pattern = args
        .get("pattern")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing required `pattern` argument".to_owned())?;
    if raw_pattern.is_empty() {
        return Err("`pattern` must not be empty".to_owned());
    }

    let path = resolve_safe_path(raw_path, root)?;
    let real_pattern = vault.unmask_text(raw_pattern);

    let mut files = Vec::new();
    collect_files(&path, &mut files)?;

    let mut out = String::new();
    let mut matches = 0usize;
    const MAX_MATCHES: usize = 200;

    for file in files {
        let Ok(content) = std::fs::read_to_string(&file) else {
            continue;
        };
        let display_path = match root {
            Some(r) => file.strip_prefix(r).unwrap_or(&file).display().to_string(),
            None => file.display().to_string(),
        };
        for (idx, line) in content.lines().enumerate() {
            if line.contains(&real_pattern) {
                let spans = detector.detect(line);
                let masked_line = vault.mask_text(line, &spans).map_err(|e| e.to_string())?;
                let _ = writeln!(out, "{}:{}: {}", display_path, idx + 1, masked_line);
                matches += 1;
                if matches >= MAX_MATCHES {
                    let _ = writeln!(out, "... truncated at {MAX_MATCHES} matches");
                    return Ok(out);
                }
            }
        }
    }

    if matches == 0 {
        Ok("No matches found.".to_owned())
    } else {
        Ok(out)
    }
}

fn collect_files(path: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    if path.is_file() {
        out.push(path.to_path_buf());
        return Ok(());
    }
    let entries = std::fs::read_dir(path)
        .map_err(|e| format!("failed listing directory `{}`: {e}", path.display()))?;
    for entry in entries.flatten() {
        let p = entry.path();
        if let Some(name) = p.file_name().and_then(|n| n.to_str()) {
            if matches!(name, ".git" | "target" | ".venv" | "node_modules") {
                continue;
            }
        }
        if p.is_dir() {
            collect_files(&p, out)?;
        } else if p.is_file() {
            out.push(p);
        }
    }
    Ok(())
}

fn tool_safe_edit(
    args: &Value,
    root: Option<&Path>,
    vault: &SessionVault,
) -> Result<String, String> {
    let raw_path = args
        .get("path")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing required `path` argument".to_owned())?;
    let raw_old = args
        .get("old_string")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing required `old_string` argument".to_owned())?;
    let raw_new = args
        .get("new_string")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing required `new_string` argument".to_owned())?;

    let path = resolve_safe_path(raw_path, root)?;
    let real_old = vault.unmask_text(raw_old);
    let real_new = vault.unmask_text(raw_new);

    if real_new.contains("__PII_") {
        return Err(
            "refusing edit: unresolved `__PII_*__` surrogate token remained in `new_string`"
                .to_owned(),
        );
    }

    let contents =
        std::fs::read_to_string(&path).map_err(|e| format!("failed reading `{raw_path}`: {e}"))?;
    let match_count = contents.matches(&real_old).count();
    if match_count == 0 {
        return Err(format!("`old_string` not found in `{raw_path}`"));
    }

    let updated = contents.replacen(&real_old, &real_new, 1);
    std::fs::write(&path, updated).map_err(|e| format!("failed writing `{raw_path}`: {e}"))?;

    Ok(format!(
        "Edited `{raw_path}` cleanly (0 surrogate tokens written)."
    ))
}
