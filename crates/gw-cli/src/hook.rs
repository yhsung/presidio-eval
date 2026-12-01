use std::collections::BTreeSet;
use std::io::{self, Read};
use std::path::Path;

use clap::ValueEnum;
use gw_core::{EntityKind, ExfilPolicy, ExfilVerdict, SessionVault, SurrogateStyle};
use gw_presidio::{Detector, Stage1Detector};
use gw_proxy::ProxyConfig;
use serde_json::{json, Value};

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum HookEventArg {
    Auto,
    PreInvocation,
    PreToolUse,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum HookFormatArg {
    Auto,
    Agy,
    Claude,
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
enum ResolvedEvent {
    PreInvocation,
    PreToolUse,
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
enum ResolvedFormat {
    Agy,
    Claude,
}

pub fn run_hook(
    event: HookEventArg,
    format: HookFormatArg,
    config_path: Option<&Path>,
    protect_paths: Vec<String>,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut raw = String::new();
    io::stdin().read_to_string(&mut raw)?;
    if raw.trim().is_empty() {
        println!("{{}}");
        return Ok(());
    }

    let payload: Value = serde_json::from_str(&raw)?;
    let proxy_cfg = match config_path {
        Some(p) => toml::from_str(&std::fs::read_to_string(p)?)?,
        None => ProxyConfig::default(),
    };
    let detector = Stage1Detector::new(proxy_cfg.detector);

    let resolved_event = resolve_event(event, &payload);
    let resolved_format = resolve_format(format, &payload);

    let out = match resolved_event {
        ResolvedEvent::PreInvocation => evaluate_pre_invocation(&detector, &payload),
        ResolvedEvent::PreToolUse => {
            evaluate_pre_tool_use(&detector, &payload, resolved_format, protect_paths)
        }
    };

    println!("{}", serde_json::to_string(&out)?);
    Ok(())
}

fn resolve_event(arg: HookEventArg, payload: &Value) -> ResolvedEvent {
    match arg {
        HookEventArg::PreInvocation => ResolvedEvent::PreInvocation,
        HookEventArg::PreToolUse => ResolvedEvent::PreToolUse,
        HookEventArg::Auto => {
            if let Some(ev) = payload.get("hookEventName").and_then(Value::as_str) {
                if ev.eq_ignore_ascii_case("PreInvocation")
                    || ev.eq_ignore_ascii_case("UserPromptSubmit")
                {
                    return ResolvedEvent::PreInvocation;
                }
                if ev.eq_ignore_ascii_case("PreToolUse") {
                    return ResolvedEvent::PreToolUse;
                }
            }
            if payload.get("toolCall").is_some() || payload.get("tool_name").is_some() {
                ResolvedEvent::PreToolUse
            } else {
                ResolvedEvent::PreInvocation
            }
        }
    }
}

fn resolve_format(arg: HookFormatArg, payload: &Value) -> ResolvedFormat {
    match arg {
        HookFormatArg::Agy => ResolvedFormat::Agy,
        HookFormatArg::Claude => ResolvedFormat::Claude,
        HookFormatArg::Auto => {
            if payload.get("tool_name").is_some() && payload.get("toolCall").is_none() {
                ResolvedFormat::Claude
            } else {
                ResolvedFormat::Agy
            }
        }
    }
}

fn evaluate_pre_invocation(detector: &Stage1Detector, payload: &Value) -> Value {
    let prompt = payload
        .get("lastUserInput")
        .or_else(|| payload.get("prompt"))
        .and_then(Value::as_str)
        .unwrap_or("");

    if prompt.is_empty() {
        return json!({});
    }

    let spans = detector.detect(prompt);
    if spans.is_empty() {
        return json!({});
    }

    let tags: BTreeSet<&'static str> = spans.iter().map(|s| s.kind.tag()).collect();
    let tag_list: Vec<&str> = tags.into_iter().collect();

    json!({
        "injectSteps": [
            {
                "errorMessage": {
                    "userMessage": format!(
                        "Blocked by presidio-gw PreInvocation guard: detected {} sensitive item(s) [{}]. Remove raw secrets or route file access through presidio MCP tools.",
                        spans.len(),
                        tag_list.join(", ")
                    )
                }
            }
        ],
        "terminationBehavior": "terminate"
    })
}

fn evaluate_pre_tool_use(
    detector: &Stage1Detector,
    payload: &Value,
    format: ResolvedFormat,
    protect_paths: Vec<String>,
) -> Value {
    let (tool_name, args_value) = if let Some(tc) = payload.get("toolCall") {
        (
            tc.get("name").and_then(Value::as_str).unwrap_or("unknown"),
            tc.get("args").cloned().unwrap_or_else(|| json!({})),
        )
    } else {
        (
            payload
                .get("tool_name")
                .and_then(Value::as_str)
                .unwrap_or("unknown"),
            payload
                .get("tool_input")
                .cloned()
                .unwrap_or_else(|| json!({})),
        )
    };

    let policy = ExfilPolicy::new(true).with_protected_paths(protect_paths);
    let empty_vault = SessionVault::new("hook", SurrogateStyle::Token);

    if let ExfilVerdict::Block { rule, reason } =
        policy.check_tool_call(tool_name, &args_value, &empty_vault)
    {
        return deny_response(
            format,
            &rule,
            &format!(
                "{reason}. Use presidio_safe_read / presidio_safe_grep / presidio_safe_edit MCP tools instead."
            ),
        );
    }

    // For shell tools, also block outbound network commands carrying raw Stage-1 secrets.
    if is_shell_tool(tool_name) {
        if let Some((rule, reason)) = check_raw_network_secret(detector, &args_value) {
            return deny_response(format, &rule, &reason);
        }
    }

    match format {
        ResolvedFormat::Agy => json!({ "decision": "allow" }),
        ResolvedFormat::Claude => json!({}),
    }
}

fn deny_response(format: ResolvedFormat, rule: &str, reason: &str) -> Value {
    let msg = format!("Blocked by presidio-gw ({rule}): {reason}");
    match format {
        ResolvedFormat::Agy => json!({
            "decision": "deny",
            "reason": msg,
        }),
        ResolvedFormat::Claude => json!({
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "deny",
                "permissionDecisionReason": msg,
            }
        }),
    }
}

fn is_shell_tool(tool_name: &str) -> bool {
    matches!(
        tool_name.to_ascii_lowercase().as_str(),
        "run_command" | "bash" | "shell" | "exec"
    )
}

fn check_raw_network_secret(detector: &Stage1Detector, args: &Value) -> Option<(String, String)> {
    let mut strings = Vec::new();
    collect_strings(args, &mut strings);
    for text in strings {
        if !has_network_command(text) {
            continue;
        }
        let spans = detector.detect(text);
        let secret_tags: BTreeSet<&'static str> = spans
            .into_iter()
            .filter(|s| {
                matches!(
                    s.kind,
                    EntityKind::ApiKey
                        | EntityKind::BearerToken
                        | EntityKind::Jwt
                        | EntityKind::PrivateKey
                        | EntityKind::DbPassword
                        | EntityKind::Imsi
                        | EntityKind::Imei
                        | EntityKind::Msisdn
                )
            })
            .map(|s| s.kind.tag())
            .collect();
        if !secret_tags.is_empty() {
            let list: Vec<&str> = secret_tags.into_iter().collect();
            return Some((
                "network_exfiltration_raw_secret".to_owned(),
                format!(
                    "command invokes outbound network transfer containing raw sensitive material [{}]",
                    list.join(", ")
                ),
            ));
        }
    }
    None
}

fn has_network_command(text: &str) -> bool {
    const NET_CMDS: &[&str] = &["curl", "wget", "scp", "rsync", "nc", "ncat", "socat"];
    for segment in text.split(&['\n', ';', '|'][..]) {
        for sub in segment.split("&&") {
            let words: Vec<&str> = sub.split_whitespace().collect();
            for (idx, word) in words.iter().enumerate() {
                let cmd = word
                    .trim_matches(&['"', '\'', '`', '(', ')'][..])
                    .rsplit('/')
                    .next()
                    .unwrap_or("");
                if NET_CMDS.contains(&cmd) {
                    return true;
                }
                if cmd == "git" && words.get(idx + 1).is_some_and(|next| *next == "push") {
                    return true;
                }
            }
        }
    }
    false
}

fn collect_strings<'a>(val: &'a Value, out: &mut Vec<&'a str>) {
    match val {
        Value::String(s) => out.push(s.as_str()),
        Value::Array(arr) => {
            for item in arr {
                collect_strings(item, out);
            }
        }
        Value::Object(map) => {
            for v in map.values() {
                collect_strings(v, out);
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}
