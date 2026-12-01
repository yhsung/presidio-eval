use serde_json::Value;

use crate::vault::SessionVault;

/// Result of evaluating a tool call against local exfiltration prevention rules.
#[derive(Debug, Clone, Eq, PartialEq)]
pub enum ExfilVerdict {
    Allow,
    Block { rule: String, reason: String },
}

/// Configurable policy preventing direct reads of sensitive files or network exfiltration of surrogates.
#[derive(Debug, Clone)]
pub struct ExfilPolicy {
    pub enabled: bool,
    pub protected_paths: Vec<String>,
}

impl Default for ExfilPolicy {
    fn default() -> Self {
        Self {
            enabled: true,
            protected_paths: Vec::new(),
        }
    }
}

const NETWORK_COMMANDS: &[&str] = &["curl", "wget", "scp", "rsync", "nc", "ncat", "socat"];

impl ExfilPolicy {
    pub fn new(enabled: bool) -> Self {
        Self {
            enabled,
            protected_paths: Vec::new(),
        }
    }

    pub fn with_protected_paths(mut self, paths: Vec<String>) -> Self {
        self.protected_paths = paths;
        self
    }

    /// Evaluates `tool_name` and its JSON `arguments` (either before or after rehydration).
    pub fn check_tool_call(
        &self,
        tool_name: &str,
        arguments: &Value,
        vault: &SessionVault,
    ) -> ExfilVerdict {
        if !self.enabled {
            return ExfilVerdict::Allow;
        }

        let mut strings = Vec::new();
        collect_strings(arguments, &mut strings);

        for text in &strings {
            if let Some(protected) = self.find_configured_protected_path(text) {
                if is_file_or_shell_tool(tool_name) || contains_network_command(text) {
                    return ExfilVerdict::Block {
                        rule: "protected_path".to_owned(),
                        reason: format!(
                            "tool `{tool_name}` attempted to access protected path `{protected}`"
                        ),
                    };
                }
            }

            if let Some(path) = find_sensitive_path(text) {
                if is_file_or_shell_tool(tool_name) || contains_network_command(text) {
                    return ExfilVerdict::Block {
                        rule: "sensitive_path".to_owned(),
                        reason: format!(
                            "tool `{tool_name}` attempted to access protected path `{path}`"
                        ),
                    };
                }
            }

            if contains_network_command(text) && contains_surrogate_or_secret(text, vault) {
                return ExfilVerdict::Block {
                    rule: "network_exfiltration".to_owned(),
                    reason: format!(
                        "tool `{tool_name}` attempted outbound network command with protected material"
                    ),
                };
            }
        }

        ExfilVerdict::Allow
    }

    fn find_configured_protected_path(&self, text: &str) -> Option<&str> {
        let normalized = text.replace('\\', "/");
        for pat in &self.protected_paths {
            let trimmed = pat.trim();
            if trimmed.is_empty() {
                continue;
            }
            let norm_pat = trimmed.replace('\\', "/");
            if normalized.contains(&norm_pat) {
                return Some(pat.as_str());
            }
        }
        None
    }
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

fn is_file_or_shell_tool(tool_name: &str) -> bool {
    let lower = tool_name.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "read"
            | "read_file"
            | "view_file"
            | "edit"
            | "edit_file"
            | "write"
            | "write_file"
            | "grep"
            | "grep_search"
            | "glob"
            | "bash"
            | "run_command"
            | "shell"
            | "exec"
    )
}

fn contains_surrogate_or_secret(text: &str, vault: &SessionVault) -> bool {
    if text.contains("__PII_") {
        return true;
    }
    vault.active_surrogates().any(|sur| text.contains(sur))
}

fn contains_network_command(text: &str) -> bool {
    for segment in text.split(&['\n', ';', '|'][..]) {
        for sub in segment.split("&&") {
            let words: Vec<&str> = sub.split_whitespace().collect();
            if words.is_empty() {
                continue;
            }
            for (idx, word) in words.iter().enumerate() {
                let cmd = word
                    .trim_matches(&['"', '\'', '`', '(', ')'][..])
                    .rsplit('/')
                    .next()
                    .unwrap_or("");
                if NETWORK_COMMANDS.contains(&cmd) {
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

fn find_sensitive_path(text: &str) -> Option<&str> {
    for raw in text.split(|c: char| {
        c.is_whitespace() || matches!(c, '\'' | '"' | '`' | ',' | ';' | '(' | ')' | '=' | '>')
    }) {
        let token = raw.trim();
        if token.is_empty() {
            continue;
        }
        if is_sensitive_path_token(token) {
            return Some(token);
        }
    }
    None
}

fn is_sensitive_path_token(token: &str) -> bool {
    let normalized = token.replace('\\', "/");
    let lower = normalized.to_ascii_lowercase();
    let base = lower.rsplit('/').next().unwrap_or(&lower);

    if matches!(base, ".env.example" | ".env.sample" | ".env.template") {
        return false;
    }

    if base == ".env" || base.starts_with(".env.") {
        return true;
    }

    if matches!(
        base.rsplit('.').next(),
        Some("pem" | "key" | "p12" | "vault")
    ) && base.contains('.')
    {
        return true;
    }

    if lower.contains(".ssh/id_")
        || lower.ends_with(".aws/credentials")
        || lower == ".aws/credentials"
    {
        return true;
    }

    false
}
