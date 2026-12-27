//! Secret redaction utilities for logs and diagnostics.

use regex::Regex;
use std::io::{self, Write};
use std::sync::OnceLock;
use tracing_subscriber::fmt::MakeWriter;

const REDACTED: &str = "[REDACTED]";

struct RedactionRule {
    regex: Regex,
    replacement: &'static str,
}

fn rules() -> &'static [RedactionRule] {
    static RULES: OnceLock<Vec<RedactionRule>> = OnceLock::new();
    RULES.get_or_init(|| {
        let specs: &[(&str, &str)] = &[
            // Authorization: Bearer <token>
            (
                r"(?i)(authorization\s*[:=]\s*bearer\s+)[^\s,;'\x22]+",
                "${1}[REDACTED]",
            ),
            // Standalone Bearer <token>
            (r"(?i)(\bbearer\s+)[A-Za-z0-9._\-+/=]{8,}", "${1}[REDACTED]"),
            // Key/value secrets in TOML, JSON, query strings, or env-style logs
            (
                r"(?i)\b(api[_-]?key|access[_-]?token|refresh[_-]?token|auth[_-]?token|client[_-]?secret|secret[_-]?key|password|passwd|pwd|token|private[_-]?key)\b(\s*[:=]\s*)(\x22[^\x22]*\x22|'[^']*'|[^\s,;}\]]+)",
                "${1}${2}[REDACTED]",
            ),
            // Common API key prefixes (OpenAI/Anthropic/GitHub/HuggingFace/etc.)
            (r"\b(sk-[A-Za-z0-9_\-]{16,})\b", REDACTED),
            (r"\b(gh[pousr]_[A-Za-z0-9]{20,})\b", REDACTED),
            (r"\b(hf_[A-Za-z0-9]{20,})\b", REDACTED),
            // PEM private key blocks
            (
                r"(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----",
                "[REDACTED_PRIVATE_KEY]",
            ),
        ];

        specs
            .iter()
            .filter_map(|(pattern, replacement)| {
                Regex::new(pattern).ok().map(|regex| RedactionRule {
                    regex,
                    replacement,
                })
            })
            .collect()
    })
}

/// Redacts common credential patterns (API keys, bearer tokens, passwords, private keys).
pub fn redact_text(input: &str) -> String {
    let mut output = input.to_string();
    for rule in rules() {
        output = rule
            .regex
            .replace_all(&output, rule.replacement)
            .into_owned();
    }
    output
}

/// Wrapper `MakeWriter` that redacts every emitted log buffer before writing it to stderr.
#[derive(Debug, Clone, Copy, Default)]
pub struct RedactingMakeWriter;

/// Line-oriented writer that redacts secrets before forwarding to stderr.
pub struct RedactingWriter {
    buf: Vec<u8>,
}

impl Write for RedactingWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.buf.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        if self.buf.is_empty() {
            return Ok(());
        }
        let text = String::from_utf8_lossy(&self.buf);
        let redacted = redact_text(&text);
        self.buf.clear();
        let mut stderr = io::stderr().lock();
        stderr.write_all(redacted.as_bytes())?;
        stderr.flush()
    }
}

impl Drop for RedactingWriter {
    fn drop(&mut self) {
        let _ = self.flush();
    }
}

impl<'a> MakeWriter<'a> for RedactingMakeWriter {
    type Writer = RedactingWriter;

    fn make_writer(&'a self) -> Self::Writer {
        RedactingWriter {
            buf: Vec::with_capacity(256),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_common_secret_formats() {
        let sample = concat!(
            "api_key=\"sk-1234567890abcdef1234567890\" ",
            "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig ",
            "password=supersecret ",
            "token: ghp_abcdefghijklmnopqrstuvwxyz123456 ",
            "status=ok"
        );
        let out = redact_text(sample);
        assert!(!out.contains("sk-1234567890abcdef1234567890"));
        assert!(!out.contains("eyJhbGciOiJIUzI1NiJ9"));
        assert!(!out.contains("supersecret"));
        assert!(!out.contains("ghp_abcdefghijklmnopqrstuvwxyz123456"));
        assert!(out.contains("status=ok"));
        assert!(out.contains("[REDACTED]"));
    }

    #[test]
    fn redacts_pem_block() {
        let pem =
            "start -----BEGIN RSA PRIVATE KEY-----\nMIIE...\n-----END RSA PRIVATE KEY----- end";
        let out = redact_text(pem);
        assert!(!out.contains("MIIE"));
        assert!(out.contains("[REDACTED_PRIVATE_KEY]"));
        assert!(out.contains("start "));
        assert!(out.contains(" end"));
    }
}
