//! AI narration of deterministic explain findings (read-only).

use kctl_core::redact::{redact_text, redact_value};
use kctl_resources::explain::{Facts, Finding, Severity};
use serde_json::json;

use crate::error::AiError;
use crate::provider::Client;
use crate::types::Message;

const SYSTEM: &str = "You are a concise Google Cloud operations assistant. Given resource facts and deterministic findings, explain in plain language what is happening, why it matters, and the safest next steps. Be specific and brief: a short paragraph plus a few bullets. Do not invent facts beyond what is provided. Flag any destructive suggestion as requiring explicit confirmation.";

fn sev(s: &Severity) -> &'static str {
    match s {
        Severity::Critical => "CRITICAL",
        Severity::High => "HIGH",
        Severity::Medium => "MEDIUM",
        Severity::Warning => "WARNING",
        Severity::Info => "INFO",
    }
}

/// Build the redacted chat prompt for narrating findings.
pub fn ai_prompt(facts: &Facts, findings: &[Finding]) -> Vec<Message> {
    let mut facts_json = json!({
        "kind": facts.kind,
        "name": facts.name,
        "project": facts.project,
        "location": facts.location,
        "status": facts.status,
        "healthy": facts.healthy,
        "is_job": facts.is_job,
        "min_instances": facts.min_instances,
        "ingress": facts.ingress,
        "reconciling": facts.reconciling,
        "current_version": facts.current_version,
        "latest_version": facts.latest_version,
    });
    redact_value(&mut facts_json);
    let findings_text = if findings.is_empty() {
        "(no deterministic findings)".to_string()
    } else {
        findings
            .iter()
            .map(|f| {
                format!(
                    "- [{}] {}: {} — {} (recommendation: {})",
                    sev(&f.severity),
                    f.code,
                    f.title,
                    f.detail,
                    f.recommendation
                )
            })
            .collect::<Vec<_>>()
            .join("\n")
    };
    let user = format!(
        "Resource facts (JSON):\n{facts_json}\n\nDeterministic findings:\n{findings_text}\n\nNarrate these findings for an operator."
    );
    vec![Message::system(SYSTEM), Message::user(redact_text(&user))]
}

/// Non-streaming narration (CLI). Returns the assistant text.
pub async fn narrate(
    client: &Client,
    facts: &Facts,
    findings: &[Finding],
) -> Result<String, AiError> {
    let msgs = ai_prompt(facts, findings);
    Ok(client.chat(&msgs, &[]).await?.content)
}
