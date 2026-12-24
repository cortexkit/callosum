//! Fit settings notices into the supervisor's single-line health summary.

use fed_module::settings::Delivery;
use serde_json::{json, Value};
use subc_protocol::session::{HealthStatus, HEALTH_SUMMARY_MAX_CHARS};

const SEPARATOR: &str = "; ";

pub(super) fn compose(
    status: &mut HealthStatus,
    base: Option<String>,
    metrics: &mut Value,
    first: Option<&Delivery>,
    latest: Option<&Delivery>,
) -> Option<String> {
    metrics["settings_first_delivery"] = json!(first.map(Delivery::as_str));
    metrics["settings_delivery"] = json!(latest.map(Delivery::as_str));
    let startup_failure = first.and_then(Delivery::failure);
    let failure = startup_failure.or_else(|| latest.and_then(Delivery::failure));
    if let Some(refusal) = failure {
        metrics["settings_error"] = json!({"code": refusal.code, "message": refusal.message});
    }
    if let Some(refusal) = startup_failure {
        *status = HealthStatus::Failing;
        return Some(shorten(
            &refusal_line(&refusal.code, &refusal.message),
            HEALTH_SUMMARY_MAX_CHARS,
        ));
    }

    // Connected Devices cannot use even its defaults until it has an identity.
    let settings = if metrics["identity_error"] == "vault_upgrade_required" {
        None
    } else if let Some(refusal) = failure {
        Some(refusal_line(&refusal.code, &refusal.message))
    } else if matches!(latest, Some(Delivery::Gated)) {
        Some("Using default settings until your settings are approved".to_owned())
    } else {
        None
    };
    if settings.is_some() && *status == HealthStatus::Ok {
        *status = HealthStatus::Degraded;
    }

    let mut line = settings.map_or_else(String::new, |settings| {
        shorten(&settings, HEALTH_SUMMARY_MAX_CHARS)
    });
    if let Some(base) = base {
        let base = plain(&base);
        if line.is_empty() {
            line = shorten(&base, HEALTH_SUMMARY_MAX_CHARS);
        } else if !base.is_empty() && fits(&line, &base) {
            append(&mut line, &base);
        }
    }
    (!line.is_empty()).then_some(line)
}

fn refusal_line(code: &str, message: &str) -> String {
    plain(&format!(
        "Connected Devices settings were refused by the CortexKit service: {code}: {message}"
    ))
}

// Matches the supervisor's character exclusions in subc-daemon/src/health_summary.rs.
// The daemon permits a final CLI command in backticks; these notices contain
// no commands, so strip all backticks.
fn unsupported(ch: char) -> bool {
    ch.is_control() || matches!(ch, '\u{2028}' | '\u{2029}' | '{' | '[' | '`')
}

fn plain(text: &str) -> String {
    text.chars()
        .map(|ch| if unsupported(ch) { ' ' } else { ch })
        .collect::<String>()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

fn chars(text: &str) -> usize {
    text.chars().count()
}

fn shorten(text: &str, limit: usize) -> String {
    if chars(text) <= limit {
        text.to_owned()
    } else {
        let end = text
            .char_indices()
            .nth(limit - 1)
            .expect("text exceeds limit")
            .0;
        format!("{}…", text[..end].trim_end())
    }
}

fn fits(line: &str, next: &str) -> bool {
    chars(line) + chars(next) + if line.is_empty() { 0 } else { chars(SEPARATOR) }
        <= HEALTH_SUMMARY_MAX_CHARS
}

fn append(line: &mut String, next: &str) {
    if !line.is_empty() {
        line.push_str(SEPARATOR);
    }
    line.push_str(next);
}
