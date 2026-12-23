//! Fit settings notices into the supervisor's single-line health summary.

use fed_module::{profile_import::IMPORT_SUMMARY_PREFIX, settings::Delivery};
use serde_json::{json, Value};
use subc_protocol::session::{HealthStatus, HEALTH_SUMMARY_MAX_CHARS};

const SEPARATOR: &str = "; ";

pub(super) fn compose(
    status: &mut HealthStatus,
    base: Option<String>,
    metrics: &mut Value,
    first: Option<&Delivery>,
    latest: Option<&Delivery>,
    imported: Option<&str>,
    legacy_notices: &[String],
) -> Option<String> {
    metrics["settings_first_delivery"] = json!(first.map(Delivery::as_str));
    metrics["settings_delivery"] = json!(latest.map(Delivery::as_str));
    if !legacy_notices.is_empty() {
        metrics["legacy_import_notices"] = json!(legacy_notices);
    }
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

    let import = imported.map(|summary| import_notices(summary, metrics));
    let mut line = String::new();
    if let Some(settings) = settings {
        let reserved = import
            .as_ref()
            .map_or(0, |(_, short)| chars(short) + chars(SEPARATOR));
        line = shorten(&settings, HEALTH_SUMMARY_MAX_CHARS - reserved);
    }
    if let Some(notice) = legacy_notices.first() {
        let notice = plain(notice);
        if line.is_empty() {
            line = shorten(&notice, HEALTH_SUMMARY_MAX_CHARS);
        } else if fits(&line, &notice) {
            append(&mut line, &notice);
        }
    }
    if let Some((details, short)) = import {
        let notice = details
            .filter(|details| !details.chars().any(unsupported) && fits(&line, details))
            .unwrap_or(short);
        if fits(&line, &notice) {
            append(&mut line, &notice);
        }
    }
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

fn import_notices(summary: &str, metrics: &mut Value) -> (Option<String>, String) {
    // The store persists notices with the exact settings values as a JSON
    // suffix. Put those values in metrics; the summary must be plain text.
    let overrides = summary
        .strip_prefix(IMPORT_SUMMARY_PREFIX)
        .and_then(|values| serde_json::from_str::<Value>(values).ok());
    let Some(overrides) = overrides.filter(Value::is_object) else {
        metrics["imported_settings"] = json!({"notice": summary});
        return (None, "Settings from the old configuration need setting; see Connected Devices health details".into());
    };
    let descriptions = overrides
        .as_object()
        .unwrap()
        .values()
        .filter_map(Value::as_object)
        .flat_map(|group| group.iter())
        .map(|(key, value)| {
            let value = match value {
                Value::String(value) => value.clone(),
                Value::Bool(true) => "on".into(),
                Value::Bool(false) => "off".into(),
                _ => value.to_string(),
            };
            format!("{} {value}", key.replace('_', " "))
        })
        .collect::<Vec<_>>();
    let short = format!(
        "{} settings from the old configuration need setting; see Connected Devices health details",
        descriptions.len()
    );
    let details =
        (!descriptions.is_empty()).then(|| format!("Set in Settings: {}", descriptions.join(", ")));
    metrics["imported_settings"] = overrides;
    (details, short)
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
