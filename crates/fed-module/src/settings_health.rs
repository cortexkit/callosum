//! Fit settings notices into the supervisor's single-line health summary.

use fed_core::causes::{self, Cause, Causes, MAX_CAUSES};
use fed_module::settings::Delivery;
use serde_json::{json, Value};
use subc_protocol::session::{HealthStatus, HEALTH_SUMMARY_MAX_CHARS};

const SEPARATOR: &str = "; ";

/// `may_start` says whether settings have come that Connected Devices can start
/// with. Until then a failure means that it's off.
pub(super) fn compose(
    status: &mut HealthStatus,
    (base, base_causes): (Option<String>, Option<Causes>),
    metrics: &mut Value,
    first: Option<&Delivery>,
    latest: Option<&Delivery>,
    may_start: bool,
) -> (Option<String>, Option<Causes>) {
    metrics["settings_first_delivery"] = json!(first.map(Delivery::as_str));
    metrics["settings_delivery"] = json!(latest.map(Delivery::as_str));
    if let Some(failure) = latest.and_then(Delivery::failure) {
        metrics["settings_error"] = json!({"code": failure.code, "message": failure.message});
    }
    let failure = latest.and_then(|latest| failure_line(latest, may_start));
    if let (false, Some((failure, cause))) = (may_start, &failure) {
        *status = HealthStatus::Failing;
        return (
            Some(shorten(failure, HEALTH_SUMMARY_MAX_CHARS)),
            prepend(cause.clone(), base_causes),
        );
    }

    // Connected Devices cannot use even its defaults until it has an identity.
    let settings = if matches!(
        metrics["identity_error"].as_str(),
        Some("vault_upgrade_required" | "identity_missing" | "identity_of_another_computer")
    ) {
        None
    } else if failure.is_some() {
        failure
    } else if matches!(latest, Some(Delivery::Gated)) {
        Some((
            "Using default settings until your settings are approved".to_owned(),
            Some(causes::settings_not_approved()),
        ))
    } else {
        None
    };
    if settings.is_some() && *status == HealthStatus::Ok {
        *status = HealthStatus::Degraded;
    }

    let (mut line, settings_cause) = settings.map_or_else(
        || (String::new(), None),
        |(settings, cause)| (shorten(&settings, HEALTH_SUMMARY_MAX_CHARS), cause),
    );
    if let Some(base) = base {
        let base = plain(&base);
        if line.is_empty() {
            line = shorten(&base, HEALTH_SUMMARY_MAX_CHARS);
        } else if !base.is_empty() && fits(&line, &base) {
            append(&mut line, &base);
        }
    }
    (
        (!line.is_empty()).then_some(line),
        prepend(settings_cause, base_causes),
    )
}

pub(super) fn prepend(first: Option<Cause>, rest: Option<Causes>) -> Option<Causes> {
    Causes::new(
        first
            .into_iter()
            .chain(rest.into_iter().flat_map(Causes::into_vec))
            .take(MAX_CAUSES)
            .collect(),
    )
    .ok()
}

fn failure_line(delivery: &Delivery, may_start: bool) -> Option<(String, Option<Cause>)> {
    match delivery {
        Delivery::Failed(refusal) => Some((plain(&format!(
            "Connected Devices settings were refused by the CortexKit service: {}: {}",
            refusal.code, refusal.message
        )), Some(causes::settings_refused()))),
        Delivery::Unanswered(_) => Some((format!(
            "Connected Devices got no usable answer about its settings from the CortexKit service, so it {}",
            if may_start {
                "keeps the ones it has"
            } else {
                "starts again"
            }
        ), None)),
        _ => None,
    }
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

#[cfg(test)]
mod tests {
    use super::*;
    use fed_module::settings::SettingsFailure;

    #[test]
    fn settings_health_reports_the_displayed_settings_problem_before_runtime_causes() {
        let failure = SettingsFailure {
            code: "refused".into(),
            message: "not accepted".into(),
        };
        for (delivery, expected) in [
            (Delivery::Gated, Some(causes::settings_not_approved())),
            (
                Delivery::Failed(failure.clone()),
                Some(causes::settings_refused()),
            ),
            (Delivery::Unanswered(failure), None),
        ] {
            let mut status = HealthStatus::Ok;
            let mut metrics = json!({});
            let base = Causes::new(vec![causes::identity_waiting(); MAX_CAUSES]).unwrap();
            let (summary, list) = compose(
                &mut status,
                (Some("z".repeat(HEALTH_SUMMARY_MAX_CHARS)), Some(base)),
                &mut metrics,
                None,
                Some(&delivery),
                true,
            );
            assert!(!summary.unwrap().contains("zzzz"));
            let list = list.unwrap();
            assert_eq!(list.len(), MAX_CAUSES);
            assert_eq!(
                list.first(),
                &expected.unwrap_or_else(causes::identity_waiting)
            );
            assert_eq!(list.as_slice()[1], causes::identity_waiting());
        }
    }
}
