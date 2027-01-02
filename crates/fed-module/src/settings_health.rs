//! Fit settings notices into the supervisor's single-line health summary.

use fed_core::causes::{self, Cause, Causes, MAX_CAUSES};
use fed_module::settings::Delivery;
use serde_json::{json, Value};
use subc_protocol::session::{HealthStatus, HEALTH_SUMMARY_MAX_CHARS};

const SEPARATOR: &str = "; ";
/// The pause in a few words, for a line that a fault already fills.
const PAUSED_SHORT: &str =
    "permissions for all your computers are paused here: run ck callosum use-shared-permissions";
const WAITS_FOR_MAIN_SHORT: &str = "permissions for all your computers wait for your main computer";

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

/// Adds that the shared permissions are paused. A fault stays in front of it, because the pause
/// can last as long as the fault does, and the person needs to hear of both. Any other note, such
/// as a moved port, gives way in the summary; the causes still name it.
pub(super) fn with_pause(
    (summary, causes): (Option<String>, Option<Causes>),
    is_fault: bool,
    (pause, cause): (String, Option<Cause>),
) -> (Option<String>, Option<Causes>) {
    let Some(mut fault) = summary.filter(|_| is_fault) else {
        return (Some(pause), prepend(cause, causes));
    };
    let words = match cause.as_ref().map(|cause| cause.code.as_str()) {
        Some("permissions_wait_for_main") => WAITS_FOR_MAIN_SHORT,
        Some("permissions_paused" | "work_not_confirmed") => PAUSED_SHORT,
        _ => &pause,
    };
    if fits(&fault, words) {
        append(&mut fault, words);
    }
    let mut all = causes.map(Causes::into_vec).unwrap_or_default();
    // Right behind the first, so that a long list of faults doesn't push it out.
    let second = all.len().min(1);
    all.splice(second..second, cause);
    all.truncate(MAX_CAUSES);
    (Some(fault), Causes::new(all).ok())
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
    fn a_pause_of_the_shared_permissions_is_told_beside_a_fault() {
        let pause = || ("It waits.".to_owned(), Some(causes::permissions_paused()));
        let codes = |list: Option<Causes>| {
            let list = list.unwrap().into_vec();
            list.iter()
                .map(|cause| cause.code.clone())
                .collect::<Vec<_>>()
        };
        let paused = causes::permissions_paused().code;
        let waiting = causes::identity_waiting().code;
        let faults = || Causes::new(vec![causes::identity_waiting(); MAX_CAUSES]).ok();

        let (summary, list) = with_pause((Some("A fault".into()), faults()), true, pause());
        assert_eq!(summary.unwrap(), format!("A fault; {PAUSED_SHORT}"));
        let list = codes(list);
        assert_eq!(list[..2], [waiting.clone(), paused.clone()]);
        assert_eq!(list.len(), MAX_CAUSES);

        // The pause has to be in the causes also if the line has no room for it.
        let long = "z".repeat(HEALTH_SUMMARY_MAX_CHARS);
        let (summary, list) = with_pause((Some(long.clone()), faults()), true, pause());
        assert_eq!((summary, &codes(list)[1]), (Some(long), &paused));

        for base in [None, Some("A moved port".to_owned())] {
            let (summary, list) = with_pause((base, faults()), false, pause());
            assert_eq!(summary.as_deref(), Some("It waits."));
            assert_eq!(codes(list)[..2], [paused.clone(), waiting.clone()]);
        }

        let main = causes::permissions_wait_for_main(causes::target("1", Some("Studio")));
        let (summary, list) = with_pause(
            (Some("A fault".into()), faults()),
            true,
            ("It waits for Studio.".to_owned(), Some(main.clone())),
        );
        assert_eq!(
            summary.as_deref(),
            Some("A fault; permissions for all your computers wait for your main computer")
        );
        assert_eq!(codes(list)[..2], [waiting, main.code]);
    }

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
