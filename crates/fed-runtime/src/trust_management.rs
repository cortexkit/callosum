//! Operator-approved edits to the local roster and permission groups.

use std::{future::Future, sync::Arc};

use cortexkit_causes::Value as Word;
use fed_core::{identity::PublicKey, pairing::display_safe, profile::ExposeEntry};
use serde::Deserialize;
use serde_json::{json, Value};
use subc_client_rs::{HandlerOutcome, ModuleHandle, OperatorConfirmError, RequestCtx};
use subc_protocol::Principal;

use crate::{
    blocking::run_blocking,
    roster::{DeviceClass, LocalTrust, OrgMembership, Provenance, RosterEntry},
    sharing::error,
    store::{DeviceConfiguration, FedStore, PairedDevice},
    trust_confirmation::{self as confirmation, Question},
};

pub const SET_CLASS: &str = "callosum.roster_set_class";
pub const SET_PROFILE: &str = "callosum.peer_set_profile";
pub const SET_FUTURE_PROFILE: &str = "callosum.remote_pair_set_profile";
pub const EXPOSE_EDIT: &str = "callosum.expose_edit";

#[derive(Debug, Deserialize)]
#[serde(tag = "method", content = "params")]
enum Request {
    #[serde(rename = "callosum.roster_set_class")]
    Class(ClassParams),
    #[serde(rename = "callosum.peer_set_profile")]
    Profile(ProfileParams),
    #[serde(rename = "callosum.remote_pair_set_profile")]
    FutureProfile(FutureProfileParams),
    #[serde(rename = "callosum.expose_edit")]
    Expose(ExposeParams),
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ClassParams {
    peer: String,
    class: String,
    confirm: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProfileParams {
    peer: String,
    group: String,
    confirm: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct FutureProfileParams {
    class: String,
    group: Option<String>,
    confirm: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ExposeParams {
    add: bool,
    group: String,
    module: String,
    tool: Option<String>,
    operation: Option<String>,
    #[serde(default)]
    share: bool,
    confirm: Option<String>,
}

impl Request {
    fn take_confirmation(&mut self) -> Option<String> {
        match self {
            Self::Class(p) => p.confirm.take(),
            Self::Profile(p) => p.confirm.take(),
            Self::FutureProfile(p) => p.confirm.take(),
            Self::Expose(p) => p.confirm.take(),
        }
    }
}

#[derive(Debug)]
struct Change {
    revision: u64,
    subjects: Vec<(PublicKey, Option<RosterEntry>)>,
    summary: Option<Question>,
    class: Option<(PublicKey, DeviceClass)>,
    reply: Value,
}

impl PartialEq for Change {
    fn eq(&self, other: &Self) -> bool {
        self.revision == other.revision
            && self.subjects == other.subjects
            && self.summary.as_ref().map(Question::english)
                == other.summary.as_ref().map(Question::english)
            && self.class == other.class
            && self.reply == other.reply
    }
}

fn class_question(name: &str, class: DeviceClass) -> Question {
    confirmation::fit_prompt(&[name], |names| {
        let name = &names[0];
        let class = class.as_str();
        Question::new(
            "set_device_class",
            format!("Set \"{name}\" as {}?", confirmation::a_device(class)),
            [("device", Word::name(name)), ("class", Word::choice(class))],
        )
    })
}

fn operations(count: usize) -> &'static str {
    if count == 1 {
        "operation"
    } else {
        "operations"
    }
}

fn profile_question(name: &str, count: usize) -> Question {
    let operations = operations(count);
    confirmation::fit_prompt(&[name], |names| {
        let name = &names[0];
        Question::new(
            "give_device_more_operations",
            format!("Give \"{name}\" access to {count} more {operations}?"),
            [
                ("device", Word::name(name)),
                ("count", Word::count(count as u64)),
            ],
        )
    })
}

fn future_profile_question(group: &str, class: &str, devices: &str, count: usize) -> Question {
    let operations = operations(count);
    confirmation::fit_prompt(&[group], |names| {
        let group = &names[0];
        Question::new("give_future_devices_more_operations",
            format!("Give {count} more {operations} to {devices} that another computer adds, with the \"{group}\" group?"), [
                ("class", Word::choice(class)), ("count", Word::count(count as u64)), ("group", Word::name(group)),
            ])
    })
}

fn expose_question(
    group: &str,
    operation: &str,
    share: bool,
    affected: &[String],
    future: bool,
) -> Question {
    let render = |group: &str, operation: &str, listed: &str, remaining: usize| {
        let grant = if share {
            "1 more share-sheet operation"
        } else {
            "1 more operation"
        };
        let others = if remaining == 0 {
            String::new()
        } else {
            format!(" and {remaining} more")
        };
        let listed_with_others = format!("{listed}{others}");
        let (use_kind, used_by) = match (listed_with_others.is_empty(), future) {
            (true, _) => ("future", "devices that another computer adds".to_owned()),
            (false, true) => (
                "current_and_future",
                format!("{listed_with_others} and devices that another computer adds"),
            ),
            (false, false) => ("current", listed_with_others),
        };
        let mut values = vec![
            ("group", Word::name(group)),
            ("operation", Word::name(operation)),
            (
                "grant",
                Word::choice(if share { "share_sheet" } else { "operation" }),
            ),
            ("used_by", Word::choice(use_kind)),
        ];
        if use_kind != "future" {
            values.push(("devices", Word::name(listed)));
            values.push((
                "has_more",
                Word::choice(if remaining == 0 { "no" } else { "yes" }),
            ));
            if remaining > 0 {
                values.push(("more", Word::count(remaining as u64)));
            }
        }
        Question::new(
            "give_group_operation",
            format!("Give the \"{group}\" group {grant}: {operation}? Used by {used_by}."),
            values,
        )
    };
    let full = render(group, operation, &affected.join(", "), 0);
    if full.english().chars().count() <= confirmation::MAX_PROMPT_CHARS {
        full
    } else {
        let mut names = vec![group];
        names.extend(affected.iter().take(2).map(String::as_str));
        names.push(operation);
        let last = names.len() - 1;
        confirmation::fit_prompt_names(&names, 12, last, |names| {
            render(
                &names[0],
                &names[last],
                &names[1..last].join(", "),
                affected.len().saturating_sub(2),
            )
        })
    }
}

fn bad_request(message: impl AsRef<str>) -> HandlerOutcome {
    error("fed_bad_request", message.as_ref())
}

fn class_from_str(class: &str) -> Result<DeviceClass, HandlerOutcome> {
    match class {
        "phone" => Ok(DeviceClass::Phone),
        "sim" => Ok(DeviceClass::Sim),
        "app" => Ok(DeviceClass::App),
        "computer" => Ok(DeviceClass::Computer),
        _ => Err(bad_request("class must be phone, sim, app or computer")),
    }
}

fn added_entries(before: &[ExposeEntry], after: &[ExposeEntry]) -> usize {
    let mut added = Vec::new();
    for entry in after {
        if !before.contains(entry) && !added.contains(&entry) {
            added.push(entry);
        }
    }
    added.len()
}

fn added_profile_entries(
    policy: &fed_core::profile::Profile,
    before: Option<&str>,
    after: Option<&str>,
) -> usize {
    let entries = |groups: &std::collections::BTreeMap<String, Vec<ExposeEntry>>,
                   group: Option<&str>| {
        group
            .and_then(|group| groups.get(group))
            .cloned()
            .unwrap_or_default()
    };
    [&policy.expose_profiles, &policy.share_operations]
        .into_iter()
        .map(|groups| added_entries(&entries(groups, before), &entries(groups, after)))
        .sum()
}

fn prepare(
    state: &mut DeviceConfiguration,
    roster: &[(PublicKey, RosterEntry)],
    own: PublicKey,
    request: &Request,
) -> Result<Change, HandlerOutcome> {
    let lookup = |key| {
        roster
            .iter()
            .find(|(peer, _)| *peer == key)
            .map(|(_, row)| row)
    };
    let name = |device: &PairedDevice| display_safe(&device.name);
    let subject = |key| (key, lookup(key).cloned());
    let verified = |key| lookup(key).is_some_and(RosterEntry::effective_verified);
    // A pairing can resume by itself when the account lists the device again or
    // lifts a suspension. Its saved access must not widen without consent.
    let has_pairing = |key| {
        lookup(key).is_some_and(|row| {
            matches!(
                row.provenance,
                Provenance::Local(LocalTrust::Verified)
                    | Provenance::OrgGrant(OrgMembership::Member | OrgMembership::Suspended)
            )
        })
    };
    let class = |key| {
        lookup(key)
            .and_then(|row| row.device_class)
            .map(DeviceClass::exposure_class)
            .unwrap_or_default()
    };
    let mut edit = Change {
        revision: state.revision,
        subjects: Vec::new(),
        summary: None,
        class: None,
        reply: json!({}),
    };
    match request {
        Request::Class(p) => {
            let class = class_from_str(&p.class)?;
            let mut candidates = roster.iter().filter(|(key, _)| {
                key.fingerprint() == p.peer
                    || state
                        .devices
                        .iter()
                        .any(|d| d.public_key == *key && d.name == p.peer)
            });
            let (key, row) = candidates.next().filter(|_| candidates.next().is_none())
                .ok_or_else(|| bad_request("peer must identify exactly one roster row by fingerprint or stored device name"))?;
            if let Some(current) = row.device_class {
                return Err(bad_request(format!(
                    "device_class already set to {}; changing a class requires a re-pair",
                    current.as_str()
                )));
            }
            let fingerprint = key.fingerprint();
            let label = state
                .devices
                .iter()
                .find(|d| d.public_key == *key)
                .map_or_else(|| fingerprint.clone(), name);
            edit.summary = Some(class_question(&label, class));
            edit.subjects.push(subject(*key));
            edit.class = Some((*key, class));
            edit.reply =
                json!({"name": label, "fingerprint": fingerprint, "class": class.as_str()});
        }
        Request::Profile(p) => {
            if !state.groups.contains_key(&p.group) {
                return Err(bad_request(format!(
                    "undefined expose profile '{}'",
                    p.group
                )));
            }
            let current = state.policy(own, class).map_err(bad_request)?;
            let device = state
                .devices
                .iter_mut()
                .find(|d| d.name == p.peer)
                .ok_or_else(|| bad_request(format!("unknown peer '{}'", p.peer)))?;
            let before = device.permission_group.as_deref();
            let after = Some(p.group.as_str());
            let changed = before != after;
            edit.reply = json!({
                "changed": changed,
                "name": name(device),
                "fingerprint": device.public_key.fingerprint(),
                "group": p.group,
            });
            // Sharing and exposure are separate grants even if both name the
            // same operation. Count configured grants even while a module is down.
            let count = added_profile_entries(&current, before, after);
            if count > 0 && has_pairing(device.public_key) {
                edit.summary = Some(profile_question(&name(device), count));
            }
            edit.subjects.push(subject(device.public_key));
            device.permission_group = Some(p.group.clone());
        }
        Request::FutureProfile(p) => {
            let devices = match p.class.as_str() {
                "phone" => "phones",
                "app" => "desktop apps",
                _ => return Err(bad_request("class must be phone or app")),
            };
            let before = state.remote_pair_groups.get(&p.class).map(String::as_str);
            let after = p.group.as_deref();
            edit.reply = json!({"changed": before != after, "class": p.class, "group": p.group});
            if let Some(group) = after {
                if !state.groups.contains_key(group) {
                    return Err(bad_request(format!("unknown permission group '{group}'")));
                }
                let current = state.policy(own, class).map_err(bad_request)?;
                let count = added_profile_entries(&current, before, after);
                if count > 0 {
                    let label = display_safe(group);
                    edit.summary = Some(future_profile_question(&label, &p.class, devices, count));
                }
                state
                    .remote_pair_groups
                    .insert(p.class.clone(), group.to_owned());
            } else {
                state.remote_pair_groups.remove(&p.class);
            }
        }
        Request::Expose(p) => {
            if p.share && (p.tool.is_some() || p.operation.is_none()) {
                return Err(bad_request("share edits require an operation, not a tool"));
            }
            let entry = match (&p.tool, &p.operation) {
                (Some(tool), None) => json!({"module":p.module,"tool":tool}),
                (None, Some(op)) => json!({"module":p.module,"operation":op}),
                _ => {
                    return Err(bad_request(
                        "supply either a tool or a management operation",
                    ))
                }
            };
            if p.share
                && p.add
                && !state.groups.get(&p.group).is_some_and(|group| {
                    group.share_operations.contains(&entry)
                        || group.expose.iter().any(|grant| {
                            grant["module"] == entry["module"]
                                && grant["operation"] == entry["operation"]
                        })
                })
            {
                let module = display_safe(&p.module);
                let operation = display_safe(p.operation.as_deref().expect("share operation"));
                let group = display_safe(&p.group);
                return Err(bad_request(format!(
                    "group '{group}' must expose operation {module}/{operation} before adding it to the share sheet"
                )));
            }
            let mut devices: Vec<_> = state
                .devices
                .iter()
                .filter(|d| d.permission_group.as_deref() == Some(p.group.as_str()))
                .collect();
            devices.sort_by(|a, b| a.name.cmp(&b.name));
            edit.subjects
                .extend(devices.iter().map(|d| subject(d.public_key)));
            let affected: Vec<_> = devices
                .iter()
                .filter(|d| has_pairing(d.public_key))
                .map(|d| name(d))
                .collect();
            let devices: Vec<_> = devices
                .iter()
                .map(|d| json!({"name": name(d), "verified": verified(d.public_key)}))
                .collect();
            let created = p.add && !state.groups.contains_key(&p.group);
            let group = if p.add {
                Some(state.groups.entry(p.group.clone()).or_default())
            } else {
                state.groups.get_mut(&p.group)
            };
            let changed = match group {
                Some(group) => {
                    let entries = if p.share {
                        &mut group.share_operations
                    } else {
                        &mut group.expose
                    };
                    if p.add {
                        if entries.contains(&entry) {
                            false
                        } else {
                            entries.push(entry);
                            true
                        }
                    } else {
                        let before = entries.len();
                        entries.retain(|item| item != &entry);
                        entries.len() != before
                    }
                }
                None if p.share => false,
                None => return Err(bad_request("undefined expose profile")),
            };
            if !changed && !p.share {
                return Err(bad_request(if p.add {
                    "group already exposes the requested operation"
                } else {
                    "group does not expose the requested operation"
                }));
            }
            edit.reply = json!({"changed": changed, "created": created, "devices": devices});
            let future_devices = state
                .remote_pair_groups
                .values()
                .any(|group| group == &p.group);
            if p.add && future_devices {
                edit.reply["used_for_future_devices"] = json!(true);
            }
            if p.add && changed && (!affected.is_empty() || future_devices) {
                let operation = p
                    .tool
                    .as_deref()
                    .or(p.operation.as_deref())
                    .expect("expose entry");
                let operation = display_safe(&format!("{} {operation}", p.module));
                edit.summary = Some(expose_question(
                    &display_safe(&p.group),
                    &operation,
                    p.share,
                    &affected,
                    future_devices,
                ));
            }
        }
    }
    state
        .policy(own, |key| {
            edit.class
                .filter(|(target, _)| *target == key)
                .map_or_else(|| class(key), |(_, class)| class.exposure_class())
        })
        .map_err(bad_request)?;
    Ok(edit)
}

pub async fn handle(
    store: Arc<FedStore>,
    own: PublicKey,
    caller: Option<&Principal>,
    value: &Value,
    allow_widening: bool,
    handle: &ModuleHandle,
    ctx: &RequestCtx,
) -> HandlerOutcome {
    let route = ctx.route_handle();
    handle_with(
        store,
        own,
        caller,
        value,
        allow_widening,
        |summary| async move {
            tokio::select! {
                biased;
                _ = ctx.cancelled() => Err(OperatorConfirmError::OperationInvalid),
                answer = handle.ask_operator(summary.enrollment(), &route) => answer.map(drop),
            }
        },
    )
    .await
}

pub(crate) async fn handle_with<F, Fut>(
    store: Arc<FedStore>,
    own: PublicKey,
    caller: Option<&Principal>,
    value: &Value,
    allow_widening: bool,
    operator: F,
) -> HandlerOutcome
where
    F: FnOnce(Question) -> Fut,
    Fut: Future<Output = Result<(), OperatorConfirmError>>,
{
    if !matches!(caller, Some(Principal::Direct)) {
        return error(
            "fed_not_authorized",
            "trust changes require a direct caller",
        );
    }
    let Ok(mut request) = serde_json::from_value::<Request>(value.clone()) else {
        return bad_request("invalid trust edit params");
    };
    let ticket = match request
        .take_confirmation()
        .as_deref()
        .map(confirmation::claim)
        .transpose()
    {
        Ok(ticket) => ticket,
        Err(refusal) => return refusal,
    };
    let request = Arc::new(request);
    let expected = match run_blocking("trust edit preview", {
        let store = store.clone();
        let request = request.clone();
        move || {
            store
                .inspect_trust_edit(|mut state, roster| prepare(&mut state, &roster, own, &request))
        }
    })
    .await
    {
        Ok(Ok(Ok(expected))) => expected,
        Ok(Ok(Err(_))) if ticket.is_some() => return confirmation::stale(),
        Ok(Ok(Err(refusal))) => return refusal,
        _ => return error("fed_target_unavailable", "could not inspect trust change"),
    };
    if let Some(summary) = &expected.summary {
        if !allow_widening {
            return crate::settings::app_only_refusal();
        }
        let subject_keys: Vec<_> = expected
            .subjects
            .iter()
            .map(|(key, _)| key.to_hex())
            .collect();
        let binding = format!("{} {subject_keys:?} {request:?} {expected:?}", own.to_hex());
        if ticket
            .as_ref()
            .is_some_and(|ticket| !ticket.matches(&binding))
        {
            return confirmation::stale();
        }
        if let Err(refusal) = confirmation::authorize(
            operator(summary.clone()).await,
            summary,
            binding,
            ticket.as_ref(),
        ) {
            return refusal;
        }
    } else if ticket.is_some() {
        return confirmation::stale();
    }
    // Recompute the decision under the writer lock. In particular, a device
    // that paired during a no-prompt edit must not gain access.
    match run_blocking("trust edit commit", move || {
        store.commit_trust_edit(|state, roster| {
            let actual =
                prepare(state, &roster, own, &request).map_err(|_| confirmation::stale())?;
            if actual != expected {
                return Err(confirmation::stale());
            }
            Ok((actual.reply, actual.class))
        })
    })
    .await
    {
        Ok(Ok(Ok(reply))) => {
            HandlerOutcome::Response(serde_json::to_vec(&reply).expect("trust edit reply"))
        }
        Ok(Ok(Err(refusal))) => refusal,
        _ => error("fed_target_unavailable", "could not commit trust change"),
    }
}

/// [`handle_with`] for the tests of the program, which answer in the person's
/// place. No other build may do that, so the function above stays in this crate.
#[cfg(any(test, feature = "fault-hooks"))]
pub async fn handle_with_test_answer<F, Fut>(
    store: Arc<FedStore>,
    own: PublicKey,
    caller: Option<&Principal>,
    value: &Value,
    allow_widening: bool,
    operator: F,
) -> HandlerOutcome
where
    F: FnOnce(String) -> Fut,
    Fut: Future<Output = Result<(), OperatorConfirmError>>,
{
    handle_with(store, own, caller, value, allow_widening, |summary| {
        operator(summary.english().to_owned())
    })
    .await
}

#[cfg(test)]
#[path = "trust_management_tests.rs"]
mod tests;

#[cfg(test)]
pub(crate) fn question_samples(long: &str) -> Vec<Question> {
    vec![
        class_question("Studio", DeviceClass::Computer),
        class_question(long, DeviceClass::Phone),
        class_question("Simulator", DeviceClass::Sim),
        class_question("Alfonso", DeviceClass::App),
        profile_question("Phone", 1),
        profile_question(long, 4),
        future_profile_question("Briefing", "phone", "phones", 1),
        future_profile_question(
            long,
            "app",
            "desktop apps",
            cortexkit_causes::MAX_SAFE_INTEGER as usize,
        ),
        expose_question("Briefing", "notes list", false, &[], true),
        expose_question(
            "Briefing",
            "notes read",
            false,
            &["Phone".into(), "Studio".into()],
            false,
        ),
        expose_question(
            long,
            long,
            true,
            &[long.into(), long.into(), "Phone".into()],
            true,
        ),
    ]
}
