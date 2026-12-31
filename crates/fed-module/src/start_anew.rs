//! Save the old store under its lease before opening a fresh one.
use std::{
    collections::BTreeSet,
    ffi::OsString,
    fs,
    future::Future,
    io,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::Duration,
};

use fed_core::atomic_file::{AtomicFile, FileMode};
use fed_module::{
    blocking::run_blocking,
    secret_source::{
        vault::{SetAsideError, Vault, VaultError, DEVICE_TOKEN, IDENTITY, PENDING, TRANSITION},
        IdentityObservation, RecordedIdentity,
    },
};
use fed_runtime::trust_confirmation::{start_anew_question, start_anew_refused};
use serde::{Deserialize, Serialize};
use subc_client_rs::{HandlerOutcome, ModuleHandle, OperatorConfirmError, RequestCtx};

pub(super) const MARKER: &str = "start-anew.json";
const MOVED: &[&str] = &[
    "store-instance.json",
    "roster-retirements.jsonl",
    "audit-breaks",
    "profile-backups",
];

#[derive(Clone, Debug, Deserialize, Serialize)]
pub(super) struct Marker {
    kept_in: String,
    #[serde(flatten)]
    recorded: RecordedIdentity,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    direction: Option<Direction>,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Direction {
    Back,
}

impl Marker {
    fn new(dir: &Path, recorded: RecordedIdentity) -> io::Result<Self> {
        if !valid_recorded(&recorded) {
            return Err(invalid("invalid public identity in the old store"));
        }
        let base = format!("before-{}", fed_core::time::utc_date());
        let mut kept_in = base.clone();
        for n in 2u64.. {
            if !exists(&dir.join(&kept_in))? {
                break;
            }
            kept_in = format!("{base}-{n}");
        }
        Ok(Self {
            kept_in,
            recorded,
            direction: None,
        })
    }

    pub(super) fn read(dir: &Path) -> io::Result<Option<Self>> {
        let path = dir.join(MARKER);
        match fs::symlink_metadata(&path) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Ok(metadata) if metadata.is_file() && metadata.len() < 4096 => {}
            Ok(_) => return Err(invalid("not an ordinary recovery marker")),
            Err(error) => return Err(error),
        }
        let marker: Self = serde_json::from_slice(&fs::read(path)?)?;
        if !valid_folder_name(&marker.kept_in) || !valid_recorded(&marker.recorded) {
            return Err(invalid(
                "invalid folder or public identity in the recovery marker",
            ));
        }
        Ok(Some(marker))
    }

    fn write(&self, dir: &Path, new: bool) -> io::Result<()> {
        let mut file = AtomicFile::new(&dir.join(MARKER), FileMode::OwnerOnly)?;
        file.write_all(&serde_json::to_vec(self)?)?;
        file.publish(new)
    }
}

fn valid_recorded(recorded: &RecordedIdentity) -> bool {
    recorded.is_recorded()
        && [&recorded.identity, &recorded.companion]
            .into_iter()
            .flatten()
            .all(|hex| hex.len() == 64 && hex.bytes().all(|byte| byte.is_ascii_hexdigit()))
}

fn valid_folder_name(name: &str) -> bool {
    let Some(date) = name.strip_prefix("before-") else {
        return false;
    };
    let Some(base) = date.get(..10) else {
        return false;
    };
    base.bytes().enumerate().all(|(i, b)| match i {
        4 | 7 => b == b'-',
        _ => b.is_ascii_digit(),
    }) && (date.len() == 10
        || date
            .get(10..)
            .and_then(|n| n.strip_prefix('-'))
            .and_then(|n| n.parse::<u64>().ok())
            .is_some_and(|n| n >= 2))
}

fn invalid(message: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn exists(path: &Path) -> io::Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

fn imported_files(dir: &Path, names: &mut BTreeSet<OsString>) -> io::Result<()> {
    for entry in fs::read_dir(dir)? {
        let name = entry?.file_name();
        if name.as_encoded_bytes().starts_with(b"fed-profile.imported") {
            names.insert(name);
        }
    }
    Ok(())
}

struct Moves {
    dir: PathBuf,
    kept: PathBuf,
    names: Vec<OsString>,
    folder_exists: bool,
}

impl Moves {
    fn for_marker(db: &Path, marker: &Marker) -> io::Result<Self> {
        let dir = db
            .parent()
            .ok_or_else(|| invalid("the store has no folder"))?;
        let kept = dir.join(&marker.kept_in);
        let folder_exists = match fs::symlink_metadata(&kept) {
            Ok(metadata) if metadata.is_dir() => true,
            Ok(_) => return Err(invalid("the saved location is not an ordinary folder")),
            Err(error) if error.kind() == io::ErrorKind::NotFound => false,
            Err(error) => return Err(error),
        };
        let db_name = db
            .file_name()
            .ok_or_else(|| invalid("the store has no file name"))?;
        let mut names = Vec::from([db_name.to_owned()]);
        for suffix in ["-wal", "-shm"] {
            let mut name = db_name.to_owned();
            name.push(suffix);
            names.push(name);
        }
        names.extend(MOVED.iter().map(OsString::from));
        let mut imports = BTreeSet::new();
        imported_files(dir, &mut imports)?;
        if folder_exists {
            imported_files(&kept, &mut imports)?;
        }
        names.extend(imports);
        // Check the whole set before moving any file, in either direction.
        if folder_exists {
            for entry in fs::read_dir(&kept)? {
                if !names.contains(&entry?.file_name()) {
                    return Err(invalid("the saved folder contains an unexpected file"));
                }
            }
            for name in &names {
                if exists(&dir.join(name))? && exists(&kept.join(name))? {
                    return Err(invalid(format!(
                        "{} exists in both folders",
                        name.to_string_lossy()
                    )));
                }
            }
        }
        Ok(Self {
            dir: dir.to_owned(),
            kept,
            names,
            folder_exists,
        })
    }

    fn run(&self, back: bool, mut after_move: impl FnMut() -> io::Result<()>) -> io::Result<()> {
        if !self.folder_exists {
            if back {
                return Ok(());
            }
            fs::create_dir(&self.kept)?;
            cortexkit_lease::protect_dir_only(&self.kept)?;
            cortexkit_lease::sync_dir(&self.dir)?;
        }
        let (source, target) = if back {
            (&self.kept, &self.dir)
        } else {
            (&self.dir, &self.kept)
        };
        for name in &self.names {
            let from = source.join(name);
            if exists(&from)? {
                let to = target.join(name);
                if exists(&to)? {
                    return Err(invalid(format!(
                        "{} exists in both folders",
                        name.to_string_lossy()
                    )));
                }
                fs::rename(from, to)?;
                cortexkit_lease::sync_dir(source)?;
                cortexkit_lease::sync_dir(target)?;
                after_move()?;
            }
        }
        cortexkit_lease::sync_dir(source)?;
        cortexkit_lease::sync_dir(target)?;
        if back {
            fs::remove_dir(&self.kept)?;
            cortexkit_lease::sync_dir(&self.dir)?;
        }
        Ok(())
    }
}

fn clear_marker(dir: &Path) -> io::Result<()> {
    fs::remove_file(dir.join(MARKER))?;
    cortexkit_lease::sync_dir(dir)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Resume {
    Ready,
    WentBack,
    Missing,
    Other,
    VaultUnavailable,
}

fn resume(
    db: &Path,
    marker: Marker,
    vault: &dyn Vault,
    mut after_step: impl FnMut() -> io::Result<()>,
) -> io::Result<Resume> {
    let moves = Moves::for_marker(db, &marker)?;
    if marker.direction.is_some() {
        moves.run(true, &mut after_step)?;
        clear_marker(&moves.dir)?;
        return Ok(Resume::WentBack);
    }
    // A missing item does not prove that the vault recognized this module.
    // Require a successful listing before moving any files.
    if vault.list().is_err() {
        return Ok(Resume::VaultUnavailable);
    }
    let go_back = |mut marker: Marker, mut after_step: &mut dyn FnMut() -> io::Result<()>| {
        marker.direction = Some(Direction::Back);
        marker.write(&moves.dir, false)?;
        after_step()?;
        // The list of files may have changed while moving forward.
        Moves::for_marker(db, &marker)?.run(true, &mut after_step)?;
        clear_marker(&moves.dir)?;
        Ok(Resume::WentBack)
    };
    match marker.recorded.observe(vault) {
        Ok(IdentityObservation::Returned) => return go_back(marker, &mut after_step),
        Ok(IdentityObservation::Other(_)) => return Ok(Resume::Other),
        Ok(IdentityObservation::Unreadable(_)) => return Ok(Resume::Missing),
        Err(_) => return Ok(Resume::VaultUnavailable),
        Ok(IdentityObservation::Absent) => {}
    }
    moves.run(false, &mut after_step)?;
    for name in [DEVICE_TOKEN, PENDING, TRANSITION] {
        match marker.recorded.observe(vault) {
            Ok(IdentityObservation::Returned) => return go_back(marker, &mut after_step),
            Ok(IdentityObservation::Other(_)) => return Ok(Resume::Other),
            Ok(IdentityObservation::Unreadable(_)) => return Ok(Resume::Missing),
            Err(_) => return Ok(Resume::VaultUnavailable),
            Ok(IdentityObservation::Absent) => {}
        }
        let Ok(item) = vault.item_summary(name) else {
            return Ok(Resume::VaultUnavailable);
        };
        if let Some(item) = item {
            match vault.delete(name, item.version) {
                Ok(()) | Err(VaultError::Absent) => {}
                Err(_) => return Ok(Resume::VaultUnavailable),
            }
        }
        after_step()?;
    }
    match marker.recorded.observe(vault) {
        Ok(IdentityObservation::Returned) => go_back(marker, &mut after_step),
        Ok(IdentityObservation::Other(_)) => Ok(Resume::Other),
        Ok(IdentityObservation::Unreadable(_)) => Ok(Resume::Missing),
        Err(_) => Ok(Resume::VaultUnavailable),
        Ok(IdentityObservation::Absent) => {
            clear_marker(&moves.dir)?;
            Ok(Resume::Ready)
        }
    }
}

enum Previous {
    Store(Arc<fed_module::store::FedStore>),
    Marker(Marker, Arc<cortexkit_store::StoreLease>),
}

pub(super) struct Target {
    db: PathBuf,
    vault: Arc<dyn Vault>,
    previous: Previous,
}

struct PreparedApproval {
    marker: Marker,
    new_marker: bool,
    version: Option<u64>,
}

impl Target {
    pub(super) fn from_store(
        db: PathBuf,
        store: Arc<fed_module::store::FedStore>,
        vault: Arc<dyn Vault>,
    ) -> Self {
        Self {
            db,
            vault,
            previous: Previous::Store(store),
        }
    }

    fn prepare(&self) -> Result<PreparedApproval, Failure> {
        let dir = self.db.parent().ok_or(Failure::Save)?;
        let (marker, new_marker) = match &self.previous {
            Previous::Store(store) => {
                let recorded = RecordedIdentity::from_store(store).map_err(|_| Failure::Save)?;
                if !recorded.is_recorded() {
                    return Err(Failure::NotNeeded);
                }
                (Marker::new(dir, recorded).map_err(|_| Failure::Save)?, true)
            }
            // Hold the maintenance lease through approval, including if the caller goes away.
            Previous::Marker(marker, _lease) => (marker.clone(), false),
        };
        Ok(PreparedApproval {
            version: self.observed_version(&marker.recorded)?,
            marker,
            new_marker,
        })
    }

    fn observed_version(&self, recorded: &RecordedIdentity) -> Result<Option<u64>, Failure> {
        match recorded.observe(self.vault.as_ref()) {
            Ok(IdentityObservation::Returned) => Err(Failure::NotNeeded),
            Ok(IdentityObservation::Other(version) | IdentityObservation::Unreadable(version)) => {
                Ok(Some(version))
            }
            Ok(IdentityObservation::Absent) => {
                // A missing item alone doesn't prove the vault recognized this module.
                let names = self
                    .vault
                    .list()
                    .map_err(|_| Failure::Vault(SetAsideError::Unavailable))?;
                if names.iter().any(|name| name == IDENTITY) {
                    // The item may have arrived between get and list. Read it again
                    // so the caller learns if the right identity came back.
                    return match recorded.observe(self.vault.as_ref()) {
                        Ok(IdentityObservation::Returned) => Err(Failure::NotNeeded),
                        Ok(_) | Err(VaultError::Conflict) => {
                            Err(Failure::Vault(SetAsideError::Conflict))
                        }
                        Err(_) => Err(Failure::Vault(SetAsideError::Unavailable)),
                    };
                }
                Ok(None)
            }
            Err(VaultError::Conflict) => Err(Failure::Vault(SetAsideError::Conflict)),
            Err(_) => Err(Failure::Vault(SetAsideError::Unavailable)),
        }
    }

    fn approve(&self, prepared: PreparedApproval) -> Result<PathBuf, Failure> {
        if let Some(version) = prepared.version {
            match self.vault.supports_set_aside() {
                Ok(true) => {}
                Ok(false) => return Err(Failure::Vault(SetAsideError::TooOld)),
                Err(_) => return Err(Failure::Vault(SetAsideError::Unavailable)),
            }
            self.vault
                .set_aside_identity(Some(version))
                .map_err(|error| {
                    if matches!(error, SetAsideError::ApprovalUnavailable) {
                        Failure::VaultCannotAsk(version)
                    } else {
                        Failure::Vault(error)
                    }
                })?;
        } else if self.observed_version(&prepared.marker.recorded)?.is_some() {
            return Err(Failure::Vault(SetAsideError::Conflict));
        }
        let dir = self.db.parent().ok_or(Failure::Save)?;
        if prepared.new_marker {
            prepared
                .marker
                .write(dir, true)
                .map_err(|_| Failure::Save)?;
        }
        Ok(dir.join(prepared.marker.kept_in))
    }
}

#[derive(Debug)]
enum Failure {
    NotNeeded,
    Busy,
    Save,
    Vault(SetAsideError),
    VaultCannotAsk(u64),
}

impl Failure {
    fn outcome(self) -> HandlerOutcome {
        use SetAsideError::*;
        const VAULT_CANNOT_ASK: &str = "Couldn't verify it's you. Try again.";
        let (code, message) = match self {
            Self::NotNeeded => (
                "fed_start_anew_not_needed",
                "This computer still has its identity.",
            ),
            Self::Busy => (
                "fed_start_anew_busy",
                "This computer is already starting over.",
            ),
            Self::Save => (
                "fed_start_anew_save_failed",
                "Couldn't prepare to start over. Try again.",
            ),
            Self::Vault(TooOld) => (
                "fed_start_anew_vault_upgrade_required",
                "Update the Credential Vault first.",
            ),
            Self::Vault(Unavailable) => (
                "fed_start_anew_vault_unavailable",
                "The Credential Vault isn't available. Try again.",
            ),
            Self::Vault(Conflict) => (
                "module_secret_version_conflict",
                "This computer's identity changed. Try again.",
            ),
            Self::Vault(Protected) => (
                "module_secret_protected",
                "The Credential Vault couldn't set this computer's identity aside.",
            ),
            Self::Vault(Limit) => (
                "module_secret_limit",
                "The Credential Vault has no room to put another identity aside.",
            ),
            Self::Vault(ApprovalDeclined) => {
                ("approval_declined", "You didn't approve starting over.")
            }
            Self::Vault(ApprovalUnavailable) => ("approval_unavailable", VAULT_CANNOT_ASK),
            Self::VaultCannotAsk(version) => {
                return HandlerOutcome::ErrorWithDetail {
                    code: "approval_unavailable".into(),
                    message: VAULT_CANNOT_ASK.into(),
                    detail: serde_json::json!({"expected_version": version}),
                }
            }
        };
        error(code, message)
    }
}

fn error(code: &str, message: &str) -> HandlerOutcome {
    HandlerOutcome::Error {
        code: code.into(),
        message: message.into(),
    }
}

fn recovery_health(dir: &Path, marker: Option<&Marker>) -> String {
    #[cfg(windows)]
    let (base, short) = (
        std::env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .or_else(|| {
                Some(
                    PathBuf::from(std::env::var_os("USERPROFILE")?)
                        .join("AppData")
                        .join("Local"),
                )
            }),
        Path::new("%LOCALAPPDATA%"),
    );
    #[cfg(not(windows))]
    let (base, short) = (std::env::var_os("HOME").map(PathBuf::from), Path::new("~"));
    let relative = base
        .as_deref()
        .filter(|base| base.is_absolute())
        .and_then(|base| dir.strip_prefix(base).ok());
    let Some(relative) = relative else {
        // A nonstandard storage path may contain personal names elsewhere too.
        return match marker {
            Some(marker) => format!("Couldn't start over. In the Connected Devices data folder, check {MARKER} and the files in {}.", marker.kept_in),
            None => format!("Couldn't start over. Check {MARKER} and the files in the Connected Devices data folder."),
        };
    };
    let dir = short.join(relative);
    let kept = marker.map_or_else(|| dir.clone(), |marker| dir.join(&marker.kept_in));
    format!(
        "Couldn't start over. Check {} and the files in {}.",
        dir.join(MARKER).display(),
        kept.display()
    )
}

#[derive(Default)]
pub(super) struct Gate {
    target: Mutex<Option<Arc<Target>>>,
    kept_in: Mutex<Option<PathBuf>>,
    blocked: Mutex<Option<String>>,
    pub(super) turn: Arc<tokio::sync::Mutex<()>>,
    command: Arc<tokio::sync::Mutex<()>>,
}

impl Gate {
    pub(super) fn active(&self) -> bool {
        self.target
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .is_some()
    }

    pub(super) fn restart_pending(&self) -> bool {
        self.kept_in
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .is_some()
    }

    pub(super) fn blocked(&self) -> Option<String> {
        self.blocked
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    pub(super) fn stop(&self, dir: &Path, marker: Option<&Marker>, error: &io::Error) {
        let kept = marker.map_or_else(|| dir.to_owned(), |marker| dir.join(&marker.kept_in));
        tracing::error!(target: "callosum", %error, folder = %kept.display(),
            "could not continue starting as a new computer; the recovery marker and the saved data stay where they are");
        *self.blocked.lock().unwrap_or_else(|p| p.into_inner()) =
            Some(recovery_health(dir, marker));
    }

    pub(super) async fn publish(
        &self,
        handle: &ModuleHandle,
        target: Option<Arc<Target>>,
    ) -> Result<(), String> {
        if self.active() == target.is_some() {
            return Ok(());
        }
        if target.is_some() {
            *self.target.lock().unwrap_or_else(|p| p.into_inner()) = target;
            handle
                .set_ready(true)
                .await
                .map_err(|error| error.to_string())?;
        } else {
            handle
                .set_ready(false)
                .await
                .map_err(|error| error.to_string())?;
            *self.target.lock().unwrap_or_else(|p| p.into_inner()) = None;
        }
        Ok(())
    }

    pub(super) async fn request(
        self: &Arc<Self>,
        caller: Option<&subc_protocol::Principal>,
        value: &serde_json::Value,
        handle: Option<&ModuleHandle>,
        ctx: &RequestCtx,
    ) -> HandlerOutcome {
        self.serve_request(caller, value, handle, ctx.cancelled(), || async {
            let handle = handle.ok_or(OperatorConfirmError::OperationInvalid)?;
            let question = start_anew_question()
                .operation(fed_module::START_ANEW_OPERATION)
                .start_approver_list_anew();
            handle
                .ask_operator(question, &ctx.route_handle())
                .await
                .map(drop)
        })
        .await
    }

    async fn serve_request<F: Future<Output = Result<(), OperatorConfirmError>>>(
        self: &Arc<Self>,
        caller: Option<&subc_protocol::Principal>,
        value: &serde_json::Value,
        handle: Option<&ModuleHandle>,
        cancelled: impl Future<Output = ()>,
        confirm: impl FnOnce() -> F,
    ) -> HandlerOutcome {
        if !matches!(caller, Some(subc_protocol::Principal::Direct)) {
            return error(
                "fed_not_authorized",
                "Start over on this computer, not from another one.",
            );
        }
        if !value
            .get("params")
            .and_then(serde_json::Value::as_object)
            .is_some_and(|params| params.is_empty())
        {
            return error(
                "fed_bad_request",
                "Starting over doesn't take any arguments.",
            );
        }
        if !self.active() {
            return Failure::NotNeeded.outcome();
        }
        let Ok(command) = Arc::clone(&self.command).try_lock_owned() else {
            return Failure::Busy.outcome();
        };
        let turn = Arc::clone(&self.turn).lock_owned().await;
        let target = self
            .target
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        let Some(target) = target else {
            return Failure::NotNeeded.outcome();
        };
        enum Work {
            Restart(PathBuf),
            Save(PreparedApproval),
        }
        let already_kept = self
            .kept_in
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        let work = if let Some(kept) = already_kept {
            Work::Restart(kept)
        } else {
            let inspect = Arc::clone(&target);
            let prepared =
                match run_blocking("read old computer identity", move || inspect.prepare()).await {
                    Ok(Ok(prepared)) => prepared,
                    Ok(Err(failure)) => return failure.outcome(),
                    Err(_) => return Failure::Save.outcome(),
                };
            if prepared.version.is_none() {
                let answer = tokio::select! {
                    biased;
                    () = cancelled => Err(OperatorConfirmError::OperationInvalid),
                    answer = confirm() => answer,
                };
                if let Err(refusal) = answer {
                    return start_anew_refused(&refusal);
                }
            }
            Work::Save(prepared)
        };
        let gate = Arc::clone(self);
        let handle = handle.cloned();
        // Keep going after our own yes or once the vault can ask its question.
        tokio::spawn(async move {
            let _command = command;
            let kept = match work {
                Work::Restart(kept) => {
                    drop(turn);
                    kept
                }
                Work::Save(prepared) => {
                    match run_blocking("save old computer identity", move || {
                        let _turn = turn;
                        let kept = target.approve(prepared)?;
                        *gate.kept_in.lock().unwrap_or_else(|p| p.into_inner()) =
                            Some(kept.clone());
                        Ok::<_, Failure>(kept)
                    })
                    .await
                    {
                        Ok(Ok(kept)) => kept,
                        Ok(Err(failure)) => return failure.outcome(),
                        Err(_) => return Failure::Save.outcome(),
                    }
                }
            };
            let restarts = matches!(request_restart(handle.as_ref()).await, Some(true));
            let reply = reply(&kept, restarts);
            HandlerOutcome::Response(serde_json::to_vec(&reply).expect("encode start-anew reply"))
        })
        .await
        .unwrap_or_else(|_| Failure::Save.outcome())
    }
}

fn reply(kept_in: &Path, restarts: bool) -> serde_json::Value {
    let mut reply = serde_json::json!({"state":"starting_anew", "kept_in": kept_in});
    if !restarts {
        reply["restart_needed"] = true.into();
    }
    reply
}

async fn request_restart(handle: Option<&ModuleHandle>) -> Option<bool> {
    handle?.restart_self("start_anew").await.ok()
}

pub(super) async fn finish_marked(
    db: PathBuf,
    marker: Marker,
    lease: Arc<cortexkit_store::StoreLease>,
    vault: Arc<dyn Vault>,
    gate: &Gate,
    health: &fed_module::runtime::HealthState,
    handle: &ModuleHandle,
) -> Result<(), String> {
    let target = Arc::new(Target {
        db: db.clone(),
        vault: Arc::clone(&vault),
        previous: Previous::Marker(marker.clone(), lease),
    });
    loop {
        let turn = gate.turn.lock().await;
        if gate.restart_pending() {
            drop(turn);
            return std::future::pending().await;
        }
        let recovery = Arc::clone(&target);
        let result = run_blocking("finish starting as a new computer", move || {
            let Previous::Marker(marker, _lease) = &recovery.previous else {
                unreachable!()
            };
            resume(
                &recovery.db,
                marker.clone(),
                recovery.vault.as_ref(),
                || Ok(()),
            )
        })
        .await
        .map_err(|error| error.to_string())?;
        match result {
            Ok(Resume::Ready | Resume::WentBack) => {
                gate.publish(handle, None).await?;
                health.clear_identity_error();
                if matches!(result, Ok(Resume::WentBack)) {
                    tracing::info!(target: "callosum", "this computer's identity is back; starting with the files it had before");
                } else {
                    tracing::info!(target: "callosum", folder = %marker.kept_in,
                        "starting as a new computer; the files from before are kept in a folder beside the store");
                }
                return Ok(());
            }
            Ok(Resume::Missing | Resume::Other) => {
                if matches!(result, Ok(Resume::Missing)) {
                    health.set_identity_missing();
                } else {
                    health.set_identity_of_another_computer();
                }
                gate.publish(handle, Some(Arc::clone(&target))).await?;
            }
            Ok(Resume::VaultUnavailable) => {
                health.set_identity_unavailable();
                gate.publish(handle, None).await?;
            }
            Err(error) => {
                gate.publish(handle, None).await?;
                gate.stop(
                    db.parent().expect("store path has a folder"),
                    Some(&marker),
                    &error,
                );
                drop(turn);
                return std::future::pending().await;
            }
        }
        drop(turn);
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
}

/// The kept folder that was made last. Its name carries the day and, from the second one of
/// that day on, a number.
fn latest_kept_folder(dir: &Path) -> io::Result<Option<PathBuf>> {
    let mut latest = None;
    for entry in fs::read_dir(dir)? {
        let name = entry?.file_name();
        let Some(name) = name.to_str().filter(|name| valid_folder_name(name)) else {
            continue;
        };
        let (day, number) = name.split_at("before-".len() + 10);
        let number = number.strip_prefix('-').map_or(Ok(1), str::parse::<u64>);
        let Ok(number) = number else { continue };
        latest = latest.max(Some((day.to_owned(), number, name.to_owned())));
    }
    Ok(latest.map(|(_, _, name)| dir.join(name)))
}

/// Make this computer its own hub again if it was that before it started anew.
///
/// The hub's data belong to the computer and stay where they are, but the choice was in the
/// store that is now in the kept folder. Without a choice the message server doesn't start,
/// and nothing else asks for one. This runs at every start, so that a computer that started
/// anew with an earlier version gets its hub back, too. A computer that used another
/// computer's hub follows it again only after the two are paired.
pub(super) fn keep_own_hub(
    db: &Path,
    store: &fed_module::store::FedStore,
    own: fed_core::identity::PublicKey,
) -> Result<bool, String> {
    if store
        .hub_read()
        .map_err(|error| error.to_string())?
        .is_some()
    {
        return Ok(false);
    }
    let (Some(dir), Some(name)) = (db.parent(), db.file_name()) else {
        return Ok(false);
    };
    let Some(kept) = latest_kept_folder(dir).map_err(|error| error.to_string())? else {
        return Ok(false);
    };
    let kept = kept.join(name);
    if !exists(&kept).map_err(|error| error.to_string())?
        || !fed_module::store::kept_store_was_own_hub(&kept).map_err(|error| error.to_string())?
    {
        return Ok(false);
    }
    // Does nothing if this computer has had any choice or paired computer since.
    store
        .hub_set_self_unconfirmed_in_account(own)
        .map(|choice| choice == Some(fed_base::hub::UnconfirmedSelfChoice::FirstChoice))
        .map_err(|error| error.to_string())
}

#[cfg(test)]
#[path = "start_anew_tests.rs"]
mod tests;
