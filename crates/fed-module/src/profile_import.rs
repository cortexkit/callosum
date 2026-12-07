//! One-time import of the former settings and paired-device file.

use std::{
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
};

use fed_core::{
    identity::PublicKey,
    profile::{PeerExposureClass, Profile},
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::{
    settings::{self, DeveloperFlags},
    store::{DeviceConfiguration, FedStore},
};

/// A resolved path as a person should read it. On Windows, `fs::canonicalize`
/// returns the verbatim form (`\\?\C:\...`, `\\?\UNC\host\share\...`), which most
/// tools and the file manager don't accept, so the prefix is dropped for display.
fn shown(path: &Path) -> String {
    let text = path.display().to_string();
    if cfg!(windows) {
        if let Some(rest) = text.strip_prefix(r"\\?\UNC\") {
            return format!(r"\\{rest}");
        }
        if let Some(rest) = text.strip_prefix(r"\\?\") {
            return rest.to_string();
        }
    }
    text
}

pub fn legacy_path(user_file: &Path) -> PathBuf {
    std::env::var_os("FED_PROFILE")
        .map(PathBuf::from)
        .unwrap_or_else(|| user_file.with_file_name("fed-profile.json"))
}

pub struct LegacyProfile {
    path: PathBuf,
    bytes: Vec<u8>,
    document: Value,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
enum Import {
    Pending {
        #[serde(with = "source_path")]
        path: PathBuf,
        digest: String,
        overrides: Value,
        write_settings: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pending_token_path: Option<PathBuf>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        notices: Vec<String>,
    },
    Complete {
        summary: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pending_token_path: Option<PathBuf>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        notices: Vec<String>,
    },
}

pub(crate) mod source_path {
    use super::*;
    use serde::{Deserializer, Serializer};

    #[derive(Serialize, Deserialize)]
    #[serde(rename_all = "snake_case")]
    enum NativePath {
        UnixBytes(Vec<u8>),
        WindowsWide(Vec<u16>),
    }

    #[derive(Deserialize)]
    #[serde(untagged)]
    enum StoredPath {
        Utf8(PathBuf),
        Native(NativePath),
    }

    pub(crate) fn serialize<S: Serializer>(path: &Path, serializer: S) -> Result<S::Ok, S::Error> {
        // Keep the original JSON string shape when it fully represents the path.
        if let Some(text) = path.to_str() {
            return serializer.serialize_str(text);
        }
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt;
            NativePath::UnixBytes(path.as_os_str().as_bytes().into()).serialize(serializer)
        }
        #[cfg(windows)]
        {
            use std::os::windows::ffi::OsStrExt;
            NativePath::WindowsWide(path.as_os_str().encode_wide().collect()).serialize(serializer)
        }
        #[cfg(not(any(unix, windows)))]
        Err(serde::ser::Error::custom("unsupported native profile path"))
    }

    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<PathBuf, D::Error> {
        match StoredPath::deserialize(deserializer)? {
            StoredPath::Utf8(path) => Ok(path),
            #[cfg(unix)]
            StoredPath::Native(NativePath::UnixBytes(bytes)) => {
                use std::os::unix::ffi::OsStringExt;
                Ok(std::ffi::OsString::from_vec(bytes).into())
            }
            #[cfg(windows)]
            StoredPath::Native(NativePath::WindowsWide(units)) => {
                use std::os::windows::ffi::OsStringExt;
                Ok(std::ffi::OsString::from_wide(&units).into())
            }
            StoredPath::Native(_) => Err(serde::de::Error::custom(
                "the legacy profile path belongs to a different operating system",
            )),
        }
    }
}

fn record(value: &Import) -> Result<Value, String> {
    serde_json::to_value(value).map_err(|error| error.to_string())
}

pub(crate) fn pending_token_path(store: &FedStore) -> Result<Option<PathBuf>, String> {
    let Some(value) = store
        .legacy_device_import()
        .map_err(|error| error.to_string())?
    else {
        return Ok(None);
    };
    let state: Import = serde_json::from_value(value).map_err(|error| error.to_string())?;
    Ok(match state {
        Import::Pending {
            pending_token_path, ..
        }
        | Import::Complete {
            pending_token_path, ..
        } => pending_token_path,
    })
}

fn hash(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

impl LegacyProfile {
    /// Once the transaction has committed, the legacy document is never
    /// parsed again, even if publishing the settings or archive was interrupted.
    pub fn load(store: &FedStore, path: &Path) -> Result<Option<Self>, String> {
        if store
            .legacy_device_import()
            .map_err(|error| error.to_string())?
            .is_some()
            || store
                .device_configuration_revision()
                .map_err(|error| error.to_string())?
                != 0
        {
            return Ok(None);
        }
        let bytes = match fs::read(path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => {
                return Err(format!(
                    "read old device configuration {}: {error}",
                    path.display()
                ))
            }
        };
        let document = fed_core::strict_json::parse(&bytes)
            .map_err(|error| format!("old device configuration: {error}"))?;
        if let Some(cloud) = document.get("rendezvous").filter(|value| !value.is_null()) {
            if cloud.get("account").and_then(Value::as_bool) != Some(true) {
                return Err("old device configuration: rendezvous.account must be true".into());
            }
            if cloud
                .get("device_token_path")
                .and_then(Value::as_str)
                .is_none_or(str::is_empty)
            {
                return Err("old device configuration: rendezvous.device_token_path must name the former credential".into());
            }
        }
        Ok(Some(Self {
            path: fs::canonicalize(path).map_err(|error| error.to_string())?,
            bytes,
            document,
        }))
    }

    pub fn identity_path(&self) -> Option<PathBuf> {
        self.document
            .get("device_key_path")?
            .as_str()
            .filter(|path| !path.is_empty())
            .map(PathBuf::from)
    }

    pub fn token_path(&self) -> Option<PathBuf> {
        self.document
            .pointer("/rendezvous/device_token_path")?
            .as_str()
            .filter(|path| !path.is_empty())
            .map(PathBuf::from)
    }

    pub fn commit(
        self,
        store: &FedStore,
        own: PublicKey,
        unstamped: bool,
        flags: DeveloperFlags,
        pending_token_path: Option<PathBuf>,
    ) -> Result<(), String> {
        let mut document = self.document;
        let mut legacy_verified = Vec::new();
        if let Some(peers) = document.get_mut("peers").and_then(Value::as_array_mut) {
            for peer in peers {
                let Some(verified) = peer
                    .as_object_mut()
                    .and_then(|peer| peer.remove("verified"))
                else {
                    continue;
                };
                let verified = verified
                    .as_bool()
                    .ok_or("old device verification value must be boolean")?;
                let key = peer
                    .get("public_key_hex")
                    .and_then(Value::as_str)
                    .ok_or("old device is missing its public key")?;
                legacy_verified.push((
                    PublicKey::from_hex(key).map_err(|error| error.to_string())?,
                    verified,
                ));
            }
        }
        let classes = store
            .roster_entries()
            .map_err(|error| error.to_string())?
            .into_iter()
            .filter_map(|(key, entry)| Some((key, entry.device_class?.exposure_class())))
            .collect::<std::collections::BTreeMap<_, _>>();
        let profile = Profile::parse_with_roster_classes(&document.to_string(), own, |key| {
            classes
                .get(&key)
                .copied()
                .unwrap_or(PeerExposureClass::Other)
        })
        .map_err(|error| format!("old device configuration: {error}"))?;
        let (overrides, notices) = overrides(&profile);
        // When settings require daemon approval we only report the old values,
        // even if the current process cannot use an old development endpoint.
        if unstamped {
            settings::Settings::validate("callosum", Some(overrides.clone()), flags)?;
        }
        let pending = Import::Pending {
            path: self.path,
            digest: hash(&self.bytes),
            overrides,
            write_settings: unstamped,
            pending_token_path,
            notices,
        };
        store
            .commit_legacy_device_import(
                &DeviceConfiguration::from_profile(&profile),
                &legacy_verified,
                &record(&pending)?,
            )
            .map_err(|error| error.to_string())?;
        Ok(())
    }
}

fn overrides(profile: &Profile) -> (Value, Vec<String>) {
    let defaults = settings::Settings::default();
    let mut result = json!({});
    let mut notices = Vec::new();
    if let Some(listen) = profile
        .listen_addr
        .as_deref()
        .filter(|listen| !listen.is_empty())
    {
        if settings::valid_listen_address(listen) {
            result["network"]["listen_address"] = json!(listen);
        } else {
            notices.push(format!(
                "Could not import listen address {listen}: enter an IP address with a port in Connected Devices settings"
            ));
        }
    }
    if profile.mdns_advertise != defaults.restart.mdns_advertise {
        result["network"]["announce_on_local_network"] = json!(profile.mdns_advertise);
    }
    if profile.wan_port_mapping != defaults.live.wan_port_mapping {
        result["network"]["router_port_mapping"] = json!(profile.wan_port_mapping);
    }
    if let Some(cloud) = &profile.rendezvous {
        if cloud.control_url != defaults.restart.control_url {
            result["cloud"]["service_url"] = json!(cloud.control_url);
        }
        if cloud.relay_base_url.trim_end_matches('/') != defaults.restart.relay_url {
            result["cloud"]["relay_url"] = json!(cloud.relay_base_url);
        }
    }
    if profile.audit_retention_ms != defaults.live.audit_retention_ms {
        result["audit"]["keep_days"] = json!(profile.audit_retention_ms.div_ceil(86_400_000));
    }
    if profile.audit_max_rows != defaults.live.audit_max_rows {
        result["audit"]["max_records"] = json!(profile.audit_max_rows);
    }
    (result, notices)
}

fn parent(path: &Path) -> io::Result<&Path> {
    path.parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "path has no directory"))
}

/// Publish without replacing a person's concurrent edit. The temporary file
/// lives in the destination directory even when the legacy file does not.
fn publish_new(path: &Path, body: &[u8]) -> io::Result<bool> {
    let dir = parent(path)?;
    fs::create_dir_all(dir)?;
    let temporary = dir.join(format!(".callosum-import-{}", uuid::Uuid::new_v4()));
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&temporary)?;
    let result = (|| {
        file.write_all(body)?;
        file.sync_all()?;
        match fs::hard_link(&temporary, path) {
            Ok(()) => {
                cortexkit_lease::sync_dir(dir)?;
                Ok(true)
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => Ok(false),
            Err(error) => Err(error),
        }
    })();
    drop(file);
    let _ = fs::remove_file(&temporary);
    result
}

enum ArchiveOutcome {
    Complete,
    Conflict,
    SourceOpen,
}

fn archive(source: &Path, destination: &Path, digest: &str) -> io::Result<ArchiveOutcome> {
    archive_with_sync(source, destination, digest, cortexkit_lease::sync_dir)
}

fn archive_with_sync(
    source: &Path,
    destination: &Path,
    digest: &str,
    sync_directory: impl Fn(&Path) -> io::Result<()>,
) -> io::Result<ArchiveOutcome> {
    match fs::read(source) {
        Ok(bytes) => {
            if hash(&bytes) != digest {
                return Ok(ArchiveOutcome::Conflict);
            }
            if !publish_new(destination, &bytes)? && hash(&fs::read(destination)?) != digest {
                return Ok(ArchiveOutcome::Conflict);
            }
            // The archive must survive loss of power before unlinking the old name.
            sync_directory(parent(destination)?)?;
            match fs::remove_file(source) {
                Ok(()) => {}
                // ERROR_SHARING_VIOLATION: a reader can allow the copy but deny deletion.
                Err(error) if cfg!(windows) && error.raw_os_error() == Some(32) => {
                    return Ok(ArchiveOutcome::SourceOpen);
                }
                Err(error) => return Err(error),
            }
            sync_directory(parent(source)?)?;
            Ok(ArchiveOutcome::Complete)
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            if hash(&fs::read(destination)?) == digest {
                sync_directory(parent(destination)?)?;
                sync_directory(parent(source)?)?;
                Ok(ArchiveOutcome::Complete)
            } else {
                Ok(ArchiveOutcome::Conflict)
            }
        }
        Err(error) => Err(error),
    }
}

pub const IMPORT_SUMMARY_PREFIX: &str =
    "Set these settings from the previous configuration in desktop Settings: ";

pub struct FinishedImport {
    pub settings_written: bool,
    pub summary: Option<String>,
    pub notices: Vec<String>,
}

/// Apply file steps only after the transaction commits. Either completed step
/// can be observed and resumed on a later start without repeating the import.
pub fn finish(
    store: &FedStore,
    user_file: &Path,
    unstamped: bool,
) -> Result<FinishedImport, String> {
    finish_with_archive(store, user_file, unstamped, archive)
}

fn finish_with_archive(
    store: &FedStore,
    user_file: &Path,
    unstamped: bool,
    archive: impl FnOnce(&Path, &Path, &str) -> io::Result<ArchiveOutcome>,
) -> Result<FinishedImport, String> {
    let persisted = store
        .legacy_device_import()
        .map_err(|error| error.to_string())?;
    let Some(value) = persisted else {
        return Ok(FinishedImport {
            settings_written: false,
            summary: None,
            notices: Vec::new(),
        });
    };
    let state: Import = serde_json::from_value(value).map_err(|error| error.to_string())?;
    let Import::Pending {
        path,
        digest,
        overrides,
        write_settings,
        pending_token_path,
        mut notices,
    } = state
    else {
        let Import::Complete {
            summary, notices, ..
        } = state
        else {
            unreachable!()
        };
        return Ok(FinishedImport {
            settings_written: false,
            summary,
            notices,
        });
    };
    let has_overrides = overrides != json!({});
    let write_settings = write_settings && unstamped;
    let published = if has_overrides && write_settings {
        match publish_new(user_file, format!("{overrides}\n").as_bytes()) {
            Ok(published) => published,
            Err(error) => {
                tracing::warn!(target: "callosum", path = %user_file.display(), %error,
                    "could not publish imported settings; listing the values in health instead");
                false
            }
        }
    } else {
        false
    };
    let summary =
        (has_overrides && !published).then(|| format!("{IMPORT_SUMMARY_PREFIX}{overrides}"));
    let destination = store.data_dir().join("fed-profile.imported.json");
    let outcome = archive(&path, &destination, &digest).map_err(|error| {
        format!(
            "archive old device configuration {}: {error}",
            path.display()
        )
    })?;
    let pending = match outcome {
        ArchiveOutcome::Complete => None,
        ArchiveOutcome::Conflict => Some(format!(
            "Legacy profile archive conflict: source {}; archive {}. Keep backups, move any conflicting archive aside or restore the original source, then restart Connected Devices",
            shown(&path), shown(&destination),
        )),
        ArchiveOutcome::SourceOpen => Some(format!(
            "Legacy profile {} is still open; the verified archive is at {}. Close the program using the profile and restart Connected Devices to finish cleanup",
            shown(&path), shown(&destination),
        )),
    };
    if let Some(notice) = pending {
        // The imported policy is already committed. Leave the file step pending
        // so that the next boot resumes cleanup without importing again.
        notices.insert(0, notice);
        return Ok(FinishedImport {
            settings_written: published,
            summary,
            notices,
        });
    }
    store
        .complete_legacy_device_import(&record(&Import::Complete {
            summary: summary.clone(),
            pending_token_path,
            notices: notices.clone(),
        })?)
        .map_err(|error| error.to_string())?;
    Ok(FinishedImport {
        settings_written: published,
        summary,
        notices,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use cortexkit_store::{Isolation, StorageBackend, StorageDescriptor};
    use fed_core::identity::DeviceKeypair;

    #[test]
    fn shown_paths_drop_only_the_windows_verbatim_prefix() {
        let plain = Path::new("relative/fed-profile.json");
        assert_eq!(shown(plain), plain.display().to_string());
        if cfg!(windows) {
            assert_eq!(
                shown(Path::new(r"\\?\C:\Users\a\x.json")),
                r"C:\Users\a\x.json"
            );
            assert_eq!(
                shown(Path::new(r"\\?\UNC\host\share\x.json")),
                r"\\host\share\x.json"
            );
        }
    }

    struct Rig {
        root: PathBuf,
        user_file: PathBuf,
        old_file: PathBuf,
        own: PublicKey,
        store: FedStore,
    }

    impl Rig {
        fn new(doc: &Value) -> Self {
            let root =
                std::env::temp_dir().join(format!("callosum-import-{}", uuid::Uuid::new_v4()));
            fs::create_dir_all(root.join("data")).unwrap();
            let user_file = root.join("callosum.jsonc");
            let old_file = root.join("fed-profile.json");
            fs::write(&old_file, doc.to_string()).unwrap();
            let store = FedStore::open(&StorageDescriptor {
                module_id: "callosum".into(),
                storage_namespace: "default".into(),
                isolation: Isolation::Module,
                backend: StorageBackend::Sqlite {
                    path: root.join("data/store.db").to_string_lossy().into_owned(),
                },
            })
            .unwrap();
            let own = DeviceKeypair::generate().unwrap().public();
            Self {
                root,
                user_file,
                old_file,
                own,
                store,
            }
        }

        fn commit(&self, unstamped: bool) {
            LegacyProfile::load(&self.store, &self.old_file)
                .unwrap()
                .unwrap()
                .commit(
                    &self.store,
                    self.own,
                    unstamped,
                    DeveloperFlags::default(),
                    None,
                )
                .unwrap();
        }

        fn finish(&self, unstamped: bool) -> FinishedImport {
            finish(&self.store, &self.user_file, unstamped).unwrap()
        }

        fn archive_path(&self) -> PathBuf {
            self.root.join("data/fed-profile.imported.json")
        }
    }

    impl Drop for Rig {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    #[test]
    fn profile_import_six_devices_and_groups_omits_default_cloud_urls() {
        let mut profile = json!({
            "device_key_path":"legacy-key", "listen_addr":"0.0.0.0:7841",
            "rendezvous":{"account":true,"control_url":"wss://rdv.cortexkit.io/v1/ws","relay_base_url":"wss://rdv.cortexkit.io","device_token_path":"legacy-token"},
            "remote_pairing":{"profiles":{"phone":"group0","app":"group1"}},
            "peers":[], "expose_profiles":{},
        });
        for index in 0..6 {
            let name = format!("group{index}");
            let expose = (0..if index == 5 { 159 } else { index })
                .map(|i| json!({"module":"demo","operation":format!("tool.{i}")}))
                .collect::<Vec<_>>();
            profile["expose_profiles"][&name] = json!({"expose":expose});
            profile["peers"].as_array_mut().unwrap().push(json!({
                "name":format!("Device {index}"),"public_key_hex":DeviceKeypair::generate().unwrap().public().to_hex(),
                "expose_profile":name,"bind_identity":{"session":"paired-session"},
            }));
        }
        let rig = Rig::new(&profile);
        rig.commit(true);
        let state = rig.store.device_configuration().unwrap();
        assert_eq!(state.devices.len(), 6);
        assert_eq!(state.groups.len(), 6);
        assert_eq!(state.groups["group5"].expose.len(), 159);
        assert_eq!(state.remote_pair_groups["app"], "group1");
        assert!(rig.finish(true).settings_written);
        let written: Value = serde_json::from_slice(&fs::read(&rig.user_file).unwrap()).unwrap();
        assert_eq!(
            written,
            json!({"network":{"listen_address":"0.0.0.0:7841"}})
        );
        assert_eq!(
            fs::read(rig.archive_path()).unwrap(),
            profile.to_string().as_bytes()
        );
    }

    #[test]
    fn profile_import_does_not_carry_over_hostname_listener() {
        let rig = Rig::new(&json!({"listen_addr":"localhost:7841","wan_port_mapping":false}));
        rig.commit(true);
        let result = rig.finish(true);
        assert!(result.settings_written);
        let written: Value = serde_json::from_slice(&fs::read(&rig.user_file).unwrap()).unwrap();
        assert_eq!(written, json!({"network":{"router_port_mapping":false}}));
        let persisted = rig.store.legacy_device_import().unwrap().unwrap();
        let notice = persisted["notices"][0].as_str().unwrap();
        assert!(notice.contains("localhost:7841"), "{notice}");
        assert!(notice.contains("IP address"), "{notice}");
    }

    #[test]
    fn profile_import_listener_value_is_subject_to_the_same_ip_rule_as_settings_review() {
        use subc_client_rs::config::{ConfigLayer, ConfigLayerSnapshot, ConfigReviewRequest};

        let review = |address| {
            let body = json!({"network":{"listen_address":address}}).to_string();
            let request = ConfigReviewRequest::new(
                1,
                vec![ConfigLayerSnapshot::file(
                    "callosum",
                    ConfigLayer::User,
                    "/settings/callosum.jsonc",
                    Some(body.into_bytes()),
                )],
                None,
            );
            settings::review("callosum", &request, DeveloperFlags::default())
        };
        let refused = review("localhost:7841");
        assert_eq!(refused.refusals.len(), 1);
        let reply = serde_json::to_string(&refused.refusals[0]).unwrap();
        assert!(reply.contains("IP address with a port"), "{reply}");
        for address in ["", "127.0.0.1:7841", "[::1]:7841"] {
            assert!(review(address).refusals.is_empty(), "{address}");
        }
    }

    #[test]
    fn profile_import_resumes_after_commit_and_after_archive_without_reapplying_policy() {
        let original = json!({"device_key_path":"legacy-key","wan_port_mapping":false});
        let rig = Rig::new(&original);
        rig.commit(true);
        let pending = rig.store.legacy_device_import().unwrap().unwrap();
        assert!(
            pending["path"].is_string(),
            "keep the legacy UTF-8 record shape"
        );
        assert!(rig.old_file.exists());
        assert!(!rig.archive_path().exists());
        assert!(!rig.user_file.exists());
        assert!(LegacyProfile::load(&rig.store, &rig.old_file)
            .unwrap()
            .is_none());
        // Simulate exit after both file publications but before the final store marker.
        let override_bytes = br#"{"network":{"router_port_mapping":false}}"#;
        assert!(publish_new(&rig.user_file, override_bytes).unwrap());
        archive(
            &rig.old_file,
            &rig.archive_path(),
            &hash(original.to_string().as_bytes()),
        )
        .unwrap();
        assert!(!rig.finish(true).settings_written);
        assert!(!rig.old_file.exists());
        assert_eq!(fs::read(&rig.user_file).unwrap(), override_bytes);
        assert!(!rig.finish(true).settings_written);
        assert_eq!(rig.store.device_configuration_revision().unwrap(), 1);
    }

    // Linux only: macOS file systems refuse a file name that isn't valid UTF-8
    // (the rename below fails with EILSEQ), so the case can't arise there.
    #[cfg(target_os = "linux")]
    #[test]
    fn profile_import_resumes_with_non_utf8_source_path() {
        use std::{ffi::OsString, os::unix::ffi::OsStringExt};

        let mut rig = Rig::new(&json!({"wan_port_mapping":false}));
        let source = rig
            .root
            .join(OsString::from_vec(b"profile-\xff.json".to_vec()));
        fs::rename(&rig.old_file, &source).unwrap();
        rig.old_file = source;
        let legacy = fs::read(&rig.old_file).unwrap();
        rig.commit(true);
        assert!(rig.finish(true).settings_written);
        assert!(!rig.old_file.exists());
        assert_eq!(fs::read(rig.archive_path()).unwrap(), legacy);
        assert_eq!(
            rig.store.legacy_device_import().unwrap().unwrap()["state"],
            "complete"
        );
    }

    #[test]
    fn profile_import_archive_conflict_preserves_files_and_allows_startup() {
        let rig = Rig::new(&json!({"wan_port_mapping":false}));
        let legacy = fs::read(&rig.old_file).unwrap();
        let archive = rig.archive_path();
        fs::write(&archive, b"different previous archive").unwrap();
        rig.commit(true);

        for expected_write in [true, false] {
            let result = finish(&rig.store, &rig.user_file, true)
                .expect("an archive conflict must not block startup on the committed policy");
            assert_eq!(result.settings_written, expected_write);
            assert_eq!(rig.store.device_configuration_revision().unwrap(), 1);
            assert!(LegacyProfile::load(&rig.store, &rig.old_file)
                .unwrap()
                .is_none());
            assert_eq!(fs::read(&rig.old_file).unwrap(), legacy);
            assert_eq!(fs::read(&archive).unwrap(), b"different previous archive");
            // The notice names the resolved paths: on Windows the temporary folder
            // may be a short (8.3) name that resolves to its long form.
            let notice = &result.notices[0];
            let source = shown(&fs::canonicalize(&rig.old_file).unwrap());
            assert!(notice.contains(&source), "{notice}");
            assert!(
                notice.contains(&shown(&fs::canonicalize(&archive).unwrap())),
                "{notice}"
            );
            assert!(!notice.contains(r"\\?\"), "{notice}");
            assert!(notice.contains("restart"), "{notice}");
        }

        fs::rename(&archive, rig.root.join("previous-archive.json")).unwrap();
        assert!(rig.finish(true).notices.is_empty());
        assert!(!rig.old_file.exists());
        assert_eq!(fs::read(&archive).unwrap(), legacy);
        assert_eq!(rig.store.device_configuration_revision().unwrap(), 1);
    }

    #[test]
    fn profile_import_archive_barrier_must_succeed_before_unlink_or_completion() {
        let rig = Rig::new(&json!({"wan_port_mapping":false}));
        rig.commit(false);
        let original = fs::read(&rig.old_file).unwrap();
        fs::write(rig.archive_path(), &original).unwrap();

        let failed = finish_with_archive(
            &rig.store,
            &rig.user_file,
            false,
            |source, destination, digest| {
                archive_with_sync(source, destination, digest, |directory| {
                    assert_eq!(directory, destination.parent().unwrap());
                    assert_eq!(
                        fs::read(source).unwrap(),
                        original,
                        "source must still exist at the barrier"
                    );
                    Err(io::Error::other("archive directory barrier failed"))
                })
            },
        );
        let error = failed
            .err()
            .expect("lack of durability must stop completion");
        assert!(
            error.contains("archive directory barrier failed"),
            "{error}"
        );
        assert_eq!(fs::read(&rig.old_file).unwrap(), original);
        assert_eq!(fs::read(rig.archive_path()).unwrap(), original);
        assert_eq!(
            rig.store.legacy_device_import().unwrap().unwrap()["state"],
            "pending"
        );

        assert!(rig.finish(false).notices.is_empty());
        assert!(!rig.old_file.exists());
        assert_eq!(
            rig.store.legacy_device_import().unwrap().unwrap()["state"],
            "complete"
        );
    }

    #[cfg(windows)]
    #[test]
    fn profile_import_archive_sharing_violation_defers_only_cleanup() {
        use std::os::windows::fs::OpenOptionsExt;

        let rig = Rig::new(&json!({"wan_port_mapping":false}));
        let legacy = fs::read(&rig.old_file).unwrap();
        rig.commit(true);
        // FILE_SHARE_READ | FILE_SHARE_WRITE, not FILE_SHARE_DELETE.
        let reader = fs::OpenOptions::new()
            .read(true)
            .share_mode(0x3)
            .open(&rig.old_file)
            .unwrap();

        let result = finish(&rig.store, &rig.user_file, true)
            .expect("a no-delete reader must not block startup on the committed policy");
        assert!(result.settings_written);
        assert!(result.notices[0].contains("still open"));
        assert_eq!(fs::read(&rig.old_file).unwrap(), legacy);
        assert_eq!(fs::read(rig.archive_path()).unwrap(), legacy);
        assert_eq!(
            rig.store.legacy_device_import().unwrap().unwrap()["state"],
            "pending"
        );

        drop(reader);
        assert!(rig.finish(true).notices.is_empty());
        assert!(!rig.old_file.exists());
        assert_eq!(fs::read(rig.archive_path()).unwrap(), legacy);
        assert_eq!(
            rig.store.legacy_device_import().unwrap().unwrap()["state"],
            "complete"
        );
        assert_eq!(rig.store.device_configuration_revision().unwrap(), 1);
    }

    #[test]
    fn profile_import_reports_overrides_without_overwriting_existing_settings() {
        let rig = Rig::new(&json!({"device_key_path":"legacy-key","listen_addr":"0.0.0.0:7841"}));
        let existing = b"// Keep this edit\n{\"network\":{\"router_port_mapping\":false}}\n";
        fs::write(&rig.user_file, existing).unwrap();
        rig.commit(true);

        let result = rig.finish(true);
        assert!(!result.settings_written);
        assert_eq!(fs::read(&rig.user_file).unwrap(), existing);
        assert_eq!(
            result.summary.as_deref(),
            Some("Set these settings from the previous configuration in desktop Settings: {\"network\":{\"listen_address\":\"0.0.0.0:7841\"}}")
        );
        assert!(rig.archive_path().is_file());
        assert_eq!(rig.finish(true).summary, result.summary);
    }

    #[test]
    fn profile_import_reports_overrides_when_settings_cannot_be_written() {
        let rig = Rig::new(&json!({"device_key_path":"legacy-key","wan_port_mapping":false}));
        rig.commit(true);
        let blocked_parent = rig.root.join("not-a-directory");
        fs::write(&blocked_parent, b"not a directory").unwrap();
        let user_file = blocked_parent.join("callosum.jsonc");

        let result = finish(&rig.store, &user_file, true).unwrap();
        assert!(!result.settings_written);
        assert_eq!(
            result.summary.as_deref(),
            Some("Set these settings from the previous configuration in desktop Settings: {\"network\":{\"router_port_mapping\":false}}")
        );
        assert!(rig.archive_path().is_file());
        assert_eq!(
            finish(&rig.store, &user_file, true).unwrap().summary,
            result.summary
        );
    }

    #[test]
    fn profile_import_maps_router_opt_out_and_handles_stamped_or_empty_settings() {
        let profile = json!({"device_key_path":"legacy-key","wan_port_mapping":false});
        let unstamped = Rig::new(&profile);
        unstamped.commit(true);
        assert!(unstamped.finish(true).settings_written);
        assert_eq!(
            fs::read_to_string(&unstamped.user_file).unwrap().trim(),
            r#"{"network":{"router_port_mapping":false}}"#
        );

        let stamped = Rig::new(&profile);
        stamped.commit(false);
        let result = stamped.finish(false);
        assert!(!stamped.user_file.exists());
        assert!(result
            .summary
            .as_deref()
            .unwrap()
            .contains(r#"{"network":{"router_port_mapping":false}}"#));
        assert_eq!(stamped.finish(false).summary, result.summary);

        let default = Rig::new(&json!({"device_key_path":"legacy-key"}));
        default.commit(true);
        assert!(!default.finish(true).settings_written);
        assert!(!default.user_file.exists());
    }
}
