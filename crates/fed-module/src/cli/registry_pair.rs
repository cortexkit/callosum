use super::*;
#[cfg(test)]
use crate::store::rdv_cli_pairing_fingerprint_unavailable;
use crate::store::{rdv_cli_registry_pairing_devices, RegistryPairingDevice};
use std::io::{self, BufRead, IsTerminal};

const MISMATCH: &str = "That code doesn't match. Nothing was paired.";
#[cfg(test)]
const PENDING: &str = "registry_pairing";
const SCRIPTED: &str =
    "ck callosum pair --device <fingerprint> --class <phone|sim|app|computer> --expose-profile <name>";

#[derive(Default)]
struct Options {
    device: Option<String>,
    class: Option<String>,
    expose_profile: Option<String>,
    confirm_code: Option<String>,
    store: Option<PathBuf>,
}

fn parse(args: &[OsString]) -> Result<Options, CliError> {
    let mut options = Options::default();
    let mut i = 0;
    while i < args.len() {
        match string_arg(&args[i], "flag")?.as_str() {
            "--device" => options.device = Some(parse_string_flag(args, &mut i, "--device")?),
            "--class" => options.class = Some(parse_string_flag(args, &mut i, "--class")?),
            "--expose-profile" => {
                options.expose_profile = Some(parse_string_flag(args, &mut i, "--expose-profile")?)
            }
            "--confirm-code" => {
                options.confirm_code = Some(parse_string_flag(args, &mut i, "--confirm-code")?)
            }
            "--store" => options.store = Some(parse_path_flag(args, &mut i, "--store")?),
            flag => {
                return Err(CliError::usage(format!(
                    "unexpected argument '{flag}'; use {SCRIPTED}"
                )))
            }
        }
    }
    if options.device.is_none()
        && (options.class.is_some()
            || options.expose_profile.is_some()
            || options.confirm_code.is_some())
    {
        return Err(CliError::usage("--device is required for scripted pairing"));
    }
    if options.confirm_code.is_some()
        && (options.class.is_some() || options.expose_profile.is_some())
    {
        return Err(CliError::usage(
            "confirmation only accepts --device and --confirm-code",
        ));
    }
    Ok(options)
}

pub(super) fn run(args: &[OsString]) -> Result<(), CliError> {
    let options = parse(args)?;
    let terminal = io::stdin().is_terminal() && io::stdout().is_terminal();
    require_terminal(&options, terminal)?;
    let store = daemon_store_path(options.store.clone())
        .ok_or_else(|| CliError::usage("could not resolve the daemon store; set FED_STORE_PATH"))?;
    execute_stored(
        options,
        &store,
        terminal,
        &mut io::stdin().lock(),
        &mut io::stdout().lock(),
    )
}

fn execute_stored(
    options: Options,
    store: &Path,
    terminal: bool,
    reader: &mut impl BufRead,
    writer: &mut impl Write,
) -> Result<(), CliError> {
    require_terminal(&options, terminal)?;
    let profile = read_device_policy(store)?;
    let own = load_own_public_key(Some(store.to_path_buf()))?;
    let devices = rdv_cli_registry_pairing_devices(store).map_err(device_store_error)?;
    let available = |device: &RegistryPairingDevice| {
        !device.unavailable
            && device.public_key != own
            && profile.peer_by_key(&device.public_key).is_none()
    };
    let code = |device: &RegistryPairingDevice| {
        pairing_code(
            own,
            read_local_machine_id().as_ref(),
            device.public_key,
            None,
        )
    };
    let begin = |device: &RegistryPairingDevice, class: &str, group: &str| {
        if !available(device) {
            return Err(CliError::usage(
                "that account device is not available for pairing",
            ));
        }
        declared_class(class)?;
        let current = read_device_policy(store)?;
        if !current.expose_profiles.contains_key(group) {
            return Err(CliError::unknown_expose_profile(group));
        }
        validate_declared_exposure(&current, Some(group), class)?;
        crate::store::rdv_cli_begin_registry_pair(
            store,
            device.public_key,
            unix_now_ms().saturating_add(600_000),
            &device.name,
            group,
            class,
        )
        .map_err(device_store_error)
    };
    let finish = |device: &RegistryPairingDevice, typed: &str, writer: &mut dyn Write| {
        let confirmation = check_code(typed, &code(device), writer).and_then(|()| {
            match crate::store::rdv_cli_confirm_registry_pair(store, device.public_key, own)
                .map_err(device_store_error)?
            {
                RdvPairingConfirmationOutcome::Granted => Ok(()),
                RdvPairingConfirmationOutcome::GrantedJournalRepairFailed { reason } => {
                    eprintln!(
                        "ck-callosum: warning: trust granted; journal repair failed: {reason}"
                    );
                    Ok(())
                }
                _ => Err(CliError::usage(
                    "no current pairing for that fingerprint; open a new pairing first",
                )),
            }
        });
        if let Err(error) = confirmation {
            rdv_cli_delete_pairing_window(store, device.public_key).map_err(device_store_error)?;
            return Err(error);
        }
        writeln!(writer, "Paired {}.", display_label(&device.name)).map_err(io_error)
    };
    if let Some(fingerprint) = options.device {
        let device = devices.iter().find(|device| device.public_key.fingerprint() == fingerprint)
            .filter(|device| !device.unavailable)
            .ok_or_else(|| CliError::usage("that fingerprint is not an available account device; let the daemon sync first"))?;
        if let Some(typed) = options.confirm_code {
            return finish(device, &typed, writer);
        }
        begin(
            device,
            &require_flag(options.class, "--class")?,
            &require_flag(options.expose_profile, "--expose-profile")?,
        )?;
        return writeln!(
            writer,
            "{}\nConfirm with: ck callosum pair --device {fingerprint} --confirm-code <code>",
            code(device)
        )
        .map_err(io_error);
    }
    let selectable = devices
        .iter()
        .filter(|device| available(device))
        .collect::<Vec<_>>();
    if selectable.is_empty() {
        return Err(CliError::usage(
            "no unpaired devices in the account registry mirror; let the daemon sync first",
        ));
    }
    for (index, device) in selectable.iter().enumerate() {
        writeln!(
            writer,
            "{}. {} ({}) {}",
            index + 1,
            display_label(&device.name),
            display_label(&device.platform),
            &device.public_key.fingerprint()[..8]
        )
        .map_err(io_error)?;
    }
    let device = prompt(reader, writer, "Device number: ")?
        .parse::<usize>()
        .ok()
        .and_then(|i| i.checked_sub(1))
        .and_then(|i| selectable.get(i))
        .ok_or_else(|| CliError::usage("choose one of the listed device numbers"))?;
    let class = prompt(
        reader,
        writer,
        "Device type (phone, sim, app or computer): ",
    )?;
    writeln!(
        writer,
        "Permission groups: {}",
        profile
            .expose_profiles
            .keys()
            .cloned()
            .collect::<Vec<_>>()
            .join(", ")
    )
    .map_err(io_error)?;
    let group = prompt(reader, writer, "Permission group: ")?;
    writeln!(writer, "{}", code(device)).map_err(io_error)?;
    let typed = prompt(reader, writer, "Type the code shown on the other device: ")?;
    check_code(&typed, &code(device), writer)?;
    begin(device, &class, &group)?;
    finish(device, &typed, writer)
}

fn require_terminal(options: &Options, terminal: bool) -> Result<(), CliError> {
    if options.device.is_none() && !terminal {
        return Err(CliError::usage(format!(
            "interactive pairing requires a terminal; use {SCRIPTED}"
        )));
    }
    Ok(())
}

#[cfg(test)]
fn execute(
    options: Options,
    profile_path: &Path,
    store_path: &Path,
    terminal: bool,
    reader: &mut impl BufRead,
    writer: &mut impl Write,
) -> Result<(), CliError> {
    require_terminal(&options, terminal)?;
    // A scripted call edits the profile without prompting, so it holds the
    // cross-process profile lock from its read to its last write. The
    // interactive flow takes it only after its prompts, and reads the profile
    // again under it.
    let _scripted_edit = match options.device {
        Some(_) => Some(ProfileEditLock::acquire(profile_path)?),
        None => None,
    };
    let mut loaded = load_profile_at_store(profile_path, Some(store_path.to_path_buf()))?;
    validate_profile_peer_shape(&mut loaded.document, &loaded.profile)?;
    let devices = rdv_cli_registry_pairing_devices(store_path).map_err(|error| {
        CliError::new(EXIT_FAILURE, format!("registry listing failed: {error}"))
    })?;
    if let Some(fingerprint) = options.device.as_deref() {
        if rdv_cli_pairing_fingerprint_unavailable(store_path, fingerprint).map_err(|error| {
            CliError::new(
                EXIT_FAILURE,
                format!("registry revocation check failed: {error}"),
            )
        })? {
            if options.confirm_code.is_some() {
                cancel_owned_pending(profile_path, store_path, &mut loaded, fingerprint)?;
            }
            return Err(CliError::usage(
                "that device is revoked or tombstoned; nothing was paired",
            ));
        }
        let Some(device) = devices
            .iter()
            .find(|device| device.public_key.fingerprint() == fingerprint)
        else {
            if options.confirm_code.is_some() {
                cancel_owned_pending(profile_path, store_path, &mut loaded, fingerprint)?;
            }
            return Err(CliError::usage(format!("fingerprint {fingerprint:?} is not in the account registry mirror; let the daemon sync first")));
        };
        if let Some(typed) = options.confirm_code {
            return confirm_pending(
                profile_path,
                store_path,
                &mut loaded,
                device,
                &typed,
                writer,
            );
        }
        ensure_available(device, &loaded)?;
        let class = require_flag(options.class, "--class")?;
        let exposure = require_flag(options.expose_profile, "--expose-profile")?;
        add_pending(profile_path, &mut loaded, device, &class, &exposure)?;
        if let Err(error) = open_window(store_path, device.public_key) {
            remove_pending(profile_path, &mut loaded, device.public_key)?;
            return Err(error);
        }
        let code = code_for(&loaded, device.public_key);
        writeln!(
            writer,
            "{code}\nConfirm with: ck callosum pair --device {fingerprint} --confirm-code <code>"
        )
        .map_err(io_error)?;
        return Ok(());
    }

    let selectable = devices
        .iter()
        .filter(|device| ensure_available(device, &loaded).is_ok())
        .collect::<Vec<_>>();
    if selectable.is_empty() {
        return Err(CliError::usage(
            "no unpaired devices in the account registry mirror; let the daemon sync first",
        ));
    }
    for (index, device) in selectable.iter().enumerate() {
        writeln!(
            writer,
            "{}. {} ({}) {}",
            index + 1,
            display_label(&device.name),
            display_label(&device.platform),
            &device.public_key.fingerprint()[..8]
        )
        .map_err(io_error)?;
    }
    let choice = prompt(reader, writer, "Device number: ")?
        .parse::<usize>()
        .ok()
        .and_then(|number| number.checked_sub(1))
        .and_then(|index| selectable.get(index))
        .ok_or_else(|| CliError::usage("choose one of the listed device numbers"))?;
    let class = prompt(
        reader,
        writer,
        "Device type (phone, sim, app or computer): ",
    )?;
    declared_class(&class)?;
    writeln!(
        writer,
        "Permission groups: {}",
        loaded
            .profile
            .expose_profiles
            .keys()
            .cloned()
            .collect::<Vec<_>>()
            .join(", ")
    )
    .map_err(io_error)?;
    let exposure = prompt(reader, writer, "Permission group: ")?;
    validate_exposure(&loaded, &exposure)?;
    validate_declared_exposure(&loaded.profile, Some(&exposure), &class)?;
    let code = code_for(&loaded, choice.public_key);
    writeln!(writer, "{code}").map_err(io_error)?;
    let typed = prompt(reader, writer, "Type the code shown on the other device: ")?;
    check_code(&typed, &code, writer)?;
    let _edit = ProfileEditLock::acquire(profile_path)?;
    let mut loaded = load_profile_at_store(profile_path, Some(store_path.to_path_buf()))?;
    validate_profile_peer_shape(&mut loaded.document, &loaded.profile)?;
    ensure_available(choice, &loaded)?;
    validate_exposure(&loaded, &exposure)?;
    validate_declared_exposure(&loaded.profile, Some(&exposure), &class)?;
    // Nothing is persisted until the user compares keys. The registry can
    // suggest a key, but it cannot authorize adding one to the profile.
    add_pending(profile_path, &mut loaded, choice, &class, &exposure)?;
    if let Err(error) = open_window(store_path, choice.public_key) {
        remove_pending(profile_path, &mut loaded, choice.public_key)?;
        return Err(error);
    }
    confirm_pending(
        profile_path,
        store_path,
        &mut loaded,
        choice,
        &typed,
        writer,
    )
}

fn io_error(error: io::Error) -> CliError {
    CliError::new(
        EXIT_FAILURE,
        format!("pairing input/output failed: {error}"),
    )
}

fn prompt(
    reader: &mut impl BufRead,
    writer: &mut impl Write,
    text: &str,
) -> Result<String, CliError> {
    write!(writer, "{text}")
        .and_then(|()| writer.flush())
        .map_err(io_error)?;
    let mut answer = String::new();
    if reader.read_line(&mut answer).map_err(io_error)? == 0 {
        return Err(CliError::usage("pairing cancelled: no input"));
    }
    Ok(answer.trim().to_string())
}

fn display_label(label: &str) -> String {
    label
        .chars()
        .flat_map(|c| {
            if c.is_control() {
                c.escape_default().collect::<Vec<_>>()
            } else {
                vec![c]
            }
        })
        .collect()
}

#[cfg(test)]
fn code_for(loaded: &LoadedProfile, key: PublicKey) -> String {
    // Registry rows carry keys, not machine ids. Passing no peer id uses the
    // same v1 fallback as the existing ceremony, including for phones.
    pairing_code(
        loaded.own_public_key,
        read_local_machine_id().as_ref(),
        key,
        None,
    )
}

fn check_code(
    typed: &str,
    expected: &str,
    writer: &mut (impl Write + ?Sized),
) -> Result<(), CliError> {
    if normalized_code(typed) != normalized_code(expected) {
        writeln!(writer, "{MISMATCH}").map_err(io_error)?;
        return Err(CliError::new(EXIT_UNVERIFIED, ""));
    }
    Ok(())
}

pub(super) fn ensure_available(
    device: &RegistryPairingDevice,
    loaded: &LoadedProfile,
) -> Result<(), CliError> {
    if device.unavailable {
        return Err(CliError::usage(
            "that device is revoked or tombstoned; nothing was paired",
        ));
    }
    if device.public_key == loaded.own_public_key {
        return Err(CliError::usage("cannot pair this machine with itself"));
    }
    if loaded
        .profile
        .peers
        .iter()
        .any(|peer| peer.public_key == device.public_key)
    {
        return Err(CliError::usage(
            "that fingerprint is already in the profile",
        ));
    }
    Ok(())
}

pub(super) fn validate_exposure(loaded: &LoadedProfile, exposure: &str) -> Result<(), CliError> {
    if !loaded.profile.expose_profiles.contains_key(exposure) {
        return Err(CliError::unknown_expose_profile(exposure));
    }
    Ok(())
}

#[cfg(test)]
fn add_pending(
    path: &Path,
    loaded: &mut LoadedProfile,
    device: &RegistryPairingDevice,
    class: &str,
    exposure: &str,
) -> Result<String, CliError> {
    add_pending_with_marker(path, loaded, device, class, exposure, PENDING)
}

pub(super) fn add_pending_with_marker(
    path: &Path,
    loaded: &mut LoadedProfile,
    device: &RegistryPairingDevice,
    class: &str,
    exposure: &str,
    marker: &str,
) -> Result<String, CliError> {
    declared_class(class)?;
    validate_exposure(loaded, exposure)?;
    validate_declared_exposure(&loaded.profile, Some(exposure), class)?;
    let mut name = device.name.clone();
    let mut suffix = 2;
    while loaded.profile.peers.iter().any(|peer| peer.name == name) {
        name = format!("{}-{suffix}", device.name);
        suffix += 1;
    }
    let mut peer = new_peer_value(&name, device.public_key, None)?;
    peer["expose_profile"] = Value::String(exposure.to_string());
    // This marker identifies exactly the entry this two-step command owns, so
    // a failed comparison cannot remove a manually configured peer.
    peer[marker] = serde_json::json!({"class": class});
    peers_array_mut(&mut loaded.document)?.push(peer);
    write_loaded_profile(path, loaded)?;
    Ok(name)
}

#[cfg(test)]
fn open_window(store: &Path, key: PublicKey) -> Result<(), CliError> {
    rdv_cli_begin_pairing_ceremony_for_machine(store, key, unix_now_ms() + 600_000, None)
        .map_err(|error| CliError::new(EXIT_FAILURE, format!("pair window open failed: {error}")))
}

#[cfg(test)]
fn remove_pending(path: &Path, loaded: &mut LoadedProfile, key: PublicKey) -> Result<(), CliError> {
    peers_array_mut(&mut loaded.document)?.retain(|peer| {
        peer["public_key_hex"].as_str() != Some(&key.to_hex()) || peer.get(PENDING).is_none()
    });
    write_loaded_profile(path, loaded)
}

#[cfg(test)]
fn cancel_owned_pending(
    path: &Path,
    store: &Path,
    loaded: &mut LoadedProfile,
    fingerprint: &str,
) -> Result<(), CliError> {
    let key = peers_array_mut(&mut loaded.document)?
        .iter()
        .filter(|peer| peer.get(PENDING).is_some())
        .filter_map(|peer| {
            peer["public_key_hex"]
                .as_str()
                .and_then(|hex| PublicKey::from_hex(hex).ok())
        })
        .find(|key| key.fingerprint() == fingerprint);
    if let Some(key) = key {
        rdv_cli_delete_pairing_window(store, key).map_err(|error| {
            CliError::new(EXIT_FAILURE, format!("pair window cleanup failed: {error}"))
        })?;
        remove_pending(path, loaded, key)?;
    }
    Ok(())
}

#[cfg(test)]
fn confirm_pending(
    path: &Path,
    store: &Path,
    loaded: &mut LoadedProfile,
    device: &RegistryPairingDevice,
    typed: &str,
    writer: &mut impl Write,
) -> Result<(), CliError> {
    let peer = peers_array_mut(&mut loaded.document)?
        .iter()
        .find(|peer| peer["public_key_hex"].as_str() == Some(&device.public_key.to_hex()))
        .ok_or_else(|| {
            CliError::usage("no pending pairing for that fingerprint; open a new pairing first")
        })?;
    let class = peer
        .get(PENDING)
        .and_then(|pending| pending["class"].as_str())
        .ok_or_else(|| {
            CliError::usage(
                "that fingerprint is already in the profile; no pending registry pairing",
            )
        })?
        .to_string();
    let name = peer["name"].as_str().unwrap_or(&device.name).to_string();
    let exposure = peer["expose_profile"].as_str().map(str::to_owned);
    let result = (|| {
        if device.unavailable {
            return Err(CliError::usage(
                "that device is revoked or tombstoned; nothing was paired",
            ));
        }
        check_code(typed, &code_for(loaded, device.public_key), writer)?;
        validate_declared_exposure(&loaded.profile, exposure.as_deref(), &class)?;
        confirm_pairing_ceremony(store, device.public_key, None, &class)
    })();
    if let Err(error) = result {
        rdv_cli_delete_pairing_window(store, device.public_key).map_err(|error| {
            CliError::new(EXIT_FAILURE, format!("pair window cleanup failed: {error}"))
        })?;
        remove_pending(path, loaded, device.public_key)?;
        return Err(error);
    }
    let peer = peers_array_mut(&mut loaded.document)?
        .iter_mut()
        .find(|peer| peer["public_key_hex"].as_str() == Some(&device.public_key.to_hex()))
        .expect("pending peer was found");
    peer.as_object_mut()
        .expect("validated peer object")
        .remove(PENDING);
    write_loaded_profile(path, loaded)?;
    writeln!(writer, "Paired {}.", display_label(&name)).map_err(io_error)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::FedStore;
    use cortexkit_store::{Isolation, StorageBackend, StorageDescriptor};
    use fed_core::rdv::{DecimalString, LocalTombstoneRecord};
    use std::io::Cursor;

    struct Fixture {
        root: PathBuf,
        profile: PathBuf,
        store_path: PathBuf,
        store: Option<FedStore>,
        own: PublicKey,
        phone: PublicKey,
    }

    impl Fixture {
        fn new() -> Self {
            let root = std::env::temp_dir().join(format!("registry-pair-{}", uuid::Uuid::new_v4()));
            fs::create_dir_all(&root).unwrap();
            let key_path = root.join("local.key");
            keygen(&key_path).unwrap();
            let profile = root.join("profile.json");
            let mut document = Value::Object(new_profile_document(&key_path));
            document["expose_profiles"] = serde_json::json!({"reader": {"expose": []}, "full": {"expose": [{"module": "stub", "tool": "stub_echo"}]}});
            fs::write(&profile, serde_json::to_vec_pretty(&document).unwrap()).unwrap();
            let identity = DeviceKeypair::load(&key_path).unwrap();
            let own = identity.public();
            let store_path = root.join("store.db");
            let store = FedStore::open(&StorageDescriptor {
                module_id: "registry-pair-test".into(),
                storage_namespace: "registry-pair-test".into(),
                isolation: Isolation::Module,
                backend: StorageBackend::Sqlite {
                    path: store_path.to_string_lossy().into_owned(),
                },
            })
            .unwrap();
            store
                .record_public_key(own, identity.cloud_signing_public_hex())
                .unwrap();
            fs::remove_file(&key_path).unwrap();
            let phone = DeviceKeypair::generate().unwrap().public();
            let fixture = Self {
                root,
                profile,
                store_path,
                store: Some(store),
                own,
                phone,
            };
            fixture.row(phone, "Alice’s phone", "ios");
            fixture
        }

        fn store(&self) -> &FedStore {
            self.store.as_ref().unwrap()
        }

        fn row(&self, key: PublicKey, name: &str, platform: &str) {
            self.store()
                .rdv_apply_authoritative_registry_row_with_name(
                    (key, &[], Some(1), Some("enrollment"), false),
                    1,
                    Some(platform),
                    Some(name),
                )
                .unwrap();
        }

        fn tombstone(&self, key: PublicKey) {
            self.store()
                .rdv_append_tombstone(&LocalTombstoneRecord {
                    x25519_pubkey_hex: key.to_hex(),
                    enrollment_id: "old".into(),
                    generation: DecimalString::from(1),
                    supersession_generation: None,
                    issued_at_ms: DecimalString::from(1),
                })
                .unwrap();
        }

        fn options(&self) -> Options {
            Options {
                device: Some(self.phone.fingerprint()),
                class: Some("phone".into()),
                expose_profile: Some("reader".into()),
                ..Options::default()
            }
        }

        fn run(
            &self,
            options: Options,
            input: &str,
            terminal: bool,
        ) -> (Result<(), CliError>, String) {
            let mut output = Vec::new();
            let result = execute(
                options,
                &self.profile,
                &self.store_path,
                terminal,
                &mut Cursor::new(input),
                &mut output,
            );
            (result, String::from_utf8(output).unwrap())
        }

        fn confirm(&self, code: &str) -> (Result<(), CliError>, String) {
            self.run(
                Options {
                    device: Some(self.phone.fingerprint()),
                    confirm_code: Some(code.into()),
                    ..Options::default()
                },
                "",
                false,
            )
        }

        fn assert_empty(&self) {
            assert!(
                load_profile_at_store(&self.profile, Some(self.store_path.clone()))
                    .unwrap()
                    .profile
                    .peers
                    .is_empty()
            );
            assert!(self.store().roster_entry(self.phone).unwrap().is_none());
            assert!(rdv_cli_pairing_ceremony(&self.store_path, self.phone)
                .unwrap()
                .is_none());
            assert!(!self
                .store()
                .rdv_pairing_window_open(&self.phone.to_hex(), unix_now_ms())
                .unwrap());
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            drop(self.store.take());
            fs::remove_dir_all(&self.root).unwrap();
        }
    }

    #[test]
    fn scripted_pairing_verifies_roster_and_preserves_profile_mode() {
        let f = Fixture::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&f.profile, fs::Permissions::from_mode(0o640)).unwrap();
        }
        let (opened, output) = f.run(f.options(), "", false);
        opened.unwrap();
        assert!(
            f.store().roster_entry(f.phone).unwrap().is_none(),
            "registry hints must not grant trust"
        );
        assert_eq!(
            load_profile_at_store(&f.profile, Some(f.store_path.clone()))
                .unwrap()
                .profile
                .peers
                .len(),
            1
        );
        let code = output.lines().next().unwrap();
        assert_eq!(code, verification_code(f.own, f.phone));
        let (confirmed, success) = f.confirm(&code.replace('-', " \t"));
        confirmed.unwrap();
        assert_eq!(success, "Paired Alice’s phone.\n");
        let profile = load_profile_at_store(&f.profile, Some(f.store_path.clone())).unwrap();
        assert_eq!(profile.profile.peers[0].name, "Alice’s phone");
        assert_eq!(profile.profile.peers[0].public_key, f.phone);
        assert_eq!(profile.document["peers"][0]["expose_profile"], "reader");
        assert!(profile.document["peers"][0].get(PENDING).is_none());
        let roster = f.store().roster_entry(f.phone).unwrap().unwrap();
        assert_eq!(roster.provenance, Provenance::Local(LocalTrust::Verified));
        assert_eq!(
            roster.reenrollment_enrollment_id.as_deref(),
            Some("enrollment")
        );
        assert!(rdv_cli_pairing_ceremony(&f.store_path, f.phone)
            .unwrap()
            .is_none());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&f.profile).unwrap().permissions().mode() & 0o777,
                0o640
            );
        }
    }

    #[test]
    fn scripted_pairing_requires_matching_typed_code() {
        let f = Fixture::new();
        let (opened, output) = f.run(f.options(), "", false);
        opened.unwrap();
        let mut changed = output.lines().next().unwrap().as_bytes().to_vec();
        changed[0] = if changed[0] == b'0' { b'1' } else { b'0' };
        let (result, output) = f.confirm(&String::from_utf8(changed).unwrap());
        assert!(result.is_err(), "matching typed code must be required");
        assert_eq!(result.unwrap_err().exit_code, EXIT_UNVERIFIED);
        assert_eq!(output, format!("{MISMATCH}\n"));
        f.assert_empty();
    }

    #[test]
    fn interactive_listing_excludes_peers_self_and_tombstones() {
        let f = Fixture::new();
        f.row(f.own, "SELF", "macos");
        let old = DeviceKeypair::generate().unwrap().public();
        f.row(old, "EXISTING", "macos");
        let dead = DeviceKeypair::generate().unwrap().public();
        f.row(dead, "DEAD", "ios");
        f.tombstone(dead);
        let mut loaded = load_profile_at_store(&f.profile, Some(f.store_path.clone())).unwrap();
        peers_array_mut(&mut loaded.document)
            .unwrap()
            .push(new_peer_value("old", old, None).unwrap());
        write_loaded_profile(&f.profile, &loaded).unwrap();
        let (result, output) = f.run(Options::default(), "", true);
        assert!(result.is_err());
        assert!(output.contains("1. Alice’s phone (ios)"));
        assert!(output.contains(&f.phone.fingerprint()[..8]));
        for hidden in ["SELF", "EXISTING", "DEAD"] {
            assert!(!output.contains(hidden), "listed {hidden}");
        }
    }

    #[test]
    fn interactive_pairing_uses_injected_io_and_grouped_code() {
        let f = Fixture::new();
        let code = verification_code(f.own, f.phone);
        let (result, output) = f.run(
            Options::default(),
            &format!("1\nsim\nreader\n{}\n", code.replace('-', " ")),
            true,
        );
        result.unwrap();
        assert!(output.ends_with("Paired Alice’s phone.\n"));
        assert!(output.contains("Device type (phone, sim, app or computer):"));
        assert_eq!(
            f.store().roster_entry(f.phone).unwrap().unwrap().provenance,
            Provenance::Local(LocalTrust::Verified)
        );
        assert_eq!(
            load_profile_at_store(&f.profile, Some(f.store_path.clone()))
                .unwrap()
                .profile
                .peers
                .len(),
            1
        );
    }

    #[test]
    fn interactive_mismatch_never_writes_profile_or_window() {
        let f = Fixture::new();
        let before = fs::read(&f.profile).unwrap();
        let (result, output) = f.run(Options::default(), "1\nphone\nreader\nwrong\n", true);
        assert_eq!(result.unwrap_err().exit_code, EXIT_UNVERIFIED);
        assert!(output.ends_with(&format!("{MISMATCH}\n")));
        assert_eq!(fs::read(&f.profile).unwrap(), before);
        f.assert_empty();
    }

    #[test]
    fn registry_names_follow_snapshots_and_do_not_survive_withdrawal() {
        let f = Fixture::new();
        f.store()
            .rdv_apply_authoritative_registry_snapshot_with_names(
                &[(f.phone, &[], Some(1), Some("enrollment"), false)],
                2,
                &[(f.phone, "android")],
                &[(f.phone, "New name")],
            )
            .unwrap();
        let devices = rdv_cli_registry_pairing_devices(&f.store_path).unwrap();
        assert_eq!(devices.len(), 1);
        assert_eq!(devices[0].name, "New name");
        assert_eq!(devices[0].platform, "android");
        f.store()
            .rdv_apply_authoritative_registry_snapshot_with_names(&[], 3, &[], &[])
            .unwrap();
        assert!(rdv_cli_registry_pairing_devices(&f.store_path)
            .unwrap()
            .is_empty());
    }

    #[test]
    fn peer_names_are_unique_and_class_is_operator_selected() {
        for class in ["phone", "sim", "app", "computer"] {
            let f = Fixture::new();
            let mut loaded = load_profile_at_store(&f.profile, Some(f.store_path.clone())).unwrap();
            for name in ["Alice’s phone", "Alice’s phone-2"] {
                peers_array_mut(&mut loaded.document).unwrap().push(
                    new_peer_value(name, DeviceKeypair::generate().unwrap().public(), None)
                        .unwrap(),
                );
            }
            write_loaded_profile(&f.profile, &loaded).unwrap();
            let mut options = f.options();
            options.class = Some(class.into());
            f.run(options, "", false).0.unwrap();
            f.confirm(&verification_code(f.own, f.phone)).0.unwrap();
            let loaded = load_profile_at_store(&f.profile, Some(f.store_path.clone())).unwrap();
            assert_eq!(loaded.profile.peers[2].name, "Alice’s phone-3");
            let conn = rusqlite::Connection::open(&f.store_path).unwrap();
            let stored: String = conn
                .query_row(
                    "SELECT device_class FROM roster WHERE peer_pubkey_hex = ?1",
                    [f.phone.to_hex()],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(stored, class);
        }
    }

    #[test]
    fn code_normalization_never_substitutes_characters() {
        let mut output = Vec::new();
        check_code(
            "abcde fGhIj-KLMNO pqrst uvwxy Z0123",
            "ABCDE-FGHIJ-KLMNO-PQRST-UVWXY-Z0123",
            &mut output,
        )
        .unwrap();
        assert!(check_code("O", "0", &mut output).is_err());
        assert!(check_code("I", "1", &mut output).is_err());
        assert!(check_code("ß", "SS", &mut output).is_err());
    }

    #[test]
    fn confirmation_cleans_pending_peer_after_registry_withdrawal() {
        for revoked in [false, true] {
            let f = Fixture::new();
            f.run(f.options(), "", false).0.unwrap();
            if revoked {
                f.tombstone(f.phone);
            }
            f.store().rdv_withdraw_registry_peer(f.phone).unwrap();
            let error = f.confirm(&verification_code(f.own, f.phone)).0.unwrap_err();
            assert!(error.message.contains(if revoked {
                "revoked or tombstoned"
            } else {
                "not in the account registry mirror"
            }));
            f.assert_empty();
        }
    }

    #[test]
    fn pairing_refuses_unknown_fingerprint_and_expose_profile() {
        let f = Fixture::new();
        let mut unknown = f.options();
        unknown.device = Some("not-in-registry".into());
        assert!(f
            .run(unknown, "", false)
            .0
            .unwrap_err()
            .message
            .contains("not in the account registry mirror"));
        let mut unknown = f.options();
        unknown.expose_profile = Some("missing".into());
        assert!(f
            .run(unknown, "", false)
            .0
            .unwrap_err()
            .message
            .contains("unknown expose profile"));
        f.assert_empty();
    }

    #[test]
    fn pairing_refuses_tombstoned_and_revoked_devices() {
        let f = Fixture::new();
        f.tombstone(f.phone);
        assert!(f
            .run(f.options(), "", false)
            .0
            .unwrap_err()
            .message
            .contains("revoked or tombstoned"));
        f.assert_empty();
        let f = Fixture::new();
        let conn = rusqlite::Connection::open(&f.store_path).unwrap();
        conn.execute("INSERT INTO roster (peer_pubkey_hex, provenance, roster_version, device_epoch) VALUES (?1, 'local_revoked', 1, 0)", [f.phone.to_hex()]).unwrap();
        assert!(f
            .run(f.options(), "", false)
            .0
            .unwrap_err()
            .message
            .contains("revoked or tombstoned"));
        assert!(
            load_profile_at_store(&f.profile, Some(f.store_path.clone()))
                .unwrap()
                .profile
                .peers
                .is_empty()
        );
    }

    #[test]
    fn pairing_refuses_existing_fingerprint_and_non_terminal() {
        let f = Fixture::new();
        let error = f.run(Options::default(), "", false).0.unwrap_err();
        assert!(error.message.contains("requires a terminal"));
        assert!(error.message.contains(SCRIPTED));
        f.run(f.options(), "", false).0.unwrap();
        let error = f.run(f.options(), "", false).0.unwrap_err();
        assert!(error.message.contains("already in the profile"));
    }

    #[test]
    fn pairing_refuses_unmigrated_store_without_creating_tables() {
        let f = Fixture::new();
        let path = f.root.join("unmigrated.db");
        let conn = rusqlite::Connection::open(&path).unwrap();
        let error = execute(
            f.options(),
            &f.profile,
            &path,
            false,
            &mut Cursor::new(""),
            &mut Vec::new(),
        )
        .unwrap_err();
        assert!(error.message.contains("start the daemon once"));
        assert_eq!(
            conn.query_row("SELECT count(*) FROM sqlite_master", [], |row| row
                .get::<_, i64>(0))
                .unwrap(),
            0
        );
        f.assert_empty();
    }
}
