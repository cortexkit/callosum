//! Who is trusted after an older copy of the store came back, in the orders of events that
//! matter, as one table.
//!
//! Several things decide this together: the store, the journal of unpairings, the file that names
//! the store used last, and what the account says. Each has its own tests. Here they run against
//! each other on a real store, one row for each order.
use super::*;
use crate::store::{
    introduce_test_support::{code_outcome_in, code_window_in, key, machine},
    pairing::bound,
    trust::trust_store_descriptor,
};
use cortexkit_fed_client::control::account_binding_for_pin;
use fed_core::{
    introduce::{State, Waiting},
    rdv::{AccountSigningKeyPair, AccountSigningKeyPin, RegistryRow},
};
use Account::*;
use Computer::*;
use Step::*;

/// The other computers. This one is never named.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Computer {
    /// The one that somebody takes trust away from.
    Lost,
    /// One that keeps its pairing.
    Kept,
    /// One that may introduce others here without a question.
    Introducer,
}

/// The first account has every computer. The others don't have [`Lost`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Account {
    First,
    Second,
    /// The first account after it was reset: the same name with another signing key.
    FirstAfterReset,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Step {
    /// A person pairs the two. By code if this computer has the account's list, which that needs.
    Pair(Computer),
    /// A person unpairs it on this computer.
    Unpair(Computer),
    /// The introducer introduces it, without anybody asking for that.
    Introduce(Computer),
    /// A person has opened a pairing by code with it, and the answers are still missing.
    PairingStarts(Computer),
    /// Both persons say yes to the pairing that was started, if it still counts.
    PairingAnswered,
    /// The introducer has offered it, and this computer has agreed.
    IntroductionStarts(Computer),
    /// The introducer says that both sides have agreed.
    IntroductionAgreed,

    /// The sign-in is saved, as the join does it at its end. Whether a join gets that far with
    /// what is left of an earlier sign-in is tested with the join itself.
    SignIn(Account),
    /// The account has removed this computer.
    SignOut,
    /// The first account removes it, and this computer hears of it if it's signed in there.
    AccountRemoves(Computer),
    /// It joins the first account anew. This computer hears of it with the next list.
    Rejoins(Computer),
    /// This computer gets the list of its account.
    List,

    /// The store file is copied. The test tries this both ways: the copy is from the run in which
    /// everything after it happens, or Connected Devices starts once more in between.
    TakeCopy,
    /// The same, always in one run with what follows.
    TakeCopyInThisRun,
    /// Only the store file. What lies beside it stays as it is.
    PutBack,
    /// Into an empty store in the same folder, from a backup of the copy.
    Import,
    /// The computer is set up anew: its folder and its vault are empty.
    NewComputer,
    /// The whole folder is copied, with what lies beside the store.
    TakeFolder,
    PutFolderBack,
    DamageJournal,
    MendJournal,

    Start,
    /// A version from before the store's id serves the store for a while.
    PreviousVersionServes,

    /// Who is trusted at this point.
    Trusted(&'static [Computer]),
}

struct Row {
    what: &'static str,
    steps: &'static [Step],
    /// Who is trusted at the end.
    trusted: &'static [Computer],
    /// Whether an introduction waited for a person.
    asked: bool,
}

const fn row(
    what: &'static str,
    steps: &'static [Step],
    trusted: &'static [Computer],
    asked: bool,
) -> Row {
    Row {
        what,
        steps,
        trusted,
        asked,
    }
}

/// Each row begins with a computer that has started once, is in no account and has nobody paired.
#[rustfmt::skip]
const ORDERS: &[Row] = &[
    // The account takes trust away.
    row("the account removed one after the copy",
        &[SignIn(First), List, Pair(Lost), Pair(Kept), TakeCopy, AccountRemoves(Lost),
          PutBack, Start, Trusted(&[]), List],
        &[Kept], false),
    row("the same, and this computer changed its account since",
        &[SignIn(First), List, Pair(Lost), Pair(Kept), TakeCopy, AccountRemoves(Lost),
          SignOut, SignIn(Second), List,
          PutBack, Start, List, Trusted(&[]), SignIn(Second), List],
        &[Kept], false),
    row("the copy is from before the account, and this computer is signed out now",
        &[Pair(Lost), Pair(Kept), TakeCopy, SignIn(First), List, AccountRemoves(Lost), SignOut,
          PutBack, Start, Start],
        &[], false),
    row("the same, but the account never removed anybody",
        &[Pair(Lost), Pair(Kept), TakeCopy, SignIn(First), List, SignOut,
          PutBack, Start],
        &[Lost, Kept], false),
    row("the removed one joined the account again",
        &[SignIn(First), List, Pair(Lost), Pair(Kept), TakeCopy, AccountRemoves(Lost), Rejoins(Lost), List,
          PutBack, Start, Trusted(&[]), List],
        &[Kept], false),
    // Known limit: this news doesn't change the store's id, so a copy from the same run passes
    // for the store in use until the list comes.
    row("it joined again unnoticed, and the copy is from the same run",
        &[SignIn(First), List, Pair(Lost), Pair(Kept), TakeCopyInThisRun, Rejoins(Lost), List,
          Trusted(&[Kept]), PutBack, Start, Trusted(&[Lost, Kept]), List],
        &[Kept], false),
    row("it joined again unnoticed, and the copy is from an earlier run",
        &[SignIn(First), List, Pair(Lost), Pair(Kept), TakeCopyInThisRun, Start, Rejoins(Lost), List,
          Trusted(&[Kept]), PutBack, Start, Trusted(&[]), List],
        &[Kept], false),

    // A person takes trust away.
    row("a person unpaired one after the copy",
        &[SignIn(First), List, Pair(Introducer), Pair(Lost), Pair(Kept), TakeCopy, Unpair(Lost),
          PutBack, Start, Trusted(&[]), List, Introduce(Lost)],
        &[Kept, Introducer], true),
    row("the copy is from before the pairing that the person ended",
        &[SignIn(First), List, Pair(Introducer), TakeCopy, Pair(Lost), Unpair(Lost),
          PutBack, Start, List, Introduce(Lost)],
        &[Introducer], true),
    row("the person pairs it again, for the first time since the copy came back",
        &[SignIn(First), List, Pair(Kept), TakeCopy, Pair(Lost), Unpair(Lost),
          PutBack, Start, List, Pair(Lost)],
        &[Lost, Kept], false),
    row("the journal of unpairings can't be read",
        &[SignIn(First), List, Pair(Lost), Pair(Kept), TakeCopy, Unpair(Lost), DamageJournal,
          PutBack, Start, List, Start, List, Trusted(&[]), MendJournal, Start, List],
        &[Kept], false),
    row("the same without an account",
        &[Pair(Lost), Pair(Kept), TakeCopy, Unpair(Lost), DamageJournal,
          PutBack, Start, Start, Trusted(&[]), MendJournal, Start],
        &[Kept], false),
    row("the copy is from before the account, which removed nobody, and this computer is signed out now",
        &[Pair(Lost), Pair(Kept), TakeCopy, SignIn(First), List, Unpair(Lost), SignOut,
          PutBack, Start],
        &[Kept], false),
    row("the journal can't be read, and the introducer is paired again",
        &[SignIn(First), List, Pair(Introducer), Pair(Lost), TakeCopy, Unpair(Lost), DamageJournal,
          PutBack, Start, Trusted(&[]), Pair(Introducer), Introduce(Lost)],
        &[Introducer], true),
    row("a person paired it again while the journal couldn't be read",
        &[SignIn(First), List, Pair(Lost), Unpair(Lost), DamageJournal, Pair(Lost),
          MendJournal, Start],
        &[Lost], false),
    // Known limit: the journal and the file that names the store are as old as the store.
    row("the whole folder is put back",
        &[SignIn(First), List, Pair(Lost), Pair(Kept), TakeFolder, Unpair(Lost),
          PutFolderBack, Start, Trusted(&[Lost, Kept]), List],
        &[Lost, Kept], false),
    row("a pairing by code and an introduction were under way at the copy",
        &[SignIn(First), List, Pair(Introducer), PairingStarts(Kept), IntroductionStarts(Lost),
          TakeCopyInThisRun, Start, AccountRemoves(Lost),
          PutBack, Start, PairingAnswered, IntroductionAgreed, Trusted(&[]),
          List, PairingAnswered, IntroductionAgreed],
        &[Introducer], false),

    // The store and the vault don't have the same sign-in.
    row("the store knows an account that this computer isn't signed in to any more",
        &[SignIn(First), List, Pair(Lost), Pair(Kept), TakeCopyInThisRun, Start, SignOut,
          PutBack, Start, Start, List, Trusted(&[]), SignIn(First), List],
        &[Lost, Kept], false),
    row("the vault has the sign-in of another account, and the person stays there",
        &[SignIn(First), List, Pair(Lost), Pair(Kept), TakeCopyInThisRun, Start, SignOut, SignIn(Second),
          PutBack, Start, List, Trusted(&[]), SignIn(Second), List],
        &[Kept], false),
    row("the vault has the sign-in of another account, and the person goes back to the first",
        &[SignIn(First), List, Pair(Lost), Pair(Kept), TakeCopyInThisRun, Start, SignOut, SignIn(Second),
          PutBack, Start, List, Trusted(&[]), SignIn(First), List],
        &[Lost, Kept], false),
    row("the account was reset since the copy",
        &[SignIn(First), List, Pair(Lost), Pair(Kept), TakeCopyInThisRun, Start, SignOut, SignIn(FirstAfterReset),
          PutBack, Start, List, Trusted(&[]), SignIn(FirstAfterReset), List],
        &[Kept], false),

    // Nobody replaced the store.
    row("a version from before the store's id served it meanwhile",
        &[SignIn(First), List, Pair(Lost), Pair(Kept), PreviousVersionServes, Start],
        &[Lost, Kept], false),
    row("an undone update put the older store back, and then came the update",
        &[SignIn(First), List, Pair(Lost), Pair(Kept), TakeCopy, AccountRemoves(Lost),
          PutBack, PreviousVersionServes, Start, Trusted(&[]), List],
        &[Kept], false),

    // A trust import.
    row("the backup names an account, and the computer is new",
        &[SignIn(First), List, Pair(Lost), Pair(Kept), TakeCopy, AccountRemoves(Lost),
          NewComputer, Import, Start, Start, List, Trusted(&[]), SignIn(First), List],
        &[Kept], false),
    row("a person paired one again after an import",
        &[Pair(Lost), Pair(Kept), TakeCopy, SignIn(First), List,
          Import, Start, Trusted(&[]), Pair(Kept), Start],
        &[Kept], false),
    row("the backup is from before the account, and this computer is signed out now",
        &[Pair(Lost), Pair(Kept), TakeCopy, SignIn(First), List, AccountRemoves(Lost), SignOut,
          Import, Start, Start],
        &[], false),
    row("the same, but the account never removed anybody",
        &[Pair(Lost), Pair(Kept), TakeCopy, SignIn(First), List, SignOut,
          Import, Start],
        &[Lost, Kept], false),
];

#[test]
fn an_older_store_brings_back_no_trust_that_was_taken_away() {
    for row in ORDERS {
        let has = |wanted: fn(&Step) -> bool| row.steps.iter().any(wanted);
        // The account can send the removal itself, or a list without the computer.
        let news: &[Hears] = if has(|step| matches!(step, AccountRemoves(_))) {
            &[Hears::OfTheRemoval, Hears::ByTheNextList]
        } else {
            &[Hears::OfTheRemoval]
        };
        let starts: &[bool] = if has(|step| *step == TakeCopy) {
            &[false, true]
        } else {
            &[false]
        };
        for (hears, start_after_copy) in news
            .iter()
            .flat_map(|hears| starts.iter().map(move |start| (*hears, *start)))
        {
            let way = format!(
                "{}; hears {hears:?}, a start after the copy: {start_after_copy}",
                row.what
            );
            let mut world = World::new(hears);
            for (at, step) in row.steps.iter().enumerate() {
                world.take(*step, &format!("{way}; step {at}: {step:?}"));
                if *step == TakeCopy && start_after_copy {
                    world.start();
                }
            }
            assert_eq!(world.trusted(), row.trusted, "{way}");
            assert_eq!(world.asked, row.asked, "{way}");
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum Hears {
    OfTheRemoval,
    ByTheNextList,
}

/// What the account's list says about a computer.
#[derive(Clone)]
struct Member {
    enrollment: &'static str,
    generation: u64,
    rejoined: bool,
}

/// One computer with its folder, and what lies outside of it: the vault and the accounts.
struct World {
    /// `None` while Connected Devices is stopped. Above the folder, so that the store is closed
    /// before its folder is deleted.
    running: Option<FedStore>,
    folder: TestDir,
    /// The sign-in in the vault. Nobody puts that back together with the store.
    vault: Option<Account>,
    members: BTreeMap<Account, BTreeMap<Computer, Member>>,
    hears: Hears,
    lists: u64,
    introductions: u8,
    asked: bool,
    /// What the other side of an attempt that was started still has.
    pairing: Option<(Computer, CpairWindow)>,
    introduction: Option<ReceivedId>,
    /// Every id that a pairing had. The vault keeps what a person allowed for one, so no later
    /// pairing may have it again.
    pairing_ids: std::collections::BTreeSet<String>,
}

const UNREADABLE_LINE: &str = "no entry";

/// The files that say what happened to the store, and that an older store doesn't replace.
const BESIDE_THE_STORE: [&str; 2] = [ROSTER_RETIREMENTS_JOURNAL, STORE_INSTANCE_FILE];

impl Computer {
    fn byte(self) -> u8 {
        match self {
            Lost => 0x0a,
            Kept => 0x0c,
            Introducer => 0x0e,
        }
    }

    fn key(self) -> PublicKey {
        key(self.byte())
    }

    fn machine(self) -> MachineId {
        machine(self.byte())
    }
}

impl Account {
    fn name(self) -> &'static str {
        match self {
            First | FirstAfterReset => "first",
            Second => "second",
        }
    }

    fn pin(self) -> AccountSigningKeyPin {
        AccountSigningKeyPair::from_seed(self.name(), [self as u8 + 1; 32]).pin()
    }

    fn binding(self) -> String {
        account_binding_for_pin(self.name(), &self.pin())
    }
}

impl World {
    fn new(hears: Hears) -> Self {
        let member = |enrollment| Member {
            enrollment,
            generation: 1,
            rejoined: false,
        };
        let members = BTreeMap::from([
            (
                First,
                [Lost, Kept, Introducer]
                    .map(|computer| (computer, member("in-the-first")))
                    .into(),
            ),
            (
                Second,
                [Kept, Introducer]
                    .map(|computer| (computer, member("in-the-second")))
                    .into(),
            ),
            (
                FirstAfterReset,
                [Kept, Introducer]
                    .map(|computer| (computer, member("after-the-reset")))
                    .into(),
            ),
        ]);
        let mut world = Self {
            running: None,
            folder: TestDir::new("restore-orders"),
            vault: None,
            members,
            hears,
            lists: 0,
            introductions: 0,
            asked: false,
            pairing: None,
            introduction: None,
            pairing_ids: Default::default(),
        };
        world.start();
        world
    }

    fn own() -> PublicKey {
        key(0x0f)
    }

    fn store(&self) -> &FedStore {
        self.running.as_ref().expect("Connected Devices is running")
    }

    fn store_path(&self) -> std::path::PathBuf {
        self.folder.path.join("store.db")
    }

    fn copy_path(&self) -> std::path::PathBuf {
        self.folder.path.join("copy").join("store.db")
    }

    fn journal_path(&self) -> std::path::PathBuf {
        self.folder.path.join(ROSTER_RETIREMENTS_JOURNAL)
    }

    /// Whom this computer would let in now.
    fn trusted(&self) -> Vec<Computer> {
        let held = self.store().trust_restore_unconfirmed_keys().unwrap();
        [Lost, Kept, Introducer]
            .into_iter()
            .filter(|computer| {
                let entry = self.store().roster_entry(computer.key()).unwrap();
                entry.is_some_and(|entry| entry.effective_verified())
                    && !self.store().rdv_is_tombstoned(computer.key()).unwrap()
                    && !held.contains(&computer.key())
            })
            .collect()
    }

    fn take(&mut self, step: Step, place: &str) {
        match step {
            Pair(computer) => self.pair(computer, place),
            Unpair(computer) => assert_eq!(
                rdv_cli_unpair_device(&self.store_path(), computer.key()).unwrap(),
                RosterRetirementOutcome::Retired,
                "{place}"
            ),
            Introduce(computer) => self.introduce(computer, place),
            PairingStarts(computer) => {
                let window = code_window_in(self.store(), Self::own(), computer.key());
                self.pairing = Some((computer, window));
            }
            PairingAnswered => {
                let (computer, window) = self.pairing.as_ref().expect("a pairing was started");
                // Whether it still counts shows in who is trusted.
                code_outcome_in(
                    self.store(),
                    Self::own(),
                    window,
                    &computer.machine(),
                    PairingAllows::default(),
                );
            }
            IntroductionStarts(computer) => {
                let (at, state) = self.offer(computer);
                assert_eq!(state, State::Accepted, "{place}");
                self.introduction = Some(at);
            }
            IntroductionAgreed => {
                let at = self.introduction.expect("an introduction was started");
                self.store()
                    .introduction_commit(Self::own(), at, now_unix_ms())
                    .unwrap();
            }
            SignIn(account) => self.sign_in(account),
            SignOut => {
                let account = self.vault.take().expect("signed in");
                self.store()
                    .record_removed_computer(account.name(), now_unix_ms())
                    .unwrap();
                self.select_sign_in();
            }
            AccountRemoves(computer) => self.account_removes(computer, place),
            Rejoins(computer) => {
                let anew = Member {
                    enrollment: "in-the-first-again",
                    generation: 5,
                    rejoined: true,
                };
                self.members.get_mut(&First).unwrap().insert(computer, anew);
            }
            List => self.list(),
            TakeCopy | TakeCopyInThisRun => {
                let copy = self.copy_path();
                fs::create_dir(copy.parent().unwrap()).unwrap();
                rusqlite::Connection::open(self.store_path())
                    .unwrap()
                    .execute("VACUUM INTO ?1", [copy.to_string_lossy().into_owned()])
                    .unwrap();
            }
            PutBack => {
                self.stop_and_remove_store();
                fs::copy(self.copy_path(), self.store_path()).unwrap();
            }
            NewComputer => {
                self.stop_and_remove_store();
                self.vault = None;
                for name in BESIDE_THE_STORE {
                    let _ = fs::remove_file(self.folder.path.join(name));
                }
            }
            TakeFolder => {
                self.take(TakeCopyInThisRun, place);
                for name in BESIDE_THE_STORE {
                    let from = self.folder.path.join(name);
                    if from.exists() {
                        fs::copy(from, self.copy_path().with_file_name(name)).unwrap();
                    }
                }
            }
            PutFolderBack => {
                self.take(PutBack, place);
                for name in BESIDE_THE_STORE {
                    let (from, to) = (
                        self.copy_path().with_file_name(name),
                        self.folder.path.join(name),
                    );
                    let _ = fs::remove_file(&to);
                    if from.exists() {
                        fs::copy(from, to).unwrap();
                    }
                }
            }
            Import => {
                let backup = export_trust_document(&self.copy_path()).unwrap();
                self.stop_and_remove_store();
                import_trust_document(&backup.bytes, &self.folder.path, None).unwrap();
            }
            DamageJournal => {
                let mut lines = fs::read_to_string(self.journal_path()).unwrap();
                lines.push_str(UNREADABLE_LINE);
                lines.push('\n');
                fs::write(self.journal_path(), lines).unwrap();
            }
            MendJournal => {
                let lines = fs::read_to_string(self.journal_path()).unwrap();
                let mended: String = lines
                    .split_inclusive('\n')
                    .filter(|line| line.trim_end() != UNREADABLE_LINE)
                    .collect();
                assert_ne!(mended, lines, "{place}");
                fs::write(self.journal_path(), mended).unwrap();
            }
            Start => self.start(),
            PreviousVersionServes => {
                self.running = None;
                // All that such a start changes of what is compared later.
                rusqlite::Connection::open(self.store_path())
                    .unwrap()
                    .execute(
                        "UPDATE fed_identity SET ledger_epoch = 'of-the-previous-version'",
                        [],
                    )
                    .unwrap();
            }
            Trusted(expected) => assert_eq!(self.trusted(), expected, "{place}"),
        }
    }

    fn stop_and_remove_store(&mut self) {
        self.running = None;
        for name in ["store.db", "store.db-wal", "store.db-shm"] {
            let _ = fs::remove_file(self.folder.path.join(name));
        }
    }

    /// The start of Connected Devices up to the moment when others can connect.
    fn start(&mut self) {
        self.running = None;
        let descriptor = trust_store_descriptor(&self.store_path());
        self.running = Some(FedStore::open_for_serving(&descriptor).unwrap());
        self.select_sign_in();
        self.store().recover_pairing_windows(now_unix_ms()).unwrap();
        let presence = if self.online().is_some() {
            AccountPresence::SignedIn
        } else if self.vault.is_some() || self.stored("account_id").is_some() {
            // The store and the vault don't make a sign-in together.
            AccountPresence::Unknown
        } else {
            AccountPresence::NotSignedIn
        };
        self.store()
            .trust_restore_release_when_not_signed_in(presence)
            .unwrap();
    }

    fn stored(&self, field: &str) -> Option<serde_json::Value> {
        self.store().enrollment_field(field).unwrap()
    }

    /// The account whose messages arrive: the vault's sign-in, if it fits the store.
    fn online(&self) -> Option<Account> {
        self.vault.filter(|account| {
            self.stored("account_id") == Some(account.name().into())
                && self.stored("account_signing_key") == Some(serde_json::json!(account.pin()))
        })
    }

    fn sign_in(&mut self, account: Account) {
        self.vault = Some(account);
        self.store()
            .set_sign_in_fields(&[
                ("account_signing_key", serde_json::json!(account.pin())),
                ("account_id", serde_json::json!(account.name())),
            ])
            .unwrap();
        self.select_sign_in();
    }

    fn select_sign_in(&self) {
        self.store()
            .qr_select_vault_credential(self.online().is_some(), now_unix_ms())
            .unwrap();
    }

    fn account_removes(&mut self, computer: Computer, place: &str) {
        let member = self
            .members
            .get_mut(&First)
            .unwrap()
            .remove(&computer)
            .unwrap();
        if self.online() != Some(First) {
            return;
        }
        match self.hears {
            Hears::OfTheRemoval => {
                let removal = LocalTombstoneRecord {
                    x25519_pubkey_hex: computer.key().to_hex(),
                    enrollment_id: member.enrollment.into(),
                    generation: DecimalString::from(1),
                    supersession_generation: Some(DecimalString::from(member.generation)),
                    issued_at_ms: DecimalString::from(1),
                };
                let stored = self
                    .store()
                    .rdv_append_tombstone_bound(&removal, Some(&First.binding()));
                assert!(matches!(stored, Ok(TombstoneAppend::Stored)), "{place}");
            }
            Hears::ByTheNextList => self.list(),
        }
        assert!(!self.trusted().contains(&computer), "{place}");
    }

    /// What the runtime does with the account's list, in its order.
    fn list(&mut self) {
        let Some(account) = self.online() else {
            return;
        };
        self.lists += 1;
        let binding = account.binding();
        let members = &self.members[&account];
        let listed: Vec<_> = members.keys().map(|computer| computer.key()).collect();
        let store = self.store();
        for (computer, member) in members {
            let required = store
                .rdv_reenrollment_reset_requirement_bound(
                    computer.key(),
                    member.generation,
                    member.enrollment,
                    member.rejoined,
                    Some(&binding),
                )
                .unwrap();
            if matches!(required, RdvReenrollmentResetRequirement::Required) {
                let mut waiting = RosterEntry::local(LocalTrust::Pending, 0);
                waiting.reenrollment_enrollment_id = Some(member.enrollment.into());
                store.roster_commit(computer.key(), waiting).unwrap();
            }
        }
        store
            .trust_restore_release_listed(Some(&binding), &listed)
            .unwrap();
        let rows: Vec<_> = members
            .iter()
            .map(|(computer, member)| {
                (
                    computer.key(),
                    &[][..],
                    Some(member.generation),
                    Some(member.enrollment),
                    member.rejoined,
                )
            })
            .collect();
        let platforms: Vec<_> = listed.iter().map(|key| (*key, "linux")).collect();
        let names: Vec<_> = listed.iter().map(|key| (*key, "A computer")).collect();
        let verified = members
            .iter()
            .map(|(computer, member)| {
                let row = RegistryRow {
                    x25519_pubkey_hex: computer.key().to_hex(),
                    ed25519_pubkey_hex: "22".repeat(32),
                    name: "A computer".into(),
                    platform: "linux".into(),
                    capabilities: vec![fed_core::rdv::FED_SERVE_CAPABILITY.into()],
                    candidates: Vec::new(),
                    last_seen_ms: DecimalString::from(1),
                    online: true,
                    reenrolled_after_tombstone: member.rejoined,
                    enrollment_id: member.enrollment.into(),
                    supersession_generation: Some(DecimalString::from(member.generation)),
                };
                (computer.key(), row)
            })
            .collect();
        store
            .rdv_apply_authoritative_registry_snapshot_retaining(
                &rows,
                self.lists,
                &platforms,
                &names,
                Some(&binding),
                &[],
                Some(Self::own()),
                None,
                Some(&verified),
                &Default::default(),
            )
            .unwrap();
    }

    fn pair(&mut self, computer: Computer, place: &str) {
        let (store, peer) = (self.store(), computer.key());
        let has_list = store.store.with_conn(bound).unwrap();
        let retired = fs::read_to_string(self.journal_path())
            .unwrap_or_default()
            .lines()
            .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
            .filter(|line| line["peer_pubkey_hex"] == peer.to_hex())
            .filter_map(|line| line["roster_version_retired"].as_u64())
            .max();
        if has_list {
            let window = code_window_in(store, Self::own(), peer);
            let allows = PairingAllows {
                remote_pairing: false,
                introductions: computer == Introducer,
            };
            let outcome = code_outcome_in(store, Self::own(), &window, &computer.machine(), allows);
            assert!(
                matches!(
                    outcome,
                    CpairGrantOutcome::Granted | CpairGrantOutcome::GrantedJournalRepairFailed(_)
                ),
                "{place}: {outcome:?}"
            );
        } else {
            // Earlier versions paired without an account, and such pairings are still around.
            let version = store
                .roster_entry(peer)
                .unwrap()
                .map_or(0, |entry| entry.roster_version);
            let enrollment = store
                .rdv_supersession_for(peer)
                .unwrap()
                .map(|known| known.reenrollment_enrollment_id);
            assert!(
                roster_cli_compare_and_grant(
                    &self.store_path(),
                    &peer.to_hex(),
                    enrollment.as_deref(),
                    version,
                )
                .unwrap(),
                "{place}"
            );
        }
        // The runtime takes a lower version of a row for an older one.
        let version = store.roster_entry(peer).unwrap().unwrap().roster_version;
        if let Some(retired) = retired {
            assert!(version > retired, "{place}: {version} after {retired}");
        }
        let id = store
            .store
            .with_conn(|conn| cpair::current_pairing_id(conn, &peer.to_hex()))
            .unwrap()
            .unwrap();
        assert!(self.trusted().contains(&computer), "{place}");
        assert!(self.pairing_ids.insert(id), "{place}: an id came back");
    }

    /// The introducer offers a computer, and this one decides.
    fn offer(&mut self, computer: Computer) -> (ReceivedId, State) {
        self.introductions += 1;
        let store = self.store();
        let at = ReceivedId {
            introducer: Introducer.key(),
            generation: store
                .remote_pair_computer_generation(Introducer.key())
                .unwrap()
                .unwrap(),
            id: [self.introductions; 16],
        };
        let state = store
            .introduction_open(
                Self::own(),
                at,
                computer.key(),
                &computer.machine(),
                false,
                now_unix_ms(),
            )
            .unwrap();
        (at, state)
    }

    fn introduce(&mut self, computer: Computer, place: &str) {
        let (at, state) = self.offer(computer);
        match state {
            State::Accepted => {
                self.store()
                    .introduction_commit(Self::own(), at, now_unix_ms())
                    .unwrap();
            }
            State::Waiting(Waiting::Person) => self.asked = true,
            other => panic!("{place}: {other:?}"),
        }
    }
}
