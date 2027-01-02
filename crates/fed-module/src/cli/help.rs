use std::ffi::OsString;
use std::io::Write;

use cortexkit_cli_output::Report;

use super::{output_error, CliError};

pub(super) struct Help {
    path: &'static str,
    body: &'static str,
}

impl Help {
    pub(super) fn command(&self) -> String {
        if self.path.is_empty() {
            "ck callosum".to_owned()
        } else {
            format!("ck callosum {}", self.path)
        }
    }

    pub(super) fn supports_json(&self) -> bool {
        matches!(
            self.path,
            "devices list"
                | "hub show"
                | "hub set"
                | "hub clear"
                | "login"
                | "withdraw"
                | "join material"
                | "join proofs"
                | "join adopt"
                | "join enroll"
                | "join status"
                | "join copy"
                | "join cancel"
                | "join accept-new-key"
                | "join new-start"
                | "join new-code"
                | "join new-message"
                | "join new-approval"
                | "join new-accept"
                | "join new-stop"
                | "join leave"
                | "rename"
                | "peer access"
                | "unpair"
        )
    }

    pub(super) fn print(&self, writer: impl Write) -> Result<(), CliError> {
        let mut output = Report::new(writer);
        writeln!(output, "usage: {}{}", self.command(), self.body).map_err(output_error)?;
        writeln!(output, "\n  --help, -h              Show this help.").map_err(output_error)?;
        if self.supports_json() {
            let description = match self.path {
                "hub set" | "hub clear" | "peer access" => "Print the reply as JSON.",
                "devices list" => "Print JSON instead of the text listing.",
                "unpair" => "Print JSON instead of text (does not skip confirmation).",
                _ => "Print JSON (already the default).",
            };
            writeln!(output, "  --json                  {description}").map_err(output_error)?;
        }
        output.flush().map_err(output_error)
    }

    pub(super) fn hint(&self, mut error: CliError) -> CliError {
        use std::fmt::Write as _;
        if error.kind == super::CliErrorKind::Usage {
            let _ = write!(
                error.message,
                "\nRun '{} --help' for usage.",
                self.command()
            );
        }
        error
    }
}

pub(super) fn for_args(args: &[OsString]) -> Help {
    let word = |i: usize| args.get(i).and_then(|arg| arg.to_str()).unwrap_or("");
    let command = word(0);
    let first = word(1);
    // Only `devices ack` accepts a leading option before its action. Skip
    // store paths so a path named `ack` does not select the acknowledgment page.
    let action = if command == "devices" && first == "--store" {
        let mut i = 1;
        while word(i) == "--store" {
            i += 2;
        }
        if word(i) == "ack" {
            "ack"
        } else {
            ""
        }
    } else {
        first
    };

    let (path, body) = match (command, action) {
        ("add-peer", _) => ("add-peer", " --name <name> --pubkey <hex> [--address <host:port>] [--store <store-path>]

  --name <name>           Name to display for the new device.
  --pubkey <hex>          The device's public key in hexadecimal.
  --address <host:port>   Address to use when connecting to the device.
  --store <store-path>    Use this store instead of the default."),
        ("audit", "acknowledge-break") => ("audit acknowledge-break", " [--store <store-path>]

Acknowledge preserved audit chain breaks and clear the health warning. Audit
records and evidence files are kept.

  --store <store-path>    Use this store instead of the default."),
        ("audit", _) => ("audit", " [--store <store-path>]

Show the latest 100 audit records.

  acknowledge-break      Clear the warning about preserved audit chain breaks.
  --store <store-path>    Use this store instead of the default."),
        ("fingerprint", _) => ("fingerprint", " [--store <store-path>]

Show this computer's public key fingerprint.

  --store <store-path>    Use this store instead of the default."),
        ("enroll", _) => ("enroll", " [--account-file <file>] [--resume] [options]

Enroll this computer. Connected Devices must be running. Use --account-file to start a new enrollment.

  --account-file <file>          Read the account token from an owner-only file.
  --resume                       Continue an enrollment that is already pending.
  --signin-context-file <file>   Read the sign-in context from an owner-only file.
  --control-url <https-base>     Use this enrollment service URL.
  --device-name <name>           Set the name shown to other devices.
  --platform <platform>          Set the platform shown to other devices.
  --dev-operator-secret <value>  Supply a development enrollment secret, or use @file to read it.
  --fake-verifier                Use a test verifier for enrollment."),
        ("login", _) => ("login", " (--token <token> | --token-file <file>) --account-key-id <key-label> --account-key-pubkey <hex>

Import or repair an existing device token. Connected Devices must be running.
Take the account key only from a computer of yours that is signed in, never from a message or a
website.

  --token <token>                  Supply the device token directly.
  --token-file <file>              Read the device token from an owner-only file.
  --account-key-id <key-label>     Use this label for the account signing key.
  --account-key-pubkey <hex>       Use this account signing public key in hexadecimal."),
        ("withdraw", _) => ("withdraw", "\n\nWithdraw this computer's pending enrollment. Connected Devices must be running."),
        ("computer-add", "open") => ("computer-add open", "\n\nRead {\"code\": \"…\"} on standard input and prepare the approval question. Never put the code on the command line."),
        ("computer-add", "confirm") => ("computer-add confirm", "\n\nRead the reviewed request, network and computer fingerprints on standard input and ask once to approve adding it."),
        ("computer-add", "decline") => ("computer-add decline", "\n\nRead {\"request\": \"…\"} on standard input and decline an open question."),
        ("computer-add", "read") => ("computer-add read", "\n\nRead {} on standard input and print the additions this computer knows about."),
        ("computer-add", "take-back") => ("computer-add take-back", "\n\nRead {\"request\": \"…\"} on standard input and take back the approval before the other computer joins."),
        ("computer-add", _) => ("computer-add", " <open|confirm|decline|read|take-back>\n\nAdd a computer from this one. Commands take JSON on standard input and print JSON on standard output. Exit 3 means refused; 4 means unavailable."),
        ("join", "material") => ("join material", "\n\nRead {\"machine_key_id\"} as JSON on standard input, then stage and print this computer's\npublic keys, platform, sealing key and capabilities for ck account, before it opens the\nsign-in page. Prints one JSON object."),
        ("join", "proofs") => ("join proofs", "\n\nRead a computer join challenge as JSON on standard input and print this computer's two\npossession proofs. Signs only over this computer's own keys and staged material, and only\nbeside the account machine key the material was staged for."),
        ("join", "adopt") => ("join adopt", "\n\nRead a registered computer join as JSON on standard input and save this computer's half\nas its pending enrollment. Accepts only a join its proofs were made for."),
        ("join", "enroll") => ("join enroll", "\n\nRead {\"account_token\", \"signin_context\"} as JSON on standard input and enroll only\nConnected Devices, on a computer whose account key works already. Both values are secret\nand appear nowhere else. Prints {\"state\": \"active\"}, or {\"state\": \"pending\"} with the\n12-digit code to compare. join status goes on from there, and join cancel stops it."),
        ("join", "status") => ("join status", " [--with-waiting-date | --with-new]

Check this computer's join once, collecting its credential if the join is approved.
Prints {\"state\": \"none\" | \"pending\" | \"active\"}; a join that ended exits 3.

  --with-waiting-date     Include the last known activate_after_ms (Unix milliseconds as
                          a decimal string) if pending and the local service supports it.
  --with-new             Include the confirmation and connection status for adding by code."),
        ("join", "copy") => ("join copy", "\n\nPrint the optional device-copy header for ck account as a JSON object. Reads no standard input."),
        ("join", "cancel") => ("join cancel", " [--enrollment <id>]

Stop this computer's join. Before it is saved, forget it and discard its staged key;
after, withdraw it from the cloud. Prints {\"cancelled\": true | false}, with a \"note\" if
the join ended only here because nothing could tell how it stands in the cloud.

  --enrollment <id>       Stop only the join saved under this id. If another request waits,
                          nothing changes and the command exits 3."),
        ("join", "accept-new-key") => ("join accept-new-key", "\n\nAccept another signing key of your account. An account's key never changes by itself, so\nrun this only if CortexKit support tells you to. Asks you to verify it's you, then\nfinishes this computer's saved join. Works only while this computer\nis signed out. Prints what join status prints."),
        ("join", "new-start") => ("join new-start", "\n\nRead the request and this computer's information as JSON from standard input. Ask for\nconfirmation when required, then print the first message and the public join material."),
        ("join", "new-code") => ("join new-code", "\n\nRead the request and the four-digit finder as JSON from standard input. Print the\none-use code and its expiry. Keep this reply private."),
        ("join", "new-message") => ("join new-message", "\n\nRead the request and the first answer as JSON from standard input. Use up the code\nand print the reply if the answer is valid."),
        ("join", "new-approval") => ("join new-approval", "\n\nRead the request and the decision as JSON from standard input. Save the approval\nbefore printing its receipt."),
        ("join", "new-accept") => ("join new-accept", "\n\nRead the request as JSON from standard input and accept its saved approval on this\ncomputer. This does not shorten a waiting period."),
        ("join", "new-stop") => ("join new-stop", "\n\nRead the request as JSON from standard input and stop its code. Set ended to true only\nwhen the account service says that the request has ended."),
        ("join", "leave") => ("join leave", "\n\nRead {} as JSON from standard input. Verify it's you, then take this computer out of\nits account and end its pairings with the account's devices. If it's still waiting\nto join, stop its approval instead. Prints {\"left\": \"<account id>\"}.\nIf it exits 4, run the same command again to continue."),
        ("join", _) => ("join", " <command>

Give ck account this computer's half when it adds this computer to an account in one step.
JSON in on standard input (material, proofs, adopt, enroll) and out on standard output. Exit
status 3 means refused; 4 means unavailable, so try again.

Commands:
  material      Stage and print this computer's join material.
  proofs        Prove this computer's keys for a join challenge.
  adopt         Save this computer's half of a registered join.
  enroll        Join only Connected Devices, if the account key works already.
  status        Check the join and collect its credential once approved.
  copy          Print the optional device-copy header for ck account.
  cancel        Stop the join and discard its staged key.
  accept-new-key
                 Accept another signing key of your account. Only if support tells you to.
  new-start      Start adding this computer by code.
  new-code       Read the one-use code to show on this computer.
  new-message    Take the first answer to the code.
  new-approval   Save the decision to add this computer.
  new-accept     Accept the decision here and let the devices connect when ready.
  new-stop       End this computer's code.
  leave          Take this computer out of its account or stop its pending approval."),
        ("pair", _) => ("pair", " --qr --class <phone|sim|app> [--group <group>]
       ck callosum pair --qr --attest <fingerprint>
       ck callosum pair --computer <name-or-fingerprint> [--allow | --no-allow]

Enter the four words that the phone shows, then approve the pairing on this computer.

  --qr                        Start a QR pairing or verification session.
  --class <phone|sim|app>      Choose a phone, simulator, or app.
  --group <group>              Also allow what this permission group lists. Without it,
                               the device can use what modules offer to such devices.
  --attest <fingerprint>       Verify the release build on an already paired phone.
  --computer <name-or-fingerprint>  Pair with another computer by name or fingerprint.
                               Run it on both. This command first asks whether the other
                               computer may also add your phones, Alfonso and your other
                               computers to this computer. Then both show a code. The new
                               computer is then also paired with this one's other
                               computers, without a code; see ck callosum introduce --help.
  --allow                      With --computer: answer that question with yes. The
                               first Alfonso that the other computer adds within ten
                               minutes can then also use the sign-ins and keys here.
  --no-allow                   With --computer: answer that question with no."),
        ("introduce", _) => ("introduce", " <computer> <computer>

Pair two computers with each other that are both paired with this one, without codes.
This computer vouches for each of them, and each checks that the other one is on your
account. Verify it's you when this computer asks. A computer that hasn't allowed this
one to add computers asks first, on its own screen or on your phone. A computer that
is switched off is paired when it connects again, within 30 days.

  <computer>              Name or full fingerprint of a paired computer."),
        ("share", _) => ("share", " <fingerprint> <module>/<share> on|off

Turn access to a named share on or off for a paired device.
A unique paired device name can be used instead of the fingerprint."),
        ("unpair", _) => ("unpair", " <device> [--yes] [--json]

Unpair a paired computer, phone, simulator or desktop app from this computer.
The device stays in your account, but this computer and the device no longer
trust each other from this side. On a computer, unpair this computer there too
or pair them again. Unpairing only takes access away, so it does not ask you to
verify it's you.

Phones, desktop apps and computers that a computer added here stay paired when you
unpair the computer. The command names them, so that you can unpair them too. A computer
that you unpair doesn't come back through another computer without asking you.

  <device>                Name or 32-character fingerprint of a paired device.
  --yes                   Skip the 'Type yes to unpair:' question. Required when
                          standard input is not a terminal.
  --json                  Print {\"fingerprint\",\"name\",\"added_devices\"} as JSON
                          instead of text; still asks for 'yes' unless --yes is
                          also given."),
        ("peer", "set-profile") => ("peer set-profile", " --peer <name> --profile <name>

Widening a paired device's access requires approval on this computer.

  --peer <name>           Choose the paired device.
  --profile <name>        Choose which tools and operations it can access."),
        ("peer", "access") => ("peer access", " <device> [--json]

Show what one paired device can use on this computer. Select the device by
name, public key or fingerprint.

  <device>                Show access for this paired device."),
        ("peer", _) => ("peer", " <command>\n\n  access        Show what one paired device can use.\n  set-profile   Change a paired device's access profile."),
        ("expose", "show") => ("expose show", " [--store <store-path>]

Show which tools and operations paired devices can access, and which
operations permission groups allow from the share sheet.

  --store <store-path>    Use this store instead of the default."),
        ("expose", "add" | "remove") => (
            if action == "add" { "expose add" } else { "expose remove" },
            " --profile <name> --module <module> (--tool <tool> | --operation <operation> [--share])

Widening a paired device's access requires approval on this computer.

  --profile <name>           Choose the access profile to edit.
  --module <module>          Choose the module that provides the tool or operation.
  --tool <tool>              Change access to this tool.
  --operation <operation>    Change access to this operation.
  --share                    Edit the share-sheet list instead (requires --operation).
                             Add the operation to regular exposure first.",
        ),
        ("expose", _) => ("expose", " <command>

  show     Show what paired devices can access.
  add      Allow access to a tool or operation in a profile.
  remove   Remove access to a tool or operation from a profile."),
        ("hub", "show") => ("hub show", "\n\nShow the main computer and say if computers disagree about it."),
        ("hub", "set") => ("hub set", " <computer|self>

Choose the main computer by name or fingerprint, or use self for this computer."),
        ("hub", "clear") => ("hub clear", "\n\nGo on without a main computer."),
        ("hub", _) => ("hub", " <command>

  show    Show the main computer.
  set     Choose the main computer.
  clear   Go on without one."),
        ("rename", _) => ("rename", " [--] <name>

Change this computer's name in Connected Devices without changing its account label."),
        ("roster", "list") => ("roster list", " [--store <store-path>]

Show devices on the trust roster and whether they are configured here.

  --store <store-path>    Use this store instead of the default."),
        ("roster", "retire") => ("roster retire", " --pubkey <hex> --expect-version <n> [--store <store-path>]

Retire a device that is no longer configured here. A device that is still
configured is refused; run ck callosum unpair <device> for it instead.

  --pubkey <hex>          Select the device by its public key in hexadecimal.
  --expect-version <n>   Require the roster version shown by roster list.
  --store <store-path>    Use this store instead of the default."),
        ("roster", "set-class") => ("roster set-class", " <peer> <phone|sim|app|computer>

Set a missing device class with approval on this computer.
Select the device by fingerprint or name."),
        ("roster", _) => ("roster", " <command>

  list        Show devices on the trust roster.
  retire      Retire a device that is no longer configured here.
  set-class   Set the class of a device that does not have one yet."),
        ("trust", "export") => ("trust export", " <out.json>

Save trust settings from the store selected by FED_STORE_PATH to a JSON file."),
        ("trust", "import") => ("trust import", " <in.json> --into <store-dir>

Restore trust as recorded in a trust export. Stop Connected Devices before importing.

  --into <store-dir>      Choose the directory for the restored store."),
        ("trust", _) => ("trust", " <command>

  export   Save trust settings to a JSON file.
  import   Restore trust settings from an export while Connected Devices is stopped."),
        ("vault-hold", "clear") => ("vault-hold clear", " <device>

On the target computer, confirm vault access for a remotely paired phone or desktop app.
Use the device's name or full fingerprint."),
        ("vault-hold", _) => ("vault-hold", " <command>

   clear   Confirm vault access for a remotely paired phone or desktop app."),
        ("use-shared-permissions", _) => ("use-shared-permissions", " [--account <id>] [--check]

Keep the work on this computer when it moves to another account. Use --account before it joins.
After returning to your account, use the permissions for all your computers without waiting for the others.
What you took away on another computer meanwhile is allowed on this computer again until that computer is on.
The CortexKit service asks you to verify it's you.

  --account <id>  Answer for the account that this computer is about to join.
  --check         Ask nothing and change nothing. Print whether the command would
                  ask now: {\"will_ask\":true} or {\"will_ask\":false}."),
        ("start-anew", _) => ("start-anew", "

Start over if this computer's identity is missing from Credential Vault.
The vault asks whether it's you. This computer gets a new identity and you
must pair its devices again. The old files are kept in a separate folder."),
        ("keep-as-new", _) => ("keep-as-new", "

Keep this computer as a new one when another computer of your account replaced it.
Warning: This can permanently delete Fonsos and their chats on this computer.
Keep using the other computer instead.
The CortexKit service asks you to verify it's you."),
        ("devices", "ack") => ("devices ack", " <fingerprint> [--store <store-path>]

Acknowledge a device's join notice by fingerprint.

  --store <store-path>    Use this store instead of the default."),
        ("devices", "list") => ("devices list", " [--store <store-path>] [--json]

List pending join and removal requests, then show
the devices in your account, as this computer last heard. Each device shows its
name, platform, fingerprint and whether it is this computer. When nothing waits
for approval, the command says 'Nothing is waiting for approval.' Each waiting
removal shows its 12-digit code in groups of four; a joining device's code is on
the joining device itself. Each waiting entry prints the approve and refuse
commands with its id. With --json, prints one JSON object with the approvals
reply plus the account's devices.

  --store <store-path>    Use this store for the account device list instead of the default."),
        ("devices", "approve" | "cancel") => (
            if action == "approve" { "devices approve" } else { "devices cancel" },
            " [join|removal] <approval>

Use the approval reference shown by devices list. Specify join or removal
if the reference is ambiguous. Verify it's you when this computer asks.",
        ),
        ("devices", "remove") => ("devices remove", " <device>|this-computer [--rotate-token] [--account-file <file>] [--store <store-path>]
       ck callosum devices remove --removal <removal>

Remove a device from the account, or continue a removal that is already pending.
First run 'ck callosum devices list' to see
the devices in your account, as this computer last heard. Give <device> as a
device's name, its 32-character fingerprint or its full public key from that
list, or write this-computer to remove the computer you're on. A name shared
by two devices is refused with both fingerprints; pass a fingerprint instead.

A computer also has an account key, which usually leaves with it. If the computer is
gone for good and its key is still in 'ck account devices list', take it out with
'ck account devices remove <key ID>'. Keep the key of a computer that you still use:
without it, that computer is signed out. Phones and Alfonso don't have one.

  <device>               Name, fingerprint or full public key of a device in your account.
  --rotate-token         Replace the target device's sign-in token instead of removing it.
  --account-file <file>  A fresh sign-in, needed for another device than this computer. Save it
                         with 'ck account human-token --output <file>', and delete it afterwards.
  --store <store-path>   Use this store instead of the default for a new removal.
  --removal <removal>    Confirm a removal using its reference from devices list.
                         Verify it's you when this computer asks."),
        ("devices", "removal-cancel") => ("devices removal-cancel", " <removal> [--store <store-path>]

Cancel a pending removal using its reference from devices list.
Retype the code and verify it's you when this computer asks.

  --store <store-path>   Accepted for compatibility; pending removals use this computer's store."),
        ("devices", _) => ("devices", " [--store <store-path>] | <command>

With no command, show device join notices.

  ack              Acknowledge a device's join notice.
  list             List pending requests and the devices in your account.
  approve          Approve a pending join or removal request.
  cancel           Cancel a pending join or removal request.
  remove           Start or continue removing a device.
  removal-cancel   Cancel a pending device removal.

  --store <store-path>   Use this store instead of the default for join notices."),
        ("remote-pair", "allow") => ("remote-pair allow", " <computer> [--class phone|app|computer | --classes <class,…> | --add-classes <class,…> | --off]

Let another computer of yours add devices to this one. Run it here, and name the other
computer by its name or full fingerprint. Without an option it may add your phones,
Alfonso and your other computers. Computers that it adds share like one you pair by hand.

  --class <class>         Allow only this class: phone, app or computer.
  --classes <class,…>     Allow only these classes, separated by commas.
  --add-classes <class,…> Allow these classes as well, and keep what it may do already.
  --off                   Take the permission away. What was added stays paired."),
        ("remote-pair", "add") => ("remote-pair add", " <target-computer> <device> [--class phone|app]

Run on the confirming computer. Use names or full fingerprints for the target computer and device.

  --class <phone|app>     Set the device class instead of using the listed class."),
        ("remote-pair", "add-all") => ("remote-pair add-all", " <device>

On the confirming computer, approve an offer to pair an already paired phone or app with the eligible computers. Choose the device by name or full fingerprint. Prints the result each computer reported."),
        ("remote-pair", "devices") => ("remote-pair devices", "\n\nList phones and apps available for remote pairing, and this computer's remote pairing profiles."),
        ("remote-pair", "set-profile") => ("remote-pair set-profile", " --class phone|app (--profile <name> | --clear)

  --class <phone|app>     Choose which device class the profile applies to.
  --profile <name>        Choose the access profile for future pairings in that class.
  --clear                 Clear the profile for that class.

To choose a group that gives more access, verify it's you."),
        ("remote-pair", _) => ("remote-pair", " <command>

  allow         Allow or revoke remote pairing on the target computer.
  add-all       Offer a paired phone or app pairing with the eligible computers.
  add           Start remote pairing from the confirming computer.
  devices       Show paired devices and remote pairing profiles.
  set-profile   Set or clear the profile for a device class."),
        _ => ("", " <command>\n       ck callosum --version\n       ck callosum --manifest

Connected Devices links your computers, your phones and Alfonso. To add this computer
to your account first, run: ck account login --pair

Everyday commands:
  pair          Pair a phone, Alfonso or another computer with this one.
  unpair        Unpair a device from this computer.
  devices       List your devices, and approve or remove one.
  share         Turn a sharing switch on or off for a paired computer.
  expose        Show or change what each paired device may use here.
  introduce     Pair two of this computer's computers with each other.
  rename        Change this computer's name in Connected Devices.
  hub           Show or choose your main computer.

More commands:
  add-peer      Record an unverified device by public key without granting access.
  audit         Show the latest records of device calls.
  computer-add  Add another computer to your account by code.
  enroll        Add this computer to your account from saved sign-in files.
  fingerprint   Show this computer's fingerprint.
  join          Used by ck account when it adds this computer to your account.
  keep-as-new   Keep a replaced computer as new. This can delete Fonsos and chats.
  start-anew    Start over if this computer's identity is missing.
  login         Repair this computer's sign-in with a device token you already have.
  peer          Give a paired device another permission group.
  remote-pair   Add a phone or Alfonso to another of your computers from here.
  roster        Show or repair the list of trusted device keys.
  trust         Save or restore the records of your paired devices.
  use-shared-permissions
                Use the permissions for all your computers here again without waiting.
  vault-hold    Let a device added through another computer use sign-ins and keys here.
  withdraw      Give up adding this computer to your account.

  --version, -V           Print the version and build commit.
  --manifest              Print the registration manifest as JSON and exit."),
    };
    Help { path, body }
}
