# Security

## Reporting a vulnerability

Please report privately: open this repository's **Security** tab on GitHub and
choose **Report a vulnerability**. Don't open a public issue, pull request or
discussion for a suspected vulnerability.

Include the version (`ck callosum --version`), the operating systems of both
devices, and the steps that show the problem. Leave out private keys, tokens and
the text of your chats; we don't need them.

## What Callosum protects

Callosum connects a person's computers and phones. Another paired device can call
actions on this computer, so the questions that matter are who is on the other
end, and what they may do.

- **The connection is encrypted from device to device** (Noise IK, Curve25519).
  The relay carries only encrypted bytes and can't read or change a call.
- **A stranger gets no answer.** A device that isn't paired can open a connection,
  but Callosum sends it nothing and closes it.
- **Only you can add a device.** Pairing needs a confirmation on the computer, or
  on another computer that is already paired and that you allowed to confirm. No
  message from the network can pair a device.
- **A paired device can call only what it was given.** You can turn actions off for
  each device with `ck callosum` or in the app. Some actions are never offered to
  any other device.
- **A phone must prove that it runs the genuine app** before it gets the actions
  that modules offer to phones, and before it can approve a protected change. On
  iPhone that's Apple's App Attest.
- **A removed device stays removed,** also after a backup is restored.
- **A change runs at most once,** also when a connection breaks at the worst moment.
- **What other devices did is recorded** in a log that shows later tampering
  (`ck callosum audit`).

The exact rules are in [docs/fed-wire.md](docs/fed-wire.md) and
[docs/rdv-wire.md](docs/rdv-wire.md).

## What it doesn't protect against

- **Programs that run under your own user account,** and administrators. They can
  read your files and act as you. If you don't trust an agent's commands, run it
  under another account.
- **A paired device in the wrong hands.** Whoever can unlock your phone can use what
  the phone may do. Remove a lost device from your account at once; see
  [Remove a device](docs/module/callosum.md#remove-a-device).
- **What the CortexKit account service can see:** which devices belong to an
  account, their names and network addresses, when they're online, and how much
  data passes the relay. For an alert it sees its kind and its size, not its text.
- **Somebody who only wants to disturb.** Callosum limits connections and requests,
  but a flood of traffic can still make it unreachable from outside.

## Which versions get fixes

Fixes go into the newest release. Please check that you have it before you report.
