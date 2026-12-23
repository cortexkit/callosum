# Alerts on Android phones, what the app does (push-fcm-v1.1)

`reader.json` replaces the file of the same name in
[`push-fcm-v1`](../push-fcm-v1/README.md). Everything else there still holds, and so
does its description of this file.

What changed:

- A confirmation ends with `retraction`, outside and inside the seal. Version 1 had
  `resolved` there, which the sender never writes for a confirmation.
- `question_settled_elsewhere` is new. It shows the one use of `resolved`: outside
  the seal for a question that is settled, with `ask_resolved` inside.

The app compares `id` with the id that the sealed text carries for its kind:
`askId` for a question, `notificationId` for a card and a confirmation. The other
messages have the same bytes as in version 1.

Published files never change; a change is a new version of this folder.
