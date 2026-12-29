# Recorded answers of Agents and Projects to a main computer change

`admit-move.json` and `cancel-move.json` are unchanged copies from the `hub-move-v1.3`
samples of Agents and Projects (`entorhinal`), which its production handler wrote. The
SHA-256 of their complete `SHA256SUMS` there is
`07342d80fc850e6794e896a9f30ee2a3e5bedc6db800f71b48dfe0c4fbdba0dc`. All keys and ids are
synthetic, and the times count from the epoch.

Connected Devices calls both operations while it changes the main computer
([contract](../../docs/push-wire.md#changing-the-main-computer-while-no-fonso-moves-hub-movev1)).
The test `hub_move_reads_every_recorded_answer_of_agents_and_projects` in `fed-runtime`
decodes each answer as in production. Don't edit the copies; replace them with a newer
version of the samples.
