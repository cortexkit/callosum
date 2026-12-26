// Replays every `sessions.json` transcript of the vendored
// `test-vectors/fed-subscriptions-v1` vectors through callosum's real serving
// session: the Noise transport, the session driver, `PeerSession::run` and the
// session's `SubscriptionRelay`, with a scripted module behind the watch route
// and a scripted unary dispatch.
//
// How a transcript is replayed:
// - The phone's hello is the vectors' `hello_origin`, sent byte for byte, so
//   callosum learns the vectors' phone incarnation. Callosum answers with its
//   own hello; it lists `subscribe-v1` only when the case negotiates it.
// - Every origin->server step frame is sent byte for byte, in order.
// - Every server->origin step frame callosum authors is compared byte for byte
//   with the vector's `inner_hex`. Keepalives and catalog snapshots callosum
//   sends on its own are skipped; they are not transcript frames.
// - A `module_subscribe` event is checked against the request the scripted
//   module received: `{"method":"agent.watch","params":<body>}`, with the
//   step's `body_hex` as params and an empty `body_hex` sent as `{}`. A case
//   whose refusal is decided at admission dispatches nothing, which is
//   checked instead.
// - The external stimulus that makes callosum author each server frame
//   (a scripted module event, an authority, rekey or drain change) is applied
//   just before that step and is named in the case table below.
// - After the transcript, callosum must stay quiet, then the phone closes the
//   transport and nothing but non-subscription frames may follow.
//
// Extra phone frames, beyond the transcript, are allowed in three places only:
// the unary call in ordered_interleaved_unary (the transcript holds only its
// reply), the unsubscribe that drives an `unsubscribed` end
// (ending_unsubscribed), and the unsubscribe before `open` in
// refusal_fed_cancelled (callosum writes `fed_cancelled` only for one).
//
// Kinds:
// - exact: every server frame matches byte for byte.
// - substitution: one server frame cannot be authored by callosum (an unknown
//   code or reason, a code only a different body produces, or a flag callosum
//   never sets); that step gets callosum's own frame of the same type for the
//   same id, and a foreign code or reason must be absent from every byte
//   callosum wrote. The rest of the transcript still runs.
// - violation: the frames before the violating step match exactly; then
//   either callosum answers `bye fed_protocol_violation` and closes (an
//   inbound frame it must refuse), or the violating server frame is never
//   written.
//
// | case | kind | stimulus and reason |
// |---|---|---|
// | ordered_interleaved_unary | substitution | module notices and completions per step; extra phone unary call seq 7. unary_reply: callosum writes call terminals with `binary:false` (it relays bytes and never marks them), so that frame is checked as callosum's own response terminal with the same effect, `last` and body 00ff |
// | refusal_fed_not_exposed | exact | exposure names only agent.get of the module; refused at admission, nothing dispatched |
// | refusal_fed_unknown_module | exact | exposure names no operation of the module; refused at admission, nothing dispatched |
// | refusal_fed_bad_call | substitution | the vectors' subscribe body is valid strict JSON and callosum refuses only a non-JSON or multi-value body, so fed_bad_call cannot be produced; the module refuses instead (fed_target_unavailable). fed_bad_call bytes are pinned by `a_non_json_subscribe_body_is_refused_bad_call_byte_for_byte` |
// | refusal_fed_subscription_limit | exact | the peer's open-rate bucket was emptied beforehand; nothing dispatched |
// | refusal_fed_target_unavailable | exact | the module refuses the subscribe |
// | refusal_fed_cancelled | exact | module holds its acceptance; extra phone unsubscribe before `open` |
// | refusal_future_refusal | substitution | unknown code `future_refusal`: callosum authors none; the module refuses (fed_target_unavailable) |
// | ending_completed | exact | module ends the watch (StreamEnd) |
// | ending_module_error | exact | module ends with the vector's error body, relayed verbatim |
// | ending_unsubscribed | exact | extra phone unsubscribe after `open` |
// | ending_lagged | exact | module sends one notice larger than the relay queue |
// | ending_module_restarted | exact | module side is lost |
// | ending_not_exposed | exact | the local catalog stops marking agent.watch as a watch |
// | ending_revoked | exact | soft membership downgrade of the peer |
// | ending_rotating | exact | the driver's RekeyDue event |
// | ending_draining | exact | the daemon's serving drain begins |
// | module_error_reserved_code | exact | module ends with the vector's `fed_busy` input body, rewrapped |
// | unknown_reason_retained | substitution | unknown reason `future_reason`: callosum authors none; the module completes instead |
// | cancel_before_open | exact | module holds its acceptance |
// | cancel_after_open | exact | module sends notice_binary, written before the phone's unsubscribe is sent |
// | cancel_races_peer_end_end_first | exact | module completes; the later unsubscribe is ignored |
// | cancel_races_peer_end_cancel_first | exact | module completes and its end is written before the phone's unsubscribe is sent |
// | cancel_unknown_ignored | exact | none |
// | closed_without_end | exact | module sends notice_binary; the phone closes the transport |
// | closed_pending_without_end | exact | module holds its acceptance; the phone closes the transport |
// | unnegotiated_subscribe | violation | no subscribe-v1: bye and close |
// | unnegotiated_open | violation | no subscribe-v1: open never written |
// | unnegotiated_subscription_refused | violation | no subscribe-v1: refusal never written |
// | unnegotiated_notice | violation | no subscribe-v1: notice never written |
// | unnegotiated_end | violation | no subscribe-v1: end never written |
// | unnegotiated_unsubscribe | violation | no subscribe-v1: bye and close |
// | notice_before_open | violation | module holds its acceptance: no notice before open |
// | duplicate_live_id | violation | module holds its acceptance; the repeated id gets bye and close |
// | reused_ended_id | violation | module completes; the reused id gets bye and close |
// | reused_refused_id | substitution | refusal as in refusal_fed_bad_call (module refuses); then the reused id gets bye and close |
// | duplicate_open | violation | a second open is never written |
// | duplicate_end | violation | module completes; a second end is never written |
// | unknown_id_notice | violation | no subscription: never written |
// | unknown_id_open | violation | no subscription: never written |
// | unknown_id_end | violation | no subscription: never written |
// | unknown_id_refusal | violation | no subscription: never written |
// | post_end_notice | violation | module completes; no notice after end |
// | end_before_open | violation | module holds its acceptance: no end before open |
// | end_after_refusal | substitution | refusal as in refusal_fed_bad_call (module refuses); then no end after the refusal |
// | open_after_cancel_received | violation | module holds its acceptance; open never written; callosum answers the unsubscribe with fed_cancelled, after the transcript stops |
// | end_instead_of_cancel_refusal | violation | module holds its acceptance; end never written; callosum answers fed_cancelled |

use super::*;
use crate::subscription::{test_support::ScriptedRoutes, ModuleWatchEnd, RELAY_QUEUE_BYTES};
use tokio::sync::Semaphore;

const SESSIONS: &str = include_str!("../../../../test-vectors/fed-subscriptions-v1/sessions.json");
const FRAMES: &str = include_str!("../../../../test-vectors/fed-subscriptions-v1/frames.json");
/// The number of transcripts the vectors hold; the coverage test fails if
/// the vectors, the case table or the replay tests hold any other number.
const TRANSCRIPTS: usize = 47;
/// The incarnation the vectors' phone announces and names in effect refs.
const PHONE_INCARNATION: &str = "00000000-0000-0000-0000-000000000001";
const MODULE: &str = "prefrontal-core";
const WATCH: &str = "agent.watch";
/// The unary tool the extra phone call reaches.
const UNARY_MODULE: &str = "remote";
const UNARY_TOOL: &str = "pure";
const UNARY_SEQ: u64 = 7;
/// Bound on any single wait for callosum; it only stops a hang.
const ANTI_HANG: Duration = Duration::from_secs(30);
/// How long callosum must stay silent after a transcript. Every frame a
/// transcript step could still cause is queued by the time the step has been
/// handled, so a wrong frame arrives well within this.
const QUIET: Duration = Duration::from_millis(250);

#[derive(Clone, Copy, Debug, PartialEq)]
enum Kind {
    Exact,
    Substitution,
    Violation,
}

/// What the peer's static exposure names.
#[derive(Clone, Copy, Debug, Default)]
enum Exposure {
    /// The watch operation `agent.watch`, and the unary tool `remote/pure`.
    #[default]
    Watch,
    /// Only a unary operation of the watch's module.
    OtherOperation,
    /// Nothing of the watch's module.
    OtherModule,
}

#[derive(Clone, Copy, Debug, Default)]
struct Setup {
    exposure: Exposure,
    /// The module holds its answer to every subscribe until accepted.
    hold: bool,
    /// The module refuses every subscribe.
    module_refuses: bool,
    /// The peer's open-rate bucket is empty when the transcript starts.
    empty_bucket: bool,
    /// Admission refuses before dispatch, so the module sees no request.
    undispatched: bool,
}

/// How the scripted module ends a subscription.
#[derive(Clone, Copy, Debug)]
enum ModuleOutcome {
    Completed,
    /// An Error frame whose body is this vector frame's `body_hex`.
    ErrorBody(&'static str),
    /// An Error frame whose body is this vector frame's
    /// `module_input_body_hex`.
    ErrorInput(&'static str),
    Lost,
}

/// One outside event applied before a transcript step.
#[derive(Clone, Copy, Debug)]
enum Stimulus {
    /// The module sends this vector frame's body as a notice on `id`.
    Notice(u64, &'static str),
    /// The module sends one notice larger than a relay queue holds.
    OversizedNotice(u64),
    /// The module ends `id`'s subscription.
    ModuleEnds(u64, ModuleOutcome),
    /// Read callosum's next frame now and keep it for the next server step,
    /// so it is on the wire before the phone's next frame is sent.
    ReadAhead,
    /// Extra phone frame: `unsubscribe` for `id`.
    PhoneUnsubscribe(u64),
    /// Extra phone frame: a unary call, seq 7, that the module answers 00ff.
    PhoneUnaryCall,
    /// The local catalog stops marking the watch as a watch.
    WithdrawWatch,
    /// The peer's membership is softly downgraded; the session stays.
    SoftMembershipDowngrade,
    /// The session driver says a key rotation is due.
    RekeyDue,
    /// The daemon's serving drain begins.
    DaemonDrain,
}

/// A server step callosum answers with its own frame instead of the
/// vector's.
#[derive(Clone, Copy, Debug)]
struct Substitute {
    step: usize,
    /// The vector frame callosum writes instead, byte for byte; `None` for
    /// the unary reply, which callosum's own encoder describes.
    with: Option<&'static str>,
    /// A code or reason callosum must never write.
    foreign: Option<&'static str>,
}

struct CaseSpec {
    id: &'static str,
    kind: Kind,
    setup: Setup,
    stimuli: &'static [(usize, Stimulus)],
    substitute: Option<Substitute>,
    /// Frames callosum writes after the transcript stopped at a violation.
    trailing: &'static [&'static str],
}

const HOLD: Setup = Setup {
    exposure: Exposure::Watch,
    hold: true,
    module_refuses: false,
    empty_bucket: false,
    undispatched: false,
};
const REFUSES: Setup = Setup {
    exposure: Exposure::Watch,
    hold: false,
    module_refuses: true,
    empty_bucket: false,
    undispatched: false,
};
const PLAIN: Setup = Setup {
    exposure: Exposure::Watch,
    hold: false,
    module_refuses: false,
    empty_bucket: false,
    undispatched: false,
};
const COMPLETES: &[(usize, Stimulus)] = &[(2, Stimulus::ModuleEnds(1, ModuleOutcome::Completed))];
const TARGET_UNAVAILABLE_FOR_BAD_CALL: Option<Substitute> = Some(Substitute {
    step: 1,
    with: Some("refused_fed_target_unavailable"),
    foreign: None,
});

const fn case(id: &'static str, kind: Kind, setup: Setup) -> CaseSpec {
    CaseSpec {
        id,
        kind,
        setup,
        stimuli: &[],
        substitute: None,
        trailing: &[],
    }
}

/// The case table: one row per transcript, in the vectors' order.
fn cases() -> Vec<CaseSpec> {
    use Kind::{Exact, Substitution, Violation};
    use ModuleOutcome::{Completed, ErrorBody, ErrorInput, Lost};
    use Stimulus::*;
    let undispatched = |exposure| Setup {
        exposure,
        undispatched: true,
        ..PLAIN
    };
    vec![
        CaseSpec {
            stimuli: &[
                (4, Notice(1, "notice_ordered_1")),
                (5, Notice(2, "notice_second")),
                (6, PhoneUnaryCall),
                (7, Notice(1, "notice_ordered_2")),
                (8, ModuleEnds(1, Completed)),
                (9, ModuleEnds(2, Completed)),
            ],
            substitute: Some(Substitute {
                step: 6,
                with: None,
                foreign: None,
            }),
            ..case("ordered_interleaved_unary", Substitution, PLAIN)
        },
        case(
            "refusal_fed_not_exposed",
            Exact,
            undispatched(Exposure::OtherOperation),
        ),
        case(
            "refusal_fed_unknown_module",
            Exact,
            undispatched(Exposure::OtherModule),
        ),
        CaseSpec {
            substitute: TARGET_UNAVAILABLE_FOR_BAD_CALL,
            ..case("refusal_fed_bad_call", Substitution, REFUSES)
        },
        case(
            "refusal_fed_subscription_limit",
            Exact,
            Setup {
                empty_bucket: true,
                ..undispatched(Exposure::Watch)
            },
        ),
        case("refusal_fed_target_unavailable", Exact, REFUSES),
        CaseSpec {
            stimuli: &[(1, PhoneUnsubscribe(1))],
            ..case("refusal_fed_cancelled", Exact, HOLD)
        },
        CaseSpec {
            substitute: Some(Substitute {
                step: 1,
                with: Some("refused_fed_target_unavailable"),
                foreign: Some("future_refusal"),
            }),
            ..case("refusal_future_refusal", Substitution, REFUSES)
        },
        CaseSpec {
            stimuli: COMPLETES,
            ..case("ending_completed", Exact, PLAIN)
        },
        CaseSpec {
            stimuli: &[(2, ModuleEnds(1, ErrorBody("end_module_error")))],
            ..case("ending_module_error", Exact, PLAIN)
        },
        CaseSpec {
            stimuli: &[(2, PhoneUnsubscribe(1))],
            ..case("ending_unsubscribed", Exact, PLAIN)
        },
        CaseSpec {
            stimuli: &[(2, OversizedNotice(1))],
            ..case("ending_lagged", Exact, PLAIN)
        },
        CaseSpec {
            stimuli: &[(2, ModuleEnds(1, Lost))],
            ..case("ending_module_restarted", Exact, PLAIN)
        },
        CaseSpec {
            stimuli: &[(2, WithdrawWatch)],
            ..case("ending_not_exposed", Exact, PLAIN)
        },
        CaseSpec {
            stimuli: &[(2, SoftMembershipDowngrade)],
            ..case("ending_revoked", Exact, PLAIN)
        },
        CaseSpec {
            stimuli: &[(2, RekeyDue)],
            ..case("ending_rotating", Exact, PLAIN)
        },
        CaseSpec {
            stimuli: &[(2, DaemonDrain)],
            ..case("ending_draining", Exact, PLAIN)
        },
        CaseSpec {
            stimuli: &[(2, ModuleEnds(1, ErrorInput("end_module_error_rewrapped")))],
            ..case("module_error_reserved_code", Exact, PLAIN)
        },
        CaseSpec {
            stimuli: COMPLETES,
            substitute: Some(Substitute {
                step: 2,
                with: Some("end_completed"),
                foreign: Some("future_reason"),
            }),
            ..case("unknown_reason_retained", Substitution, PLAIN)
        },
        case("cancel_before_open", Exact, HOLD),
        CaseSpec {
            stimuli: &[(2, Notice(1, "notice_binary")), (2, ReadAhead)],
            ..case("cancel_after_open", Exact, PLAIN)
        },
        CaseSpec {
            stimuli: COMPLETES,
            ..case("cancel_races_peer_end_end_first", Exact, PLAIN)
        },
        CaseSpec {
            stimuli: &[(2, ModuleEnds(1, Completed)), (2, ReadAhead)],
            ..case("cancel_races_peer_end_cancel_first", Exact, PLAIN)
        },
        case("cancel_unknown_ignored", Exact, PLAIN),
        CaseSpec {
            stimuli: &[(2, Notice(1, "notice_binary"))],
            ..case("closed_without_end", Exact, PLAIN)
        },
        case("closed_pending_without_end", Exact, HOLD),
        case("unnegotiated_subscribe", Violation, PLAIN),
        case("unnegotiated_open", Violation, PLAIN),
        case("unnegotiated_subscription_refused", Violation, PLAIN),
        case("unnegotiated_notice", Violation, PLAIN),
        case("unnegotiated_end", Violation, PLAIN),
        case("unnegotiated_unsubscribe", Violation, PLAIN),
        case("notice_before_open", Violation, HOLD),
        case("duplicate_live_id", Violation, HOLD),
        CaseSpec {
            stimuli: COMPLETES,
            ..case("reused_ended_id", Violation, PLAIN)
        },
        CaseSpec {
            substitute: TARGET_UNAVAILABLE_FOR_BAD_CALL,
            ..case("reused_refused_id", Substitution, REFUSES)
        },
        case("duplicate_open", Violation, PLAIN),
        CaseSpec {
            stimuli: COMPLETES,
            ..case("duplicate_end", Violation, PLAIN)
        },
        case("unknown_id_notice", Violation, PLAIN),
        case("unknown_id_open", Violation, PLAIN),
        case("unknown_id_end", Violation, PLAIN),
        case("unknown_id_refusal", Violation, PLAIN),
        CaseSpec {
            stimuli: COMPLETES,
            ..case("post_end_notice", Violation, PLAIN)
        },
        case("end_before_open", Violation, HOLD),
        CaseSpec {
            substitute: TARGET_UNAVAILABLE_FOR_BAD_CALL,
            ..case("end_after_refusal", Substitution, REFUSES)
        },
        CaseSpec {
            trailing: &["refused_fed_cancelled"],
            ..case("open_after_cancel_received", Violation, HOLD)
        },
        CaseSpec {
            trailing: &["refused_fed_cancelled"],
            ..case("end_instead_of_cancel_refusal", Violation, HOLD)
        },
    ]
}

/// The vectors' `frames.json` cases, by id.
struct Frames(HashMap<String, serde_json::Value>);

impl Frames {
    fn load() -> Self {
        let doc: serde_json::Value = serde_json::from_str(FRAMES).unwrap();
        Self(
            doc["cases"]
                .as_array()
                .unwrap()
                .iter()
                .map(|case| (case["id"].as_str().unwrap().to_string(), case.clone()))
                .collect(),
        )
    }

    fn case(&self, id: &str) -> &serde_json::Value {
        self.0
            .get(id)
            .unwrap_or_else(|| panic!("frames.json has no case {id}"))
    }

    fn field(&self, id: &str, key: &str) -> Vec<u8> {
        hex::decode(self.case(id)[key].as_str().unwrap()).unwrap()
    }

    fn inner(&self, id: &str) -> Vec<u8> {
        self.field(id, "inner_hex")
    }

    fn body(&self, id: &str) -> Vec<u8> {
        self.field(id, "body_hex")
    }
}

/// Split one complete plaintext frame off the front of `unread`:
/// `u32le(header length) || header || u32le(body length) || body`.
fn split_frame(unread: &mut Vec<u8>) -> Option<Vec<u8>> {
    let length = |at: usize| {
        unread
            .get(at..at + 4)
            .map(|bytes| u32::from_le_bytes(bytes.try_into().unwrap()) as usize)
    };
    let header = length(0)?;
    let body = length(4 + header)?;
    let total = 8 + header + body;
    (unread.len() >= total).then(|| unread.drain(..total).collect())
}

fn header_of(raw: &[u8]) -> FedHeader {
    let length = u32::from_le_bytes(raw[..4].try_into().unwrap()) as usize;
    fed_core::frame::parse_header(&raw[4..4 + length]).unwrap()
}

fn body_of(raw: &[u8]) -> Vec<u8> {
    let length = u32::from_le_bytes(raw[..4].try_into().unwrap()) as usize;
    raw[8 + length..].to_vec()
}

/// Frames callosum sends on its own schedule, which no transcript lists.
fn unsolicited(header: &FedHeader) -> bool {
    matches!(
        header,
        FedHeader::Keepalive { .. } | FedHeader::Catalog { .. }
    )
}

/// Frame types a transcript is about: subscription frames and call terminals.
fn transcript_type(header: &FedHeader) -> bool {
    matches!(
        header,
        FedHeader::Open { .. }
            | FedHeader::SubscriptionRefused { .. }
            | FedHeader::Notice { .. }
            | FedHeader::End { .. }
            | FedHeader::CallFrame { .. }
    )
}

/// The local catalog: the watch's module (module_managed, so a watch route
/// holds subscriptions) and the unary tool's module.
fn local_catalog(generation: u64, watch: bool) -> LocalCatalog {
    let mut module = sender_local_module(
        MODULE.to_string(),
        vec![],
        vec![WATCH.to_string(), "agent.get".to_string()],
    );
    if watch {
        module
            .operation_delivery
            .insert(WATCH.to_string(), "watch".to_string());
    }
    module.management_concurrency = fed_core::catalog::WireConcurrency::ModuleManaged;
    sender_local_catalog(
        generation,
        vec![
            module,
            sender_local_module(
                UNARY_MODULE.to_string(),
                vec![UNARY_TOOL.to_string()],
                vec![],
            ),
        ],
    ).with_test_registrations()
}

fn exposure(exposure: Exposure) -> Vec<ExposeEntry> {
    let unary = ExposeEntry::Tool {
        module: UNARY_MODULE.to_string(),
        tool: UNARY_TOOL.to_string(),
    };
    let operation = |operation: &str| ExposeEntry::Operation {
        module: MODULE.to_string(),
        operation: operation.to_string(),
    };
    match exposure {
        Exposure::Watch => vec![operation(WATCH), unary],
        Exposure::OtherOperation => vec![operation("agent.get"), unary],
        Exposure::OtherModule => vec![unary],
    }
}

/// One transcript being replayed against a running serving session.
struct Replay {
    case: &'static str,
    harness: Harness,
    shared: Arc<Shared>,
    _link: Arc<PeerLink>,
    routes: Arc<ScriptedRoutes>,
    hold: Option<Arc<Semaphore>>,
    /// Feeds the session loop: every driver event, plus injected ones. Weak,
    /// so the loop sees its event stream end once the driver's does, as in
    /// production.
    inject: mpsc::WeakSender<SessionEvent>,
    session_task: Option<tokio::task::JoinHandle<CloseReason>>,
    /// Plaintext callosum wrote that is not yet split into frames.
    unread: Vec<u8>,
    /// Every plaintext byte callosum wrote after its hello.
    written: Vec<u8>,
    /// Frames read early by a `ReadAhead` stimulus, oldest first.
    read_ahead: VecDeque<Vec<u8>>,
    /// The scripted module watch serving each open subscription id.
    watches: HashMap<u64, usize>,
    /// Callosum closed the transport.
    ended: bool,
}

impl Replay {
    async fn start(spec: &CaseSpec, negotiated: bool, frames: &Frames) -> Self {
        let serving: &[&str] = if negotiated {
            &[FEATURE_MGMT_V1, fed_core::session::FEATURE_SUBSCRIBE_V1]
        } else {
            &[FEATURE_MGMT_V1]
        };
        let mut harness = Harness::new_with_phone_hello(
            serving,
            false,
            PhoneHello::Raw(frames.inner("hello_origin")),
        )
        .await;
        assert_eq!(harness.negotiated.peer_incarnation, PHONE_INCARNATION);
        assert_eq!(harness.negotiated.peer_supports_subscriptions(), negotiated);
        let catalog = CatalogClient::new(&harness.root.join("missing-connection.json"));
        let (mut session, events, dispatch, link) = harness.peer_session_with_catalog_and_exposure(
            None,
            None,
            &exposure(spec.setup.exposure),
            catalog,
        );
        dispatch.enable_scripted_target_pins();
        session
            .shared
            .catalog_tx
            .send_replace(Some(Ok(Arc::new(local_catalog(1, true)))));
        dispatch.set_scripted_outcome(DispatchOutcome::Response { body: vec![0x00, 0xff], binary: false });
        let routes = ScriptedRoutes::new();
        let hold = spec.setup.hold.then(|| routes.hold());
        if spec.setup.module_refuses {
            routes.refuse();
        }
        if spec.setup.empty_bucket {
            session
                .shared
                .health
                .serving_subscriptions()
                .empty_bucket_for_test(&harness.peer_fp, session.peer.max_subscriptions);
        }
        session.subscriptions = session_subscription_relay_with_routes(
            &session.shared,
            &session.peer,
            &session.negotiated,
            &session.handle,
            &session.link.admission,
            session.admission_generation,
            routes.clone(),
        );
        let shared = Arc::clone(&session.shared);
        let (inject, injected) = mpsc::channel(16);
        let forward = inject;
        let inject = forward.downgrade();
        tokio::spawn(async move {
            let mut events = events;
            while let Some(event) = events.recv().await {
                if forward.send(event).await.is_err() {
                    return;
                }
            }
        });
        let driver = harness.driver_task.abort_handle();
        let session_task = tokio::spawn(async move {
            let reason = session.run(injected).await;
            driver.abort();
            reason
        });
        Self {
            case: spec.id,
            harness,
            shared,
            _link: link,
            routes,
            hold,
            inject,
            session_task: Some(session_task),
            unread: Vec::new(),
            written: Vec::new(),
            read_ahead: VecDeque::new(),
            watches: HashMap::new(),
            ended: false,
        }
    }

    async fn send(&mut self, frame: &[u8]) {
        let harness = &mut self.harness;
        harness
            .peer_noise
            .send_all(&mut harness.peer_stream, frame)
            .await
            .unwrap();
    }

    /// The next frame callosum wrote within `within`, keepalives and catalog
    /// snapshots skipped; `None` once callosum closed the transport.
    async fn next_within(
        &mut self,
        within: Duration,
    ) -> Result<Option<Vec<u8>>, tokio::time::error::Elapsed> {
        let deadline = tokio::time::Instant::now() + within;
        loop {
            if let Some(raw) = split_frame(&mut self.unread) {
                if unsolicited(&header_of(&raw)) {
                    continue;
                }
                return Ok(Some(raw));
            }
            if self.ended {
                return Ok(None);
            }
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            let harness = &mut self.harness;
            let mut plaintext = Vec::new();
            match timeout(
                remaining,
                harness.peer_records.recv_chunk(
                    &mut harness.peer_noise,
                    &mut harness.peer_stream,
                    &mut plaintext,
                ),
            )
            .await?
            {
                Ok(_) => {
                    self.written.extend_from_slice(&plaintext);
                    self.unread.extend_from_slice(&plaintext);
                }
                Err(_) => self.ended = true,
            }
        }
    }

    /// The next frame callosum wrote, which must arrive.
    async fn next(&mut self) -> Vec<u8> {
        if let Some(raw) = self.read_ahead.pop_front() {
            return raw;
        }
        self.next_within(ANTI_HANG)
            .await
            .unwrap_or_else(|_| panic!("{}: callosum wrote no frame", self.case))
            .unwrap_or_else(|| panic!("{}: callosum closed the transport", self.case))
    }

    fn watch(&self, id: u64) -> Arc<crate::subscription::test_support::WatchProbe> {
        let index = *self
            .watches
            .get(&id)
            .unwrap_or_else(|| panic!("{}: subscription {id} is not open", self.case));
        self.routes.watch(index)
    }

    async fn apply(&mut self, stimulus: Stimulus, frames: &Frames) {
        match stimulus {
            Stimulus::Notice(id, frame) => self.watch(id).notify(frames.body(frame)),
            Stimulus::OversizedNotice(id) => {
                self.watch(id).notify(vec![b'x'; RELAY_QUEUE_BYTES + 1]);
            }
            Stimulus::ModuleEnds(id, outcome) => self.watch(id).end(match outcome {
                ModuleOutcome::Completed => ModuleWatchEnd::Completed,
                ModuleOutcome::ErrorBody(frame) => ModuleWatchEnd::ModuleError(frames.body(frame)),
                ModuleOutcome::ErrorInput(frame) => {
                    ModuleWatchEnd::ModuleError(frames.field(frame, "module_input_body_hex"))
                }
                ModuleOutcome::Lost => ModuleWatchEnd::Lost("module restarted".to_string()),
            }),
            Stimulus::ReadAhead => {
                let raw = self.next().await;
                self.read_ahead.push_back(raw);
            }
            Stimulus::PhoneUnsubscribe(id) => {
                let frame = frames.inner("unsubscribe");
                assert_eq!(header_of(&frame), FedHeader::Unsubscribe { id });
                self.send(&frame).await;
            }
            Stimulus::PhoneUnaryCall => {
                let header = call_header(
                    PHONE_INCARNATION,
                    UNARY_SEQ,
                    UNARY_MODULE,
                    Some(&CallSurface::Tool),
                    None,
                    None,
                    30_000,
                );
                let frame = encode_frame(&header, &call_body(UNARY_TOOL)).unwrap();
                self.send(&frame).await;
            }
            Stimulus::WithdrawWatch => {
                self.shared
                    .catalog_tx
                    .send_replace(Some(Ok(Arc::new(local_catalog(2, false)))));
            }
            Stimulus::SoftMembershipDowngrade => {
                assert!(self.harness.admission.publish_roster_downgrade(RosterEntry {
                    provenance: Provenance::OrgGrant(OrgMembership::Suspended),
                    ..RosterEntry::local(LocalTrust::Verified, 1)
                }));
            }
            Stimulus::RekeyDue => {
                self.inject
                    .upgrade()
                    .expect("the session's event stream is open")
                    .send(SessionEvent::RekeyDue {
                        triggered_at: tokio::time::Instant::now(),
                    })
                    .await
                    .unwrap();
            }
            Stimulus::DaemonDrain => {
                assert!(self.shared.health.serving_drain().begin_draining());
            }
        }
    }

    /// The `n`th request the module received must be the subscribe with
    /// `params` spliced in, or `{}` for an empty body.
    async fn expect_module_request(&self, n: usize, params: &[u8]) {
        self.routes.wait_requests(n).await;
        let (module, request) = self.routes.requests()[n - 1].clone();
        assert_eq!(module, MODULE, "{}", self.case);
        let mut expected = br#"{"method":"agent.watch","params":"#.to_vec();
        expected.extend_from_slice(if params.is_empty() { b"{}" } else { params });
        expected.push(b'}');
        assert_eq!(
            String::from_utf8_lossy(&request),
            String::from_utf8_lossy(&expected),
            "{}: the module request",
            self.case
        );
    }
}

impl Replay {
    /// Callosum's frame at a substituted step: its own frame of the same
    /// type for the same id, from callosum's known codes and reasons.
    fn check_substitute(&self, substitute: Substitute, written: &[u8], vector: &[u8], frames: &Frames) {
        let case = self.case;
        match substitute.with {
            Some(with) => {
                assert_eq!(
                    hex::encode(written),
                    hex::encode(frames.inner(with)),
                    "{case}: callosum's own frame in place of the vector's"
                );
                match (header_of(vector), header_of(written)) {
                    (
                        FedHeader::SubscriptionRefused { id: theirs, .. },
                        FedHeader::SubscriptionRefused { id: ours, code },
                    ) => {
                        assert_eq!(theirs, ours, "{case}");
                        assert!(
                            [
                                crate::subscription::FED_NOT_EXPOSED,
                                crate::subscription::FED_TARGET_UNAVAILABLE,
                                crate::subscription::FED_UNKNOWN_MODULE,
                                crate::subscription::FED_BAD_CALL,
                                crate::subscription::FED_SUBSCRIPTION_LIMIT,
                                crate::subscription::FED_CANCELLED,
                            ]
                            .contains(&code.as_str()),
                            "{case}: {code} is not a code callosum authors"
                        );
                    }
                    (FedHeader::End { id: theirs, .. }, FedHeader::End { id: ours, reason }) => {
                        assert_eq!(theirs, ours, "{case}");
                        assert!(
                            [
                                crate::subscription::END_COMPLETED,
                                crate::subscription::END_UNSUBSCRIBED,
                                crate::subscription::END_MODULE_RESTARTED,
                                crate::subscription::END_MODULE_ERROR,
                                crate::subscription::END_LAGGED,
                                crate::subscription::END_NOT_EXPOSED,
                                crate::subscription::END_REVOKED,
                                crate::subscription::END_ROTATING,
                                crate::subscription::END_DRAINING,
                            ]
                            .contains(&reason.as_str()),
                            "{case}: {reason} is not a reason callosum authors"
                        );
                    }
                    (theirs, ours) => panic!("{case}: {ours:?} does not stand in for {theirs:?}"),
                }
            }
            None => {
                // The unary reply: callosum relays the module's bytes as a
                // response terminal and never sets `binary`.
                let FedHeader::CallFrame {
                    effect,
                    kind,
                    binary,
                    last,
                    body_omitted,
                } = header_of(vector)
                else {
                    panic!("{case}: the substituted step is not a call terminal");
                };
                assert!(binary, "{case}: the vector's reply is marked binary");
                assert_eq!(effect.incarnation, PHONE_INCARNATION);
                assert_eq!(effect.seq, UNARY_SEQ);
                let header =
                    call_frame_header(&effect.incarnation, effect.seq, kind.as_str(), false, last, body_omitted);
                assert_eq!(
                    hex::encode(written),
                    hex::encode(encode_frame(&header, &body_of(vector)).unwrap()),
                    "{case}: the unary reply"
                );
            }
        }
    }

    /// Callosum must write nothing more for a while.
    async fn assert_quiet(&mut self) {
        assert!(self.read_ahead.is_empty(), "{}: unread frames", self.case);
        match self.next_within(QUIET).await {
            Err(_) => {}
            Ok(None) => panic!("{}: callosum closed the transport", self.case),
            Ok(Some(raw)) => panic!(
                "{}: callosum wrote {:?} after the transcript",
                self.case,
                header_of(&raw)
            ),
        }
    }

    /// The phone closes the transport. Callosum must then write no
    /// subscription frame or call terminal before its session ends.
    async fn close_transport(&mut self) {
        self.harness.peer_stream.shutdown().await.unwrap();
        self.drain_to_end().await;
    }

    async fn drain_to_end(&mut self) {
        while let Some(raw) = self
            .next_within(ANTI_HANG)
            .await
            .unwrap_or_else(|_| panic!("{}: callosum never closed the transport", self.case))
        {
            let header = header_of(&raw);
            assert!(
                !transcript_type(&header),
                "{}: callosum wrote {header:?} as its session closed",
                self.case
            );
        }
        let task = self.session_task.take().expect("the session is running");
        timeout(ANTI_HANG, task)
            .await
            .unwrap_or_else(|_| panic!("{}: the session loop never ended", self.case))
            .unwrap();
    }

    /// `close_session`: no frame for any live subscription, but each one's
    /// module side is released, and an open one gets its `session_closed`
    /// row.
    async fn close_session(&mut self, event: &serde_json::Value) {
        assert_eq!(event["event"], "session_lost");
        assert_eq!(event["wire_end_count"], 0);
        self.close_transport().await;
        if let Some(hold) = &self.hold {
            hold.add_permits(16);
        }
        for id in event["ids"].as_array().unwrap() {
            let id = id.as_u64().unwrap();
            let index = match self.watches.get(&id) {
                Some(index) => {
                    assert_eq!(
                        subscription_rows(&self.harness, id).last(),
                        Some(&(
                            "subscription_ended".to_string(),
                            Some(crate::subscription::END_SESSION_CLOSED.to_string())
                        )),
                        "{}",
                        self.case
                    );
                    *index
                }
                // The module had not answered this subscribe yet. Its held
                // acceptance is released only now, after the session is
                // gone, and the relay must unsubscribe the module side at
                // once instead of opening the subscription.
                None => {
                    let routes = Arc::clone(&self.routes);
                    timeout(ANTI_HANG, async move {
                        while routes.watch_count() == 0 {
                            tokio::task::yield_now().await;
                        }
                    })
                    .await
                    .expect("the held module never accepted");
                    0
                }
            };
            let watch = self.routes.watch(index);
            timeout(ANTI_HANG, async {
                while !watch.unsubscribed() {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap_or_else(|_| panic!("{}: subscription {id} kept its module side", self.case));
        }
    }

    fn finish(mut self) {
        if let Some(hold) = self.hold.take() {
            hold.add_permits(16);
        }
        if let Some(task) = self.session_task.take() {
            task.abort();
        }
        self.harness.cleanup();
    }
}

/// Replay one transcript; panics name the case and step that diverged.
async fn replay(spec: &CaseSpec, transcript: &serde_json::Value, frames: &Frames) {
    let case = spec.id;
    let negotiated = transcript["negotiated_features"]
        .as_array()
        .unwrap()
        .iter()
        .any(|feature| feature == fed_core::session::FEATURE_SUBSCRIBE_V1);
    assert_eq!(transcript["max_subscriptions"], 16, "{case}");
    let mut replay = Replay::start(spec, negotiated, frames).await;
    assert_eq!(
        replay.shared.profile.peers[0].max_subscriptions, 16,
        "{case}: the serving max_subscriptions"
    );
    let steps = transcript["steps"].as_array().unwrap();
    let mut dispatched = 0;
    let mut stopped = false;
    for (index, step) in steps.iter().enumerate() {
        for (_, stimulus) in spec.stimuli.iter().filter(|(at, _)| *at == index) {
            replay.apply(*stimulus, frames).await;
        }
        if step["action"] == "close_session" {
            replay.close_session(&step["expect_event"]).await;
            continue;
        }
        let frame = step["frame"].as_str().unwrap();
        let vector = frames.case(frame);
        let inner = frames.inner(frame);
        let violation = step.get("expect_error").is_some();
        if vector["direction"] == "origin_to_server" {
            replay.send(&inner).await;
            if violation {
                let raw = replay.next().await;
                assert!(
                    matches!(
                        header_of(&raw),
                        FedHeader::Bye { ref code, .. } if code == "fed_protocol_violation"
                    ),
                    "{case} step {index}: expected bye fed_protocol_violation, got {:?}",
                    header_of(&raw)
                );
                replay.drain_to_end().await;
                stopped = true;
                break;
            }
            if step["expect_event"]["event"] == "module_subscribe" && !spec.setup.undispatched {
                dispatched += 1;
                let params = hex::decode(step["expect_event"]["body_hex"].as_str().unwrap()).unwrap();
                replay.expect_module_request(dispatched, &params).await;
            }
        } else {
            if violation {
                // Never written: the quiet check below would see it.
                stopped = true;
                break;
            }
            let written = replay.next().await;
            match spec.substitute.filter(|substitute| substitute.step == index) {
                Some(substitute) => replay.check_substitute(substitute, &written, &inner, frames),
                None => assert_eq!(
                    hex::encode(&written),
                    hex::encode(&inner),
                    "{case} step {index}: {frame}"
                ),
            }
            if let FedHeader::Open { id } = header_of(&written) {
                replay.watches.insert(id, replay.routes.watch_count() - 1);
            }
        }
    }
    match spec.kind {
        Kind::Violation => assert!(stopped, "{case}: the transcript has no violation"),
        Kind::Exact => assert!(!stopped, "{case}: an exact transcript stopped"),
        Kind::Substitution => {}
    }
    if !replay.ended {
        for trailing in spec.trailing {
            let written = replay.next().await;
            assert_eq!(
                hex::encode(&written),
                hex::encode(frames.inner(trailing)),
                "{case}: after the transcript"
            );
        }
        replay.assert_quiet().await;
        replay.close_transport().await;
    }
    assert_eq!(
        replay.routes.requests().len(),
        dispatched,
        "{case}: subscribes that reached the module"
    );
    if let Some(foreign) = spec.substitute.and_then(|substitute| substitute.foreign) {
        assert!(
            !replay
                .written
                .windows(foreign.len())
                .any(|window| window == foreign.as_bytes()),
            "{case}: callosum wrote {foreign}"
        );
    }
    replay.finish();
}

/// Replays the transcript `id` of sessions.json against its case-table row.
async fn replay_case(id: &str) {
    let doc: serde_json::Value = serde_json::from_str(SESSIONS).unwrap();
    let transcript = doc["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|transcript| transcript["id"] == id)
        .unwrap_or_else(|| panic!("sessions.json has no transcript {id}"));
    let spec = cases()
        .into_iter()
        .find(|spec| spec.id == id)
        .unwrap_or_else(|| panic!("the case table has no row {id}"));
    replay(&spec, transcript, &Frames::load()).await;
}

/// One test per transcript, so a failure names its transcript and the
/// transcripts run in parallel. `REPLAYED` lists the generated tests, and
/// `every_sessions_json_transcript_has_a_replay_test` checks that list
/// against the vectors and the case table.
macro_rules! transcript_tests {
    ($($id:ident),* $(,)?) => {
        const REPLAYED: &[&str] = &[$(stringify!($id)),*];

        mod transcript {
            $(
                #[tokio::test]
                async fn $id() {
                    super::replay_case(stringify!($id)).await;
                }
            )*
        }
    };
}

transcript_tests!(
    ordered_interleaved_unary,
    refusal_fed_not_exposed,
    refusal_fed_unknown_module,
    refusal_fed_bad_call,
    refusal_fed_subscription_limit,
    refusal_fed_target_unavailable,
    refusal_fed_cancelled,
    refusal_future_refusal,
    ending_completed,
    ending_module_error,
    ending_unsubscribed,
    ending_lagged,
    ending_module_restarted,
    ending_not_exposed,
    ending_revoked,
    ending_rotating,
    ending_draining,
    module_error_reserved_code,
    unknown_reason_retained,
    cancel_before_open,
    cancel_after_open,
    cancel_races_peer_end_end_first,
    cancel_races_peer_end_cancel_first,
    cancel_unknown_ignored,
    closed_without_end,
    closed_pending_without_end,
    unnegotiated_subscribe,
    unnegotiated_open,
    unnegotiated_subscription_refused,
    unnegotiated_notice,
    unnegotiated_end,
    unnegotiated_unsubscribe,
    notice_before_open,
    duplicate_live_id,
    reused_ended_id,
    reused_refused_id,
    duplicate_open,
    duplicate_end,
    unknown_id_notice,
    unknown_id_open,
    unknown_id_end,
    unknown_id_refusal,
    post_end_notice,
    end_before_open,
    end_after_refusal,
    open_after_cancel_received,
    end_instead_of_cancel_refusal,
);

// Every transcript in sessions.json has a row in the case table and its own
// replay test above, all in the vectors' order. The case table above says
// what each transcript checks.
#[test]
fn every_sessions_json_transcript_has_a_replay_test() {
    let doc: serde_json::Value = serde_json::from_str(SESSIONS).unwrap();
    let transcripts: Vec<&str> = doc["cases"]
        .as_array()
        .unwrap()
        .iter()
        .map(|transcript| transcript["id"].as_str().unwrap())
        .collect();
    let rows: Vec<&str> = cases().iter().map(|spec| spec.id).collect();
    assert_eq!(transcripts.len(), TRANSCRIPTS, "sessions.json transcripts");
    assert_eq!(rows, transcripts, "the case table follows the vectors' order");
    assert_eq!(REPLAYED, transcripts, "one replay test per transcript");
}

// The bytes of `subscription_refused {fed_bad_call}`, which no transcript can
// produce (their subscribe bodies are valid JSON): a subscribe whose body is
// not JSON is refused with exactly the vector's frame, and the module sees
// nothing.
#[tokio::test]
async fn a_non_json_subscribe_body_is_refused_bad_call_byte_for_byte() {
    let frames = Frames::load();
    let spec = case("bad_call_body", Kind::Exact, PLAIN);
    let mut replay = Replay::start(&spec, true, &frames).await;
    let subscribe = frames.inner("subscribe_empty");
    let header_length = u32::from_le_bytes(subscribe[..4].try_into().unwrap()) as usize;
    let mut frame = subscribe[..4 + header_length].to_vec();
    let body = b"not json";
    frame.extend_from_slice(&(body.len() as u32).to_le_bytes());
    frame.extend_from_slice(body);
    replay.send(&frame).await;
    let written = replay.next().await;
    assert_eq!(
        hex::encode(&written),
        hex::encode(frames.inner("refused_fed_bad_call"))
    );
    replay.assert_quiet().await;
    replay.close_transport().await;
    assert!(replay.routes.requests().is_empty());
    replay.finish();
}
