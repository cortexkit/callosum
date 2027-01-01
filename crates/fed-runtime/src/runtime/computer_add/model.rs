use super::*;

#[derive(Clone, Copy, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Step {
    Asking,
    Deciding,
    Approving,
    Added,
    TakingBack,
    TakenBack,
    Failed,
}

#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
pub(super) struct Network {
    pub kind: NetworkKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub city: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub country: Option<String>,
}

#[derive(Clone, Copy, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum NetworkKind {
    Same,
    Other,
}

impl NetworkKind {
    pub fn decision(self) -> DecisionNetwork {
        match self {
            Self::Same => DecisionNetwork::Same,
            Self::Other => DecisionNetwork::Other,
        }
    }
}

impl From<cloud::Network> for Network {
    fn from(value: cloud::Network) -> Self {
        match value {
            cloud::Network::Same => Self {
                kind: NetworkKind::Same,
                city: None,
                country: None,
            },
            cloud::Network::Other { city, country } => Self {
                kind: NetworkKind::Other,
                city: city.map(|value| fed_core::pairing::display_safe(&value)),
                country: country.map(|value| fed_core::pairing::display_safe(&value)),
            },
        }
    }
}

#[derive(Clone, Deserialize, Serialize)]
pub(super) struct By {
    pub name: String,
    pub this_computer: bool,
}

#[derive(Clone, Deserialize, Serialize)]
pub(super) struct Row {
    pub request: String,
    pub step: Step,
    /// The new computer, as `devices_read` names it. Its name is its own choice.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<String>,
    pub name: String,
    pub platform: cloud::Platform,
    pub in_account: bool,
    pub approved_by: By,
    pub network: Network,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ends_at_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub works_at_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub approved_at_ms: Option<u64>,
    pub can_take_back: bool,
    pub waiting_there: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub computers: Option<Vec<ComputerRow>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub replaces: Option<NamedFingerprint>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub causes: Option<Value>,
}

impl Row {
    pub fn set_step(&mut self, step: Step) {
        self.step = step;
        if step != Step::Asking {
            self.ends_at_ms = None;
        }
    }

    pub fn fail(&mut self, reason: &str) {
        self.set_step(Step::Failed);
        self.reason = Some(reason.to_owned());
        self.message = Some(words::sentence(reason).to_owned());
        self.causes = Some(value(words::causes(reason)));
        self.can_take_back = false;
    }

    pub fn from_add(add: &cloud::AddView, device: &str) -> Self {
        use cloud::AddState;
        let mut row = Self {
            request: add.request_id.clone(),
            step: Step::Added,
            fingerprint: fingerprint(&add.device_id),
            name: fed_core::pairing::display_safe(&add.name),
            platform: add.platform,
            in_account: false,
            approved_by: By {
                name: fed_core::pairing::display_safe(&add.approved_by.name),
                this_computer: add.approved_by.device_id == device,
            },
            network: Network {
                kind: if add.network == DecisionNetwork::Same {
                    NetworkKind::Same
                } else {
                    NetworkKind::Other
                },
                city: None,
                country: None,
            },
            ends_at_ms: None,
            works_at_ms: Some(add.works_at_ms),
            approved_at_ms: Some(add.approved_at_ms),
            can_take_back: matches!(add.state, AddState::Waiting | AddState::Ready),
            waiting_there: add.state == AddState::Joined,
            computers: None,
            replaces: None,
            reason: None,
            message: None,
            causes: None,
        };
        match add.state {
            AddState::Cancelled => row.set_step(Step::TakenBack),
            AddState::Expired => row.fail("ended"),
            _ => {}
        }
        row
    }
}

pub(super) fn fingerprint(device_key: &str) -> Option<String> {
    PublicKey::from_hex(device_key)
        .ok()
        .map(|key| key.fingerprint())
}

#[derive(Clone, Deserialize, Serialize)]
pub(super) struct NamedFingerprint {
    pub fingerprint: String,
    pub name: String,
}

#[derive(Clone, Deserialize, Serialize)]
pub(super) struct ComputerRow {
    #[serde(flatten)]
    pub named: NamedFingerprint,
    pub connected: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub introduction: Option<Introduction>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub link: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

#[derive(Clone, Copy, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Introduction {
    Accepted,
    AsksThere,
}

#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
pub(super) struct Computer {
    pub paired: exchange::PairedComputer,
    pub generation: u64,
    pub introduction: Option<Introduction>,
}

#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
pub(super) struct Review {
    pub about: exchange::AboutNewComputer,
    pub network: Network,
    pub computers: Vec<Computer>,
    pub replaces: Option<Computer>,
}

#[derive(Clone, Deserialize, Serialize)]
pub(super) struct Saved {
    pub row: Option<Row>,
    pub work: Work,
}

#[derive(Clone, Deserialize, Serialize)]
pub(super) enum Work {
    Exchange,
    Decline,
    Approve(Approved),
    Introduce(Approved),
    Linked(Approved),
    TakeBack(Option<CancelPins>),
    Done,
}

#[derive(Clone, Copy)]
pub(super) enum InFlight {
    Exchange,
    Decline,
    Approve,
    TakeBack,
}

impl InFlight {
    pub fn matches(self, work: &Work) -> bool {
        matches!(
            (self, work),
            (Self::Exchange, Work::Exchange)
                | (Self::Decline, Work::Decline)
                | (Self::Approve, Work::Approve(_))
                | (Self::TakeBack, Work::TakeBack(_))
        )
    }
}

#[derive(Clone, Deserialize, Serialize)]
pub(super) struct Approved {
    pub id: [u8; 16],
    pub run: [u8; 32],
    pub m0_sha256: [u8; 32],
    pub request_ends_at_ms: u64,
    pub review: Review,
}

#[derive(Clone, Deserialize, Serialize)]
pub(super) struct CancelPins {
    pub device: String,
    pub m0_sha256: String,
    pub fingerprint: String,
}
