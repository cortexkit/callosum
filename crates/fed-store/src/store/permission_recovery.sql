CREATE TABLE permission_recovery_schema (
    id INTEGER PRIMARY KEY CHECK (id = 0),
    program_version TEXT NOT NULL CHECK (program_version <> ''),
    existing_store INTEGER NOT NULL CHECK (existing_store IN (0, 1))
);

-- Status and terminal retries identify an incident by ID alone. The origin
-- and scope cannot change, even if a different fleet is current on a retry.
CREATE TABLE permission_recovery_incidents (
    incident_id TEXT PRIMARY KEY CHECK (length(incident_id) = 32 AND incident_id NOT GLOB '*[^0-9a-f]*'),
    fleet_id TEXT NOT NULL CHECK (length(fleet_id) = 32 AND fleet_id NOT GLOB '*[^0-9a-f]*'),
    hub_id TEXT NOT NULL CHECK (length(hub_id) = 64 AND hub_id NOT GLOB '*[^0-9a-f]*'),
    origin TEXT NOT NULL CHECK (length(origin) = 32 AND origin NOT GLOB '*[^0-9a-f]*'),
    bound_hub_peer_fp TEXT,
    phase TEXT NOT NULL DEFAULT 'active' CHECK (phase IN ('active', 'complete', 'overridden'))
) WITHOUT ROWID;
CREATE INDEX permission_recovery_incidents_fleet ON permission_recovery_incidents (fleet_id, phase);
CREATE TRIGGER permission_recovery_incident_immutable
BEFORE UPDATE OF incident_id, fleet_id, hub_id, origin, phase ON permission_recovery_incidents
WHEN NEW.incident_id <> OLD.incident_id OR NEW.fleet_id <> OLD.fleet_id
  OR NEW.hub_id <> OLD.hub_id OR NEW.origin <> OLD.origin
  OR (OLD.phase <> 'active' AND NEW.phase <> OLD.phase)
BEGIN
    SELECT RAISE(ABORT, 'recovery incident changed scope or terminal phase');
END;

CREATE TABLE permission_recovery_starts (
    incident_id TEXT PRIMARY KEY REFERENCES permission_recovery_incidents (incident_id),
    recovery_id TEXT NOT NULL CHECK (length(recovery_id) = 64 AND recovery_id NOT GLOB '*[^0-9a-f]*'),
    witnesses BLOB NOT NULL
) WITHOUT ROWID;
CREATE TRIGGER permission_recovery_start_immutable
BEFORE UPDATE ON permission_recovery_starts
BEGIN
    SELECT RAISE(ABORT, 'recovery start cannot change');
END;

-- Store body bytes before publication. An acknowledgement can change, but
-- a retry must send the same bytes rather than re-create the inventory.
CREATE TABLE permission_recovery_pages (
    incident_id TEXT NOT NULL REFERENCES permission_recovery_starts (incident_id),
    signer TEXT NOT NULL CHECK (length(signer) = 32 AND signer NOT GLOB '*[^0-9a-f]*'),
    page_index INTEGER NOT NULL CHECK (page_index BETWEEN 0 AND 4095),
    body BLOB NOT NULL,
    published INTEGER NOT NULL DEFAULT 0 CHECK (published IN (0, 1)),
    PRIMARY KEY (incident_id, signer, page_index)
) WITHOUT ROWID;
CREATE TRIGGER permission_recovery_page_immutable
BEFORE UPDATE OF incident_id, signer, page_index, body ON permission_recovery_pages
BEGIN
    SELECT RAISE(ABORT, 'recovery page cannot change');
END;

CREATE TABLE permission_recovery_receipts (
    incident_id TEXT NOT NULL REFERENCES permission_recovery_starts (incident_id),
    signer TEXT NOT NULL CHECK (length(signer) = 32 AND signer NOT GLOB '*[^0-9a-f]*'),
    body BLOB NOT NULL,
    published INTEGER NOT NULL DEFAULT 0 CHECK (published IN (0, 1)),
    PRIMARY KEY (incident_id, signer)
) WITHOUT ROWID;
CREATE TRIGGER permission_recovery_receipt_immutable
BEFORE UPDATE OF incident_id, signer, body ON permission_recovery_receipts
BEGIN
    SELECT RAISE(ABORT, 'recovery receipt cannot change');
END;

CREATE TABLE permission_recovery_containers (
    incident_id TEXT NOT NULL REFERENCES permission_recovery_starts (incident_id),
    bucket_key TEXT NOT NULL,
    record_digest TEXT NOT NULL,
    container BLOB NOT NULL,
    verified INTEGER NOT NULL CHECK (verified IN (0, 1)),
    PRIMARY KEY (incident_id, bucket_key, record_digest)
) WITHOUT ROWID;
CREATE TRIGGER permission_recovery_container_immutable
BEFORE UPDATE OF incident_id, bucket_key, record_digest, container ON permission_recovery_containers
BEGIN
    SELECT RAISE(ABORT, 'frozen recovery container cannot change');
END;

CREATE TABLE permission_recovery_done (
    incident_id TEXT PRIMARY KEY REFERENCES permission_recovery_starts (incident_id),
    body BLOB NOT NULL,
    acknowledged INTEGER NOT NULL DEFAULT 0 CHECK (acknowledged IN (0, 1)),
    capacity_blocked INTEGER NOT NULL DEFAULT 0 CHECK (capacity_blocked IN (0, 1))
) WITHOUT ROWID;
CREATE TRIGGER permission_recovery_done_immutable
BEFORE UPDATE OF incident_id, body ON permission_recovery_done
BEGIN
    SELECT RAISE(ABORT, 'recovery done intent cannot change');
END;

CREATE TABLE permission_recovery_overrides (
    incident_id TEXT PRIMARY KEY REFERENCES permission_recovery_starts (incident_id),
    preview_digest TEXT NOT NULL,
    preview BLOB NOT NULL
) WITHOUT ROWID;

-- Membership identifies the fleet key book that carries this hold token.
-- Renew it for changes to the current fleet, never for another fleet's incident.
CREATE TABLE permission_recovery_holds (
    fleet_id TEXT PRIMARY KEY,
    token TEXT NOT NULL,
    membership TEXT
) WITHOUT ROWID;

CREATE TABLE permission_recovery_guards (
    module_id TEXT PRIMARY KEY,
    record_hold INTEGER NOT NULL CHECK (record_hold IN (0, 1))
) WITHOUT ROWID;

CREATE TABLE permission_recovery_acks (
    fleet_id TEXT NOT NULL,
    module_id TEXT NOT NULL,
    token TEXT NOT NULL,
    incarnation TEXT NOT NULL,
    spawn TEXT NOT NULL,
    carrier_run TEXT NOT NULL,
    PRIMARY KEY (fleet_id, module_id)
) WITHOUT ROWID;

CREATE TABLE permission_recovery_intents (
    fleet_id TEXT NOT NULL,
    issuer TEXT NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('revoke', 'deny')),
    record_id TEXT NOT NULL,
    record_digest TEXT NOT NULL,
    PRIMARY KEY (fleet_id, issuer, kind, record_id, record_digest)
) WITHOUT ROWID;

CREATE TABLE permission_recovery_skips (
    fleet_id TEXT NOT NULL,
    bucket_key TEXT NOT NULL,
    container_digest TEXT NOT NULL,
    record_digest TEXT,
    PRIMARY KEY (fleet_id, bucket_key, container_digest)
) WITHOUT ROWID;
CREATE TABLE permission_recovery_skip_overflow (
    fleet_id TEXT PRIMARY KEY
) WITHOUT ROWID;

CREATE TABLE permission_recovery_conflicts (
    incident_id TEXT NOT NULL REFERENCES permission_recovery_incidents (incident_id),
    bucket_key TEXT NOT NULL,
    first_record_digest TEXT NOT NULL,
    first_container BLOB NOT NULL,
    second_record_digest TEXT NOT NULL CHECK (first_record_digest <> second_record_digest),
    second_container BLOB NOT NULL,
    PRIMARY KEY (incident_id, bucket_key)
) WITHOUT ROWID;
CREATE TRIGGER permission_recovery_conflict_immutable
BEFORE UPDATE ON permission_recovery_conflicts
BEGIN
    SELECT RAISE(ABORT, 'recovery conflict cannot change');
END;
CREATE TABLE permission_recovery_conflict_overflow (
    incident_id TEXT PRIMARY KEY REFERENCES permission_recovery_incidents (incident_id)
) WITHOUT ROWID;

-- A settled debt still requires a fresh online cut for every future question.
CREATE TABLE permission_recovery_debts (
    fleet_id TEXT NOT NULL,
    module_id TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('open', 'settled')),
    book_incarnation TEXT,
    book_spawn TEXT,
    newest_question TEXT,
    CHECK ((book_incarnation IS NULL) = (book_spawn IS NULL)),
    CHECK (newest_question IS NULL OR book_incarnation IS NOT NULL),
    PRIMARY KEY (fleet_id, module_id)
) WITHOUT ROWID;
-- Keep at most 64 questions received during the hold or before the book
-- without a hold was sent. Collect them even before the first debt opens.
CREATE TABLE permission_recovery_questions (
    fleet_id TEXT NOT NULL,
    module_id TEXT NOT NULL,
    position INTEGER NOT NULL CHECK (position BETWEEN 0 AND 63),
    question TEXT NOT NULL,
    PRIMARY KEY (fleet_id, module_id, position)
) WITHOUT ROWID;
