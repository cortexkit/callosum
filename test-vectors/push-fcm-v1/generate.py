#!/usr/bin/env python3
"""Write the samples for Android alerts (docs/push-wire.md 3.1, 3.2, 4.1a, 4.3b).

The rules are written here a second time, independent of the push service, which
must produce the same results. `--check` compares the committed files instead of
writing them.
"""
import base64
import hashlib
import json
import pathlib
import sys

HERE = pathlib.Path(__file__).parent
NOW = 1_800_000_000_000
PHONE = "42" * 32
FID = "cSyntheticInstallation-ID_01"
SEAL = "5e" * 16
WEEK = 604_800
ALERTS = ["delivery", "thread_update", "room_mention", "notice", "notice_summary"]


def sealed(size):
    """Version byte 2 and filler; not a ciphertext that a phone could open."""
    return base64.b64encode(b"\x02" + bytes(size - 1)).decode()


def submit(kind, level="active", collapse="ask_synthetic1", size=121, **more):
    return {
        "x25519_pubkey_hex": PHONE,
        "environment": "fcm",
        "sealed_payload_base64": sealed(size),
        "kind": kind,
        "collapse_id": collapse,
        "interruption_level": level,
        **more,
    }


def message(data, silent=False, ttl=WEEK):
    return {
        "message": {
            "fid": FID,
            "data": data,
            "android": {"priority": "NORMAL" if silent else "HIGH", "ttl": f"{ttl}s"},
        }
    }


def alert(name, request):
    kind = request["kind"]
    ttl = WEEK
    if kind == "confirmation_waiting":
        ttl = max(1, (int(request["expires_at_ms"]) - NOW) // 1000)
    data = {
        "v": "1",
        "kind": kind,
        "level": request["interruption_level"],
        "id": request["collapse_id"],
        "cks": request["sealed_payload_base64"],
    }
    sent = message(data, kind in ("retraction", "resolved"), ttl)
    size = len(json.dumps(sent, separators=(",", ":")).encode())
    assert size <= 4096, (name, size)
    return {"name": name, "now_ms": str(NOW), "submit": request, "google_request": sent}


def messages():
    cases = [alert(kind, submit(kind)) for kind in ALERTS]
    cases += [
        alert("time_sensitive", submit("delivery", "time-sensitive")),
        alert("largest_sealed_payload", submit("delivery", size=2105, collapse="x" * 64)),
        alert("retraction", submit("retraction")),
        alert("resolved", submit("resolved")),
    ]
    for name, left in [
        ("confirmation_five_minutes", 300_000),
        ("confirmation_seconds_round_down", 61_999),
        ("confirmation_last_second", 400),
    ]:
        request = submit(
            "confirmation_waiting", "time-sensitive", expires_at_ms=str(NOW + left)
        )
        cases.append(alert(name, request))
    notice = {"v": "1", "server_notice": "device-approval-v1", "id": "01JZZZZZZZZZZZZZZZZZZZZZZZ"}
    cases.append(
        {"name": "account_notice", "now_ms": str(NOW), "google_request": message(notice)}
    )
    return cases


def routes():
    def register(name, token, status, body, environment="fcm", credential=True, stored=None):
        return {
            "name": name,
            "service_has_google_credential": credential,
            "request": {
                "method": "POST",
                "path": "/v1/push/route",
                "body": {
                    "environment": environment,
                    "platform_token": token,
                    "seal_key_fingerprint": SEAL,
                },
            },
            "status": status,
            "reply": body,
            "stored_token": stored,
        }

    def delete(name, before, after, environment="fcm"):
        return {
            "name": name,
            "routes_before": before,
            "request": {
                "method": "DELETE",
                "path": "/v1/push/route",
                "body": {"environment": environment},
            },
            "status": 200,
            "reply": {"ok": True},
            "routes_after": after,
        }

    ok, bad = {"ok": True}, {"error": "bad_platform_token"}
    return {
        "register": [
            register("accepted_case_is_kept", FID, 200, ok, stored=FID),
            register("one_character", "a", 200, ok, stored="a"),
            register("256_characters", "a" * 256, 200, ok, stored="a" * 256),
            register("257_characters", "a" * 257, 400, bad),
            register("colon_of_an_old_registration_token", "abc:def", 400, bad),
            register("no_credential_yet", FID, 400, {"error": "bad_environment"}, credential=False),
            register("wrong_spelling", FID, 400, {"error": "bad_environment"}, environment="FCM"),
        ],
        "delete": [
            delete("own_route", ["fcm"], []),
            delete("no_such_route", [], []),
            delete("only_that_issuer", ["production", "sandbox"], ["production"], "sandbox"),
        ],
    }


def answers():
    def google(status, state=None, code=None):
        if status == 200:
            return {"status": 200, "body": {"name": "projects/synthetic/messages/1"}}
        error = {"code": status, "message": "synthetic", "status": state}
        if code:
            kind = "type.googleapis.com/google.firebase.fcm.v1.FcmError"
            error["details"] = [{"@type": kind, "errorCode": code}]
        return {"status": status, "body": {"error": error}}

    def case(name, answer, reply, route="kept", same=True, registered=NOW - 1):
        return {
            "name": name,
            "sent_at_ms": str(NOW),
            "stored_route_is_still_the_sent_one": same,
            "stored_registered_at_ms": str(registered),
            "google": answer,
            "reply": reply,
            "route": route,
        }

    def refused(error, retryable=False, status=None):
        reply = {"ok": False, "error": error, "retryable": retryable}
        return reply if status is None else {**reply, "observed_status": status}

    gone = google(404, "NOT_FOUND", "UNREGISTERED")
    kept = refused("upstream_rejected", status=404)
    return [
        case("accepted", google(200), {"ok": True}),
        case("unregistered", gone, refused("no_route"), "deleted"),
        case("unregistered_but_replaced", gone, kept, same=False),
        case("unregistered_but_registered_again", gone, kept, registered=NOW),
        case("not_found_without_the_code", google(404, "NOT_FOUND"), kept),
        case(
            "sender_id_mismatch",
            google(403, "PERMISSION_DENIED", "SENDER_ID_MISMATCH"),
            refused("token_rejected", status=403),
        ),
        case(
            "permission_denied",
            google(403, "PERMISSION_DENIED"),
            refused("upstream_rejected", status=403),
        ),
        case(
            "invalid_argument",
            google(400, "INVALID_ARGUMENT", "INVALID_ARGUMENT"),
            refused("upstream_rejected", status=400),
        ),
        case(
            "unauthenticated",
            google(401, "UNAUTHENTICATED", "THIRD_PARTY_AUTH_ERROR"),
            refused("upstream_rejected", status=401),
        ),
        case(
            "quota_exceeded",
            google(429, "RESOURCE_EXHAUSTED", "QUOTA_EXCEEDED"),
            refused("upstream_unavailable", True, 429),
        ),
        case(
            "unavailable",
            google(503, "UNAVAILABLE", "UNAVAILABLE"),
            refused("upstream_unavailable", True, 503),
        ),
        case("unreadable_body", {"status": 404, "text": "<html>"}, kept),
        case("unreachable", {"unreachable": True}, refused("upstream_unavailable", True)),
        case("no_answer_in_time", {"timeout": True}, refused("upstream_indeterminate", True)),
    ]


files = {
    name: json.dumps(value, indent=2) + "\n"
    for name, value in [
        ("answers.json", answers()),
        ("messages.json", messages()),
        ("routes.json", routes()),
    ]
}
digests = {name: text.encode() for name, text in files.items()}
# Written by hand, or sealed once with random keys.
for name in ("README.md", "reader.json"):
    digests[name] = (HERE / name).read_bytes()
files["SHA256SUMS"] = "".join(
    f"{hashlib.sha256(data).hexdigest()}  {name}\n" for name, data in sorted(digests.items())
)
if "--check" in sys.argv[1:]:
    wrong = [n for n, text in files.items() if (HERE / n).read_text("utf-8") != text]
    sys.exit(f"differs from generate.py: {', '.join(wrong)}" if wrong else 0)
for name, text in files.items():
    (HERE / name).write_bytes(text.encode())
