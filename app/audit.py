"""Access audit trail for ePHI (45 CFR 164.312(b)).

One JSON object per line in a dedicated audit log, separate from the application log.
Records WHO did WHAT to WHICH record, WHEN, and the OUTCOME. Never the PHI itself:
identifiers only (user id, patient id, lab id), no names, SSNs, DOBs or note text.
"""
import json
import logging
from datetime import datetime, timezone

from fastapi import Request

from app import config

_audit = logging.getLogger("audit")
_audit.setLevel(logging.INFO)
_audit.propagate = False  # keep audit events out of the general app log
if not _audit.handlers:
    _handler = logging.FileHandler(config.AUDIT_LOG_PATH)
    _handler.setFormatter(logging.Formatter("%(message)s"))
    _audit.addHandler(_handler)

OUTCOMES = {"allowed", "denied", "not_found", "failure", "success"}


def record(
    event: str,
    outcome: str,
    *,
    request: Request | None = None,
    actor: dict | None = None,
    patient_id: int | None = None,
    resource_id: int | str | None = None,
    detail: str | None = None,
    actor_username: str | None = None,
) -> None:
    assert outcome in OUTCOMES, outcome
    entry = {
        "ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
        "event": event,
        "outcome": outcome,
        "actor_user_id": actor.get("id") if actor else None,
        "actor_role": actor.get("role") if actor else None,
        "actor_username": actor.get("username") if actor else actor_username,
        "patient_id": patient_id,
        "resource_id": resource_id,
        "detail": detail,
        "source_ip": request.client.host if request and request.client else None,
    }
    _audit.info(json.dumps(entry, separators=(",", ":")))
