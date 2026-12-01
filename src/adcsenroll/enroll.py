"""AD CS style enrollment requests: policy checks and disposition handling.

The module covers a certificate authority front end: request normalisation,
template resolution by name or object identifier, policy evaluation against the
template, and the disposition state machine that moves a request from pending
to approved and issued, or to denied.
"""

from __future__ import annotations

import copy
import hashlib
import json

_SAN_TYPES = ("dns", "upn", "email", "ip")
_TERMINAL = ("issued", "denied")

STAGES = ("request", "template", "policy", "disposition", "emit")


class _Reject(ValueError):
    """ValueError carrying the pipeline stage and a stable reason name."""

    def __init__(self, stage, message=""):
        super().__init__(message or stage)
        self.stage = stage
        self.reason = stage


def _bad(stage, message=""):
    return _Reject(stage, message)


def _text(value, label):
    if not isinstance(value, str) or not value:
        raise _bad("request", f"{label} must be non empty text")
    return value


def parse_request(raw):
    """Normalise an enrollment request mapping."""
    if not isinstance(raw, dict):
        raise ValueError("request must be a mapping")
    template = _text(raw.get("template"), "template")
    subject = _text(raw.get("subject"), "subject")
    requester = _text(raw.get("requester"), "requester")
    sans = raw.get("sans") or []
    if not isinstance(sans, list):
        raise _bad("request", "sans must be an array")
    normalised_sans = []
    for san in sans:
        if not isinstance(san, dict):
            raise _bad("request", "san entries must be structured mappings")
        kind = san.get("type")
        if kind not in _SAN_TYPES:
            raise _bad("request", "san type is not supported")
        value = _text(san.get("value"), "san value")
        critical = san.get("critical", False)
        if not isinstance(critical, bool):
            raise _bad("request", "san criticality must be a boolean")
        normalised_sans.append({"type": kind, "value": value, "critical": critical})
    eku = raw.get("eku")
    if (
        not isinstance(eku, list)
        or not eku
        or any(not isinstance(oid, str) or not oid for oid in eku)
    ):
        raise _bad("request", "eku must be a non empty array of object identifiers")
    days = raw.get("validity_days", 365)
    if isinstance(days, bool) or not isinstance(days, int) or days <= 0:
        raise _bad("request", "validity days must be a positive integer")
    agent = raw.get("agent")
    if agent is not None:
        agent = _text(agent, "agent")
    challenge = raw.get("challenge")
    if challenge is not None:
        challenge = _text(challenge, "challenge")
    return {
        "template": template,
        "subject": subject,
        "requester": requester,
        "sans": normalised_sans,
        "eku": list(eku),
        "validity_days": days,
        "agent": agent,
        "challenge": challenge,
    }


def resolve_template(value, templates):
    """Resolve a template by name (case insensitive) or by object identifier."""
    if not isinstance(templates, dict) or not templates:
        raise ValueError("templates must be a non empty mapping")
    wanted = _text(value, "template")

    def _resolved(name, template):
        return {
            "name": name,
            "oid": template["oid"],
            "eku": list(template.get("eku", ())),
            "san": template.get("san", "optional"),
            "agent_allowed": bool(template.get("agent_allowed", False)),
            "max_validity_days": int(template.get("max_validity_days", 365)),
        }

    lowered = wanted.lower()
    for name, template in templates.items():
        if lowered == name.lower():
            return _resolved(name, template)
    for name, template in templates.items():
        if template.get("oid") == wanted:
            return _resolved(name, template)
    raise _bad("template", "unknown template")


def evaluate_policy(request, templates, policy=None):
    """Check a request against its template and the authority policy."""
    policy = policy or {}
    if not isinstance(policy, dict):
        raise ValueError("policy must be a mapping")
    template = resolve_template(request["template"], templates)
    allowed = policy.get("allowed_templates")
    if allowed and template["name"] not in allowed:
        raise _bad("policy", "template is not allowed for this authority")
    if template["san"] == "required" and not request["sans"]:
        raise _bad("policy", "template requires a subject alternative name")
    if template["san"] == "forbidden" and request["sans"]:
        raise _bad("policy", "template forbids subject alternative names")
    for san in request["sans"]:
        if san["type"] not in _SAN_TYPES:
            raise _bad("policy", "san type is not supported")
        if san.get("critical"):
            raise _bad("policy", "subject alternative names must not be critical")
    for oid in request["eku"]:
        if oid not in template["eku"]:
            raise _bad("policy", "requested eku is not in the template")
    if request["validity_days"] > template["max_validity_days"]:
        raise _bad("policy", "validity exceeds the template maximum")
    if request["agent"] and not template["agent_allowed"]:
        raise _bad("policy", "template does not allow agent enrollment")
    if policy.get("require_challenge") and not request["challenge"]:
        raise _bad("policy", "challenge password is required")
    return template


def _fingerprint(request):
    payload = json.dumps(
        {
            "template": request["template"].lower(),
            "subject": request["subject"],
            "sans": sorted(
                (san["type"], san["value"], san["critical"]) for san in request["sans"]
            ),
            "eku": sorted(request["eku"]),
            "validity_days": request["validity_days"],
            "requester": request["requester"],
            "agent": request["agent"],
        },
        sort_keys=True,
        default=str,
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]


def _entry(state, request_id):
    if not isinstance(state, dict) or not isinstance(state.get("requests"), dict):
        raise ValueError("state must carry a request table")
    entry = state["requests"].get(request_id)
    if not isinstance(entry, dict):
        raise _bad("disposition", "unknown request id")
    return entry


def submit_request(state, request, templates, policy=None, now=0):
    """Queue a request, reusing the pending one for an identical submission."""
    template = evaluate_policy(request, templates, policy)
    fingerprint = _fingerprint(request)
    if not isinstance(state, dict) or not isinstance(state.get("requests"), dict):
        raise ValueError("state must carry a request table")
    for existing in state["requests"].values():
        if (
            isinstance(existing, dict)
            and existing.get("fingerprint") == fingerprint
            and existing.get("status") not in _TERMINAL
        ):
            return copy.deepcopy(existing)
    identifier = state["next_id"]
    entry = {
        "request_id": identifier,
        "status": "pending",
        "fingerprint": fingerprint,
        "template": template["name"],
        "subject": request["subject"],
        "submitted_at": now,
        "history": [{"status": "pending", "at": now}],
    }
    state["requests"][identifier] = entry
    state["next_id"] = identifier + 1
    return copy.deepcopy(entry)


def approve_request(state, request_id, now=0, approver="ca"):
    """Move a pending request to approved."""
    entry = _entry(state, request_id)
    if entry["status"] != "pending":
        raise _bad("disposition", "only a pending request can be approved")
    if not isinstance(approver, str) or not approver:
        raise _bad("disposition", "approver must be non empty text")
    entry["status"] = "approved"
    entry["approved_by"] = approver
    entry["history"].append({"status": "approved", "at": now})
    return copy.deepcopy(entry)


def issue_certificate(state, request_id, now=0, serial=None):
    """Move an approved request to issued."""
    entry = _entry(state, request_id)
    if entry["status"] != "approved":
        raise _bad("disposition", "only an approved request can be issued")
    entry["status"] = "issued"
    entry["issued_at"] = now
    entry["serial"] = serial or f"{request_id:08x}"
    entry["history"].append({"status": "issued", "at": now})
    return copy.deepcopy(entry)


def deny_request(state, request_id, now=0, reason="denied"):
    """Deny a pending request."""
    entry = _entry(state, request_id)
    if entry["status"] != "pending":
        raise _bad("disposition", "only a pending request can be denied")
    if not isinstance(reason, str) or not reason:
        raise _bad("disposition", "reason must be non empty text")
    entry["status"] = "denied"
    entry["denied_reason"] = reason
    entry["history"].append({"status": "denied", "at": now})
    return copy.deepcopy(entry)


def request_status(state, request_id):
    """Return a detached copy of one request entry."""
    return copy.deepcopy(_entry(state, request_id))