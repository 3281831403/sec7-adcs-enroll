"""Public smoke tests for certificate enrollment handling."""

from __future__ import annotations

import pytest

from adcsenroll import (
    approve_request,
    deny_request,
    evaluate_policy,
    issue_certificate,
    parse_request,
    request_status,
    resolve_template,
    submit_request,
)

CLIENT_AUTH = "1.3.6.1.5.5.7.3.2"
SERVER_AUTH = "1.3.6.1.5.5.7.3.1"

TEMPLATES = {
    "User": {
        "oid": "1.3.6.1.4.1.311.21.8.1",
        "eku": [CLIENT_AUTH],
        "san": "optional",
        "agent_allowed": False,
        "max_validity_days": 397,
    },
    "Machine": {
        "oid": "1.3.6.1.4.1.311.21.8.2",
        "eku": [SERVER_AUTH, CLIENT_AUTH],
        "san": "optional",
        "agent_allowed": True,
        "max_validity_days": 825,
    },
}


def request(**overrides):
    base = {
        "template": "User",
        "subject": "CN=Ada,DC=example",
        "requester": "EXAMPLE\\ada",
        "sans": [],
        "eku": [CLIENT_AUTH],
        "validity_days": 365,
        "agent": None,
        "challenge": None,
    }
    base.update(overrides)
    return parse_request(base)


def fresh_state():
    return {"next_id": 1, "requests": {}}


def test_requests_are_normalised_and_sans_are_structured():
    parsed = request(sans=[{"type": "upn", "value": "ada@example.com"}])

    assert parsed["sans"] == [{"type": "upn", "value": "ada@example.com", "critical": False}]
    assert parsed["validity_days"] == 365

    with pytest.raises(ValueError):
        request(sans=["ada@example.com"])
    with pytest.raises(ValueError):
        request(sans=[{"type": "other", "value": "x"}])
    with pytest.raises(ValueError):
        request(validity_days=0)
    with pytest.raises(ValueError):
        request(validity_days=True)
    with pytest.raises(ValueError):
        request(eku=["not-an-oid", ""])


def test_templates_resolve_by_name_or_oid_and_unknown_names_fail():
    assert resolve_template("user", TEMPLATES)["name"] == "User"
    assert resolve_template("USER", TEMPLATES)["name"] == "User"
    assert resolve_template("1.3.6.1.4.1.311.21.8.2", TEMPLATES)["name"] == "Machine"
    assert resolve_template("Machine", TEMPLATES)["max_validity_days"] == 825

    with pytest.raises(ValueError):
        resolve_template("Nobody", TEMPLATES)
    with pytest.raises(ValueError):
        resolve_template("", TEMPLATES)


def test_policy_checks_eku_validity_and_san_criticality():
    template = evaluate_policy(request(), TEMPLATES)
    assert template["name"] == "User"

    assert evaluate_policy(request(template="Machine", eku=[SERVER_AUTH, CLIENT_AUTH]), TEMPLATES)[
        "name"
    ] == "Machine"
    assert evaluate_policy(request(template="Machine", eku=[CLIENT_AUTH]), TEMPLATES)["name"] == "Machine"

    with pytest.raises(ValueError):
        evaluate_policy(request(eku=[SERVER_AUTH]), TEMPLATES)
    with pytest.raises(ValueError):
        evaluate_policy(request(validity_days=500), TEMPLATES)
    with pytest.raises(ValueError):
        evaluate_policy(
            request(sans=[{"type": "dns", "value": "ada.example", "critical": True}]), TEMPLATES
        )


def test_submission_is_queued_once_and_approved_before_issue():
    state = fresh_state()
    first = submit_request(state, request(), TEMPLATES, now=100)

    assert first["request_id"] == 1
    assert first["status"] == "pending"
    assert first["history"] == [{"status": "pending", "at": 100}]

    again = submit_request(state, request(), TEMPLATES, now=110)
    assert again["request_id"] == 1
    assert len(state["requests"]) == 1
    assert state["next_id"] == 2

    other = submit_request(state, request(subject="CN=Grace,DC=example"), TEMPLATES, now=115)
    assert other["request_id"] == 2

    approved = approve_request(state, 1, now=120)
    assert approved["status"] == "approved"
    issued = issue_certificate(state, 1, now=130)
    assert issued["status"] == "issued"
    assert issued["serial"] == "00000001"
    assert request_status(state, 1)["status"] == "issued"


def test_dispositions_are_ordered_and_terminal():
    state = fresh_state()
    submit_request(state, request(), TEMPLATES, now=10)

    with pytest.raises(ValueError):
        issue_certificate(state, 1, now=20)

    denied = deny_request(state, 1, now=30, reason="policy")
    assert denied["status"] == "denied"
    with pytest.raises(ValueError):
        approve_request(state, 1, now=40)
    with pytest.raises(ValueError):
        deny_request(state, 1, now=50)

    second = submit_request(state, request(subject="CN=Grace,DC=example"), TEMPLATES, now=60)
    assert second["request_id"] == 2
    approve_request(state, 2, now=70)
    issue_certificate(state, 2, now=80)
    with pytest.raises(ValueError):
        deny_request(state, 2, now=90)