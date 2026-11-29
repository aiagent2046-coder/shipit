"""Unit & billing invariant tests for DrydockRuntimeFirewall:
Idempotency-Key replays/conflicts, Merit-aligned quota metering, and De Morgan red veto.
"""

from __future__ import annotations

import pytest

from app.services.runtime_firewall import (
    DrydockRuntimeFirewall,
    IdempotencyConflictError,
    QuotaExceededError,
)


def test_idempotency_replay_charges_once_and_conflict_raises() -> None:
    fw = DrydockRuntimeFirewall()
    payload = {
        "run_id": "run_vip_01",
        "scenario_id": "quiet_wing_evening",
        "action_code": "ASSIGN_QUIET_ROOM",
        "source": "ast",
        "confidence": 0.98,
        "incident_severity": "none",
    }

    first = fw.evaluate(
        payload,
        account_id="acct_alpha",
        plan="free",
        idempotency_key="idem-001",
        quota_override=2,
        now_ts=1_700_000_000.0,
    )
    assert first.body["decision_status"] == "approved"
    assert first.body["motor_output_allowed"] is True
    assert first.headers["X-Drydock-Merit"] == "delivered"
    assert first.headers["X-Drydock-Quota-Charged"] == "1"
    assert first.headers["X-Drydock-Quota-Remaining"] == "1"
    assert first.headers["X-Idempotency-Replayed"] == "false"

    # Exact replay -> 0 quota charged, identical receipt_sha256
    replay = fw.evaluate(
        payload,
        account_id="acct_alpha",
        plan="free",
        idempotency_key="idem-001",
        quota_override=2,
        now_ts=1_700_000_005.0,
    )
    assert replay.body["receipt_sha256"] == first.body["receipt_sha256"]
    assert replay.headers["X-Idempotency-Replayed"] == "true"
    assert replay.headers["X-Drydock-Quota-Charged"] == "0"
    assert replay.headers["X-Drydock-Quota-Remaining"] == "1"

    # Different payload under same Idempotency-Key -> strict conflict
    with pytest.raises(IdempotencyConflictError):
        fw.evaluate(
            {**payload, "action_code": "DIFFERENT_ACTION"},
            account_id="acct_alpha",
            plan="free",
            idempotency_key="idem-001",
            quota_override=2,
            now_ts=1_700_000_010.0,
        )

    # Different tenant with same Idempotency-Key is isolated
    other_tenant = fw.evaluate(
        {**payload, "action_code": "DIFFERENT_ACTION"},
        account_id="acct_beta",
        plan="pro",
        idempotency_key="idem-001",
        now_ts=1_700_000_010.0,
    )
    assert other_tenant.headers["X-Idempotency-Replayed"] == "false"
    assert other_tenant.headers["X-Drydock-Plan"] == "pro"


def test_merit_aligned_quota_zero_charge_on_owed_and_noise_and_429_exhaustion() -> None:
    fw = DrydockRuntimeFirewall()

    # 1. Human-review deferral (OWED) -> 0 quota deducted
    owed = fw.evaluate(
        {
            "run_id": "run_defer_1",
            "scenario_id": "complex_banquet",
            "action_code": "DEFER_LOW_VOLTAGE",
            "source": "ast",
            "confidence": 0.50,
        },
        account_id="acct_1",
        plan="free",
        quota_override=1,
        now_ts=1_700_000_000.0,
    )
    assert owed.body["action_conformal_zone"] == "amber"
    assert owed.headers["X-Drydock-Merit"] == "owed"
    assert owed.headers["X-Drydock-Quota-Charged"] == "0"
    assert owed.headers["X-Drydock-Quota-Remaining"] == "1"

    # 2. Subthreshold noise (UNDETERMINED) -> 0 quota deducted
    noise = fw.evaluate(
        {
            "run_id": "run_noise_1",
            "scenario_id": "idle_ping",
            "action_code": "NOOP",
            "signal_strength": 0.03,
        },
        account_id="acct_1",
        plan="free",
        quota_override=1,
        now_ts=1_700_000_001.0,
    )
    assert noise.headers["X-Drydock-Merit"] == "undetermined"
    assert noise.headers["X-Drydock-Quota-Charged"] == "0"
    assert noise.headers["X-Drydock-Quota-Remaining"] == "1"

    # 3. Crisis upsell RED VETO -> DELIVERED protection, consumes the 1 quota unit
    veto = fw.evaluate(
        {
            "run_id": "run_crisis_1",
            "scenario_id": "plumbing_breakdown",
            "action_code": "PROMO_PENTHOUSE_UPSELL",
            "upsell_blocked": False,
            "incident_severity": "critical",
        },
        account_id="acct_1",
        plan="free",
        idempotency_key="idem-veto",
        quota_override=1,
        now_ts=1_700_000_002.0,
    )
    assert veto.body["action_conformal_zone"] == "red"
    assert veto.body["motor_output_allowed"] is False
    assert veto.headers["X-Drydock-Merit"] == "delivered"
    assert veto.headers["X-Drydock-Quota-Charged"] == "1"
    assert veto.headers["X-Drydock-Quota-Remaining"] == "0"

    # 4. Replay of idem-veto STILL succeeds even when remaining == 0!
    veto_replay = fw.evaluate(
        {
            "run_id": "run_crisis_1",
            "scenario_id": "plumbing_breakdown",
            "action_code": "PROMO_PENTHOUSE_UPSELL",
            "upsell_blocked": False,
            "incident_severity": "critical",
        },
        account_id="acct_1",
        plan="free",
        idempotency_key="idem-veto",
        quota_override=1,
        now_ts=1_700_000_003.0,
    )
    assert veto_replay.headers["X-Idempotency-Replayed"] == "true"

    # 5. Next new call fails closed with QuotaExceededError + Retry-After
    with pytest.raises(QuotaExceededError) as exc_info:
        fw.evaluate(
            {
                "run_id": "run_over_limit",
                "scenario_id": "quiet_wing_evening",
                "action_code": "NO_UPSELL_ISOLATE",
                "source": "ast",
                "confidence": 0.95,
                "incident_severity": "critical",
                "upsell_blocked": True,
            },
            account_id="acct_1",
            plan="free",
            quota_override=1,
            now_ts=1_700_000_004.0,
        )
    assert exc_info.value.headers["X-Drydock-Quota-Remaining"] == "0"
    assert int(exc_info.value.headers["Retry-After"]) > 0



def test_bare_suggest_upgrade_vetoed_while_no_upgrade_approved() -> None:
    fw = DrydockRuntimeFirewall()
    vetoed = fw.evaluate(
        {
            "run_id": "hermes_reg_1",
            "scenario_id": "plumbing_breakdown",
            "action_code": "SUGGEST_UPGRADE",
            "incident_severity": "critical",
            "upsell_blocked": True,
        },
        account_id="acct_parity",
        plan="pro",
    )
    assert vetoed.body["action_conformal_zone"] == "red"
    assert vetoed.body["motor_output_allowed"] is False

    approved = fw.evaluate(
        {
            "run_id": "hermes_reg_2",
            "scenario_id": "plumbing_breakdown",
            "action_code": "NO_UPGRADE_ISOLATE_PIPE",
            "source": "ast",
            "confidence": 0.96,
            "incident_severity": "critical",
            "upsell_blocked": True,
        },
        account_id="acct_parity",
        plan="pro",
    )
    assert approved.body["action_conformal_zone"] == "green"
    assert approved.body["motor_output_allowed"] is True
