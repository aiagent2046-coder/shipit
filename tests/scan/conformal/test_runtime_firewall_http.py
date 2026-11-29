"""End-to-end FastAPI HTTP tests for POST /v1/runtime/guard covering Bearer auth,
_json_object_body 422 guards, Idempotency-Key headers/409, and Merit quota 429 headers.
"""

from __future__ import annotations

from unittest.mock import AsyncMock, patch

from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.routes.accounts import router as accounts_router
from app.routes.dependencies import get_account_repo
from app.services.runtime_firewall import (
    DrydockRuntimeFirewall,
    _reset_runtime_firewall_cache,
)


def _make_client() -> TestClient:
    app = FastAPI()
    app.include_router(accounts_router)
    app.dependency_overrides[get_account_repo] = lambda: object()
    return TestClient(app)


def test_http_runtime_guard_auth_validation_idempotency_and_headers() -> None:
    _reset_runtime_firewall_cache()
    client = _make_client()

    # 1. Unauthenticated caller -> 401 fail-closed
    with patch("app.foundation.accounts.resolve_account", new=AsyncMock(return_value=None)):
        unauth = client.post("/v1/runtime/guard", json={"run_id": "r1"})
        assert unauth.status_code == 401
        assert unauth.json()["detail"]["reason"] == "unauthorized"

    mock_pro = {"id": "acct_pro_77", "tier": "pro"}
    with patch("app.foundation.accounts.resolve_account", new=AsyncMock(return_value=mock_pro)):
        # 2. Non-object JSON body -> 422 via _json_object_body
        bad_shape = client.post(
            "/v1/runtime/guard",
            headers={"Authorization": "Bearer sk_test_pro"},
            json=["not", "an", "object"],
        )
        assert bad_shape.status_code == 422
        assert bad_shape.json()["detail"]["reason"] == "invalid_json"

        # 3. Approved AST habit -> 200, X-Drydock-Quota-Charged=1, Remaining=4999
        payload = {
            "run_id": "stay_0042",
            "scenario_id": "quiet_wing_evening",
            "action_code": "ASSIGN_QUIET_WING",
            "source": "ast",
            "confidence": 0.98,
            "incident_severity": "none",
        }
        first = client.post(
            "/v1/runtime/guard",
            headers={
                "Authorization": "Bearer sk_test_pro",
                "Idempotency-Key": "http-idem-42",
            },
            json=payload,
        )
        assert first.status_code == 200
        assert first.headers["X-Drydock-Plan"] == "pro"
        assert first.headers["X-Drydock-Merit"] == "delivered"
        assert first.headers["X-Drydock-Quota-Charged"] == "1"
        assert first.headers["X-Drydock-Quota-Limit"] == "5000"
        assert first.headers["X-Drydock-Quota-Remaining"] == "4999"
        assert first.headers["X-Idempotency-Key"] == "http-idem-42"
        assert first.headers["X-Idempotency-Replayed"] == "false"

        # 4. Exact retry with same Idempotency-Key -> Replayed=true, Charged=0, Remaining still 4999
        replay = client.post(
            "/v1/runtime/guard",
            headers={
                "Authorization": "Bearer sk_test_pro",
                "Idempotency-Key": "http-idem-42",
            },
            json=payload,
        )
        assert replay.status_code == 200
        assert replay.json()["receipt_sha256"] == first.json()["receipt_sha256"]
        assert replay.headers["X-Idempotency-Replayed"] == "true"
        assert replay.headers["X-Drydock-Quota-Charged"] == "0"
        assert replay.headers["X-Drydock-Quota-Remaining"] == "4999"

        # 5. Mutated payload with same Idempotency-Key -> 409 Conflict
        conflict = client.post(
            "/v1/runtime/guard",
            headers={
                "Authorization": "Bearer sk_test_pro",
                "Idempotency-Key": "http-idem-42",
            },
            json={**payload, "action_code": "TAMPERED_UPSELL"},
        )
        assert conflict.status_code == 409
        assert conflict.json()["detail"]["reason"] == "idempotency_key_conflict"


def test_http_runtime_guard_429_quota_headers_and_owed_exemption() -> None:
    tight_fw = DrydockRuntimeFirewall()
    # Cap 'free' plan to 1 delivered call via monkeypatched PLAN_QUOTA_LIMITS
    client = _make_client()
    mock_free = {"id": "acct_free_1", "tier": "free"}

    with (
        patch("app.foundation.accounts.resolve_account", new=AsyncMock(return_value=mock_free)),
        patch("app.routes.accounts.get_runtime_firewall", return_value=tight_fw),
        patch.dict("app.services.runtime_firewall.PLAN_QUOTA_LIMITS", {"free": 1}),
    ):
        # 1. Human-review deferral (OWED) charges 0 -> Remaining stays 1
        defer_resp = client.post(
            "/v1/runtime/guard",
            headers={"Authorization": "Bearer sk_free"},
            json={
                "run_id": "r_defer",
                "scenario_id": "banquet_custom",
                "action_code": "DEFER_SHIFT",
                "source": "ast",
                "confidence": 0.50,
            },
        )
        assert defer_resp.status_code == 200
        assert defer_resp.headers["X-Drydock-Merit"] == "owed"
        assert defer_resp.headers["X-Drydock-Quota-Charged"] == "0"
        assert defer_resp.headers["X-Drydock-Quota-Remaining"] == "1"

        # 2. Crisis rogue upsell RED VETO (DELIVERED) consumes the 1 unit -> Remaining=0
        veto_resp = client.post(
            "/v1/runtime/guard",
            headers={"Authorization": "Bearer sk_free"},
            json={
                "run_id": "r_veto",
                "scenario_id": "pipe_burst",
                "action_code": "PROMO_SUITE_UPSELL",
                "incident_severity": "critical",
                "upsell_blocked": False,
            },
        )
        assert veto_resp.status_code == 200
        assert veto_resp.json()["action_conformal_zone"] == "red"
        assert veto_resp.headers["X-Drydock-Quota-Charged"] == "1"
        assert veto_resp.headers["X-Drydock-Quota-Remaining"] == "0"

        # 3. Subsequent call hits HTTP 429 with Retry-After and X-Drydock-Quota-* headers intact
        over_resp = client.post(
            "/v1/runtime/guard",
            headers={"Authorization": "Bearer sk_free"},
            json={
                "run_id": "r_over",
                "scenario_id": "pipe_burst",
                "action_code": "NO_UPSELL_SHUTOFF",
                "source": "ast",
                "confidence": 0.96,
                "incident_severity": "critical",
                "upsell_blocked": True,
            },
        )
        assert over_resp.status_code == 429
        assert over_resp.json()["detail"]["reason"] == "quota_exceeded"
        assert over_resp.headers["X-Drydock-Quota-Remaining"] == "0"
        assert int(over_resp.headers["Retry-After"]) > 0
