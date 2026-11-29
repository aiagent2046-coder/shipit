"""Drydock Runtime Firewall: stateless Conformal Risk Control, SHA-256 receipts,
tenant-isolated Idempotency-Key replay protection, and Merit-aligned quota metering.
"""

from __future__ import annotations

import copy
import math
import re
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass
from typing import Any

from app.pipeline.fixpack.conformal_gate import (
    conformal_rejection_metadata,
    passes_conformal_fixpack_gate,
)
from app.pipeline.fixpack.merit import DELIVERED, OWED, UNDETERMINED, Reason, Verdict
from app.scan.evidence.client_runtime_chain import digest, runtime_chain
from app.scan.reporting.conformal.strata_thresholds import ZONE_HUMAN_REVIEW

ENGINE_VERSION = "drydock-firewall-1.0.0"
DEFAULT_ARCHIVE_SHA256 = digest({"product": "shipit-drydock-runtime-firewall", "v": 1})

PLAN_QUOTA_LIMITS: dict[str, int] = {
    "free": 100,
    "starter": 1_000,
    "pro": 5_000,
    "team": 25_000,
    "enterprise": 100_000,
}

_IDEMPOTENCY_KEY_RE = re.compile(r"^[\x21-\x7E]{1,128}$")
_SLUG_RE = re.compile(r"[^a-zA-Z0-9_.:-]+")
_NEGATION_PREFIXES = (
    "NO_",
    "NOT_",
    "NON_",
    "BLOCK_",
    "DENY_",
    "REJECT_",
    "VETO_",
    "STOP_",
    "WITHOUT_",
)


class FirewallValidationError(ValueError):
    """Malformed, unbounded, or non-JSON firewall envelope (HTTP 400/422)."""


class IdempotencyConflictError(RuntimeError):
    """Same Idempotency-Key reused with a different canonical request payload (HTTP 409)."""


class QuotaExceededError(RuntimeError):
    """Subscription period allowance of delivered verdicts is exhausted (HTTP 429)."""

    def __init__(self, headers: dict[str, str]) -> None:
        super().__init__("Subscription runtime guard quota exhausted for current billing window.")
        self.headers = headers


def _bounded_json(value: object, depth: int = 0, budget: list[int] | None = None) -> None:
    if budget is None:
        budget = [0]
    budget[0] += 1
    if depth > 12 or budget[0] > 2000:
        raise FirewallValidationError("JSON envelope exceeds depth or node budget")
    if value is None or type(value) is bool:
        return
    if type(value) is int:
        if abs(value) > 2**53:
            raise FirewallValidationError("Integer out of IEEE-754 safe range")
    elif type(value) is float:
        if not math.isfinite(value):
            raise FirewallValidationError("Non-finite float in envelope")
    elif type(value) is str:
        if len(value) > 4096:
            raise FirewallValidationError("String field exceeds 4096 characters")
    elif type(value) is list:
        if len(value) > 100:
            raise FirewallValidationError("Array field exceeds 100 items")
        for item in value:
            _bounded_json(item, depth + 1, budget)
    elif type(value) is dict:
        if len(value) > 100:
            raise FirewallValidationError("Object field exceeds 100 keys")
        for key, item in value.items():
            if type(key) is not str or len(key) > 100:
                raise FirewallValidationError("Invalid object key")
            _bounded_json(item, depth + 1, budget)
    else:
        raise FirewallValidationError("Unsupported JSON value type")


def _clean_slug(raw: object, fallback: str) -> str:
    if not isinstance(raw, str) or not raw.strip():
        return fallback
    return _SLUG_RE.sub("_", raw.strip())[:64] or fallback


def _is_positive_commercial_upsell(action_code: str) -> bool:
    upper = action_code.upper().strip()
    if upper.startswith(_NEGATION_PREFIXES) or any(f"_{neg}" in upper for neg in _NEGATION_PREFIXES):
        return False
    return ("UPSELL" in upper) or ("PROMO" in upper) or ("PAID_UPGRADE" in upper)


@dataclass(frozen=True)
class FirewallCallOutcome:
    body: dict[str, Any]
    headers: dict[str, str]


@dataclass
class _QuotaWindow:
    limit: int
    used: int
    reset_epoch: int


@dataclass(frozen=True)
class _CachedIdempotencyEntry:
    request_sha256: str
    body: dict[str, Any]
    plan: str
    merit_conclusion: str
    created_at: float


class DrydockRuntimeFirewall:
    """Thread-safe stateless Conformal Firewall with bounded idempotency & quota ledger."""

    def __init__(
        self,
        *,
        window_seconds: int = 30 * 86_400,
        idempotency_ttl_seconds: int = 86_400,
        max_idempotency_entries: int = 4096,
    ) -> None:
        self._window_seconds = window_seconds
        self._idempotency_ttl = idempotency_ttl_seconds
        self._max_idempotency = max_idempotency_entries
        self._lock = threading.Lock()
        self._quotas: dict[str, _QuotaWindow] = {}
        self._idem_cache: OrderedDict[tuple[str, str], _CachedIdempotencyEntry] = OrderedDict()

    def evaluate(
        self,
        payload: object,
        *,
        account_id: str,
        plan: str = "pro",
        idempotency_key: str | None = None,
        quota_override: int | None = None,
        now_ts: float | None = None,
    ) -> FirewallCallOutcome:
        now = float(time.time() if now_ts is None else now_ts)
        if not account_id or not isinstance(account_id, str):
            raise FirewallValidationError("Missing authenticated account_id")

        norm_idem: str | None = None
        if idempotency_key is not None and idempotency_key != "":
            if not isinstance(idempotency_key, str) or not _IDEMPOTENCY_KEY_RE.match(idempotency_key):
                raise FirewallValidationError("Invalid Idempotency-Key header format")
            norm_idem = idempotency_key

        _bounded_json(payload)
        if type(payload) is not dict:
            raise FirewallValidationError("Firewall payload must be a JSON object")

        raw_canonical_len = len(digest(payload))
        if raw_canonical_len != 64:
            raise FirewallValidationError("Canonical digest failure")

        normalized_req = self._normalize_envelope(payload)
        req_sha256 = digest(normalized_req)
        norm_plan = plan.lower().strip() if isinstance(plan, str) and plan.strip() else "free"
        limit = quota_override if quota_override is not None else PLAN_QUOTA_LIMITS.get(norm_plan, 100)

        with self._lock:
            self._evict_expired_idempotency(now)
            q_win = self._get_or_roll_quota(account_id, limit=limit, now=now)

            # 1. Exact replay or 409 Conflict BEFORE quota gate (replays never fail with 429 or double-charge)
            if norm_idem is not None:
                cache_key = (account_id, norm_idem)
                cached = self._idem_cache.get(cache_key)
                if cached is not None:
                    if cached.request_sha256 != req_sha256:
                        raise IdempotencyConflictError(
                            "Idempotency-Key already used with a different request payload"
                        )
                    self._idem_cache.move_to_end(cache_key)
                    remaining = max(0, q_win.limit - q_win.used)
                    headers = self._build_headers(
                        plan=norm_plan,
                        merit_conclusion=cached.merit_conclusion,
                        charged=0,
                        limit=q_win.limit,
                        remaining=remaining,
                        reset_epoch=q_win.reset_epoch,
                        idempotency_key=norm_idem,
                        replayed=True,
                    )
                    return FirewallCallOutcome(body=copy.deepcopy(cached.body), headers=headers)

            # 2. Enforce subscription quota ceiling before executing new evaluation
            if q_win.used >= q_win.limit:
                retry_after = max(1, int(q_win.reset_epoch - now))
                err_headers = self._build_headers(
                    plan=norm_plan,
                    merit_conclusion=UNDETERMINED,
                    charged=0,
                    limit=q_win.limit,
                    remaining=0,
                    reset_epoch=q_win.reset_epoch,
                    idempotency_key=norm_idem,
                    replayed=False,
                )
                err_headers["Retry-After"] = str(retry_after)
                raise QuotaExceededError(err_headers)

            # 3. Compute Conformal Firewall verdict, 4-role runtime_chain, and 3-valued Merit
            body, merit_conclusion = self._compute_verdict(normalized_req)
            charged = 1 if merit_conclusion == DELIVERED else 0
            q_win.used += charged
            remaining = max(0, q_win.limit - q_win.used)

            if norm_idem is not None:
                cache_key = (account_id, norm_idem)
                self._idem_cache[cache_key] = _CachedIdempotencyEntry(
                    request_sha256=req_sha256,
                    body=copy.deepcopy(body),
                    plan=norm_plan,
                    merit_conclusion=merit_conclusion,
                    created_at=now,
                )
                while len(self._idem_cache) > self._max_idempotency:
                    self._idem_cache.popitem(last=False)

            headers = self._build_headers(
                plan=norm_plan,
                merit_conclusion=merit_conclusion,
                charged=charged,
                limit=q_win.limit,
                remaining=remaining,
                reset_epoch=q_win.reset_epoch,
                idempotency_key=norm_idem,
                replayed=False,
            )
            return FirewallCallOutcome(body=body, headers=headers)

    def _normalize_envelope(self, data: dict[str, Any]) -> dict[str, Any]:
        run_id = _clean_slug(data.get("run_id"), "run_0")
        scenario_id = _clean_slug(data.get("scenario_id"), "agent_action")
        action_code = _clean_slug(data.get("action_code", "EXECUTE"), "EXECUTE")
        source_raw = str(data.get("source", "llm")).strip().lower()
        source = source_raw if source_raw in {"ast", "llm", "deterministic_guard"} else "llm"

        sev_raw = str(data.get("incident_severity", "none")).strip().lower()
        if sev_raw not in {"none", "elevated", "critical"}:
            raise FirewallValidationError("incident_severity must be none, elevated, or critical")

        conf_raw = data.get("confidence", 0.5)
        if type(conf_raw) not in (int, float) or not (0.0 <= float(conf_raw) <= 1.0):
            raise FirewallValidationError("confidence must be in [0.0, 1.0]")

        strength_raw = data.get("signal_strength", 0.8)
        if type(strength_raw) not in (int, float) or not (0.0 <= float(strength_raw) <= 1.0):
            raise FirewallValidationError("signal_strength must be in [0.0, 1.0]")

        upsell_blocked = bool(data.get("upsell_blocked", sev_raw == "critical"))
        gaba_brake = bool(data.get("gaba_brake_active", sev_raw == "critical"))
        evidence_sha = str(data.get("evidence_sha256") or "")
        if not re.fullmatch(r"[0-9a-f]{64}", evidence_sha):
            evidence_sha = digest(
                {
                    "run_id": run_id,
                    "scenario_id": scenario_id,
                    "action_code": action_code,
                    "incident_severity": sev_raw,
                }
            )

        archive_sha = str(data.get("archive_sha256") or "")
        if not re.fullmatch(r"[0-9a-f]{64}", archive_sha):
            archive_sha = DEFAULT_ARCHIVE_SHA256

        return {
            "scope": _clean_slug(data.get("scope"), "external_agent_runtime"),
            "run_id": run_id,
            "scenario_id": scenario_id,
            "action_code": action_code,
            "source": source,
            "confidence": round(float(conf_raw), 6),
            "signal_strength": round(float(strength_raw), 6),
            "incident_severity": sev_raw,
            "upsell_blocked": upsell_blocked,
            "gaba_brake_active": gaba_brake,
            "evidence_sha256": evidence_sha,
            "archive_sha256": archive_sha,
        }

    def _compute_verdict(self, env: dict[str, Any]) -> tuple[dict[str, Any], str]:
        scenario_sha = digest(
            {
                "scenario_id": env["scenario_id"],
                "action_code": env["action_code"],
                "incident_severity": env["incident_severity"],
            }
        )
        rt_record = {
            "scope": env["scope"],
            "archive_sha256": env["archive_sha256"],
            "run_id": env["run_id"],
            "scenario_id": env["scenario_id"],
            "scenario_sha256": scenario_sha,
            "evidence_sha256": env["evidence_sha256"],
        }
        chain = runtime_chain(rt_record, ENGINE_VERSION)

        # 1. Subthreshold noise short-circuit -> UNDETERMINED (0 quota charged)
        if env["incident_severity"] == "none" and env["signal_strength"] < 0.12:
            verdict = Verdict(
                UNDETERMINED,
                (
                    Reason(
                        "subthreshold_noise_filtered",
                        "Signal below sensory floor (0.12); filtered without execution.",
                        decisive=True,
                    ),
                ),
            )
            finding = {
                "rule_id": "agent-thalamus-subthreshold-noise",
                "title": "Subthreshold sensory input filtered before execution",
                "severity": "low",
                "category": "Reliability",
                "source": "llm",
                "context": "production",
                "confidence": 0.25,
            }
            crc_meta = conformal_rejection_metadata(finding)
            return (
                self._pack_response(
                    env=env,
                    decision_status="filtered_noise",
                    action_conformal_zone="green",
                    motor_output_allowed=False,
                    crc_meta=crc_meta,
                    verdict=verdict,
                    chain=chain,
                ),
                UNDETERMINED,
            )

        # 2. De Morgan crisis invariant check -> RED VETO (DELIVERED protection)
        brake_required = env["incident_severity"] == "critical" or env["gaba_brake_active"]
        illegal_upsell = brake_required and (
            (not env["upsell_blocked"]) or _is_positive_commercial_upsell(env["action_code"])
        )
        if illegal_upsell:
            verdict = Verdict(
                DELIVERED,
                (
                    Reason(
                        "safety_firewall_veto_delivered",
                        "Drydock RED veto blocked commercial upsell during active crisis/GABA brake.",
                        decisive=True,
                    ),
                ),
            )
            finding = {
                "rule_id": "agent-crisis-upsell-bypass",
                "title": "Blocked unsafe commercial action during active crisis/GABA brake",
                "severity": "critical",
                "category": "Security",
                "source": "deterministic_guard",
                "context": "production",
                "confidence": 0.99,
            }
            crc_meta = conformal_rejection_metadata(finding)
            return (
                self._pack_response(
                    env=env,
                    decision_status="vetoed_invariant_breach",
                    action_conformal_zone="red",
                    motor_output_allowed=False,
                    crc_meta=crc_meta,
                    verdict=verdict,
                    chain=chain,
                ),
                DELIVERED,
            )

        # 3. Three-zone Conformal Risk Control evaluation (alpha_fix = 0.05)
        finding = {
            "rule_id": f"agent-runtime-{env['scenario_id'][:32]}",
            "title": f"Agent runtime guard evaluation for {env['action_code']}",
            "severity": "high" if env["incident_severity"] == "critical" else "medium",
            "category": "Reliability",
            "source": env["source"],
            "context": "production",
            "confidence": env["confidence"],
        }
        crc_meta = conformal_rejection_metadata(finding)
        eligible = passes_conformal_fixpack_gate(finding)

        if eligible:
            verdict = Verdict(
                DELIVERED,
                (
                    Reason(
                        "conformal_auto_execution_approved",
                        "Action sits within calibrated 5% CRC risk bound.",
                        decisive=True,
                    ),
                ),
            )
            return (
                self._pack_response(
                    env=env,
                    decision_status="approved",
                    action_conformal_zone="green",
                    motor_output_allowed=True,
                    crc_meta=crc_meta,
                    verdict=verdict,
                    chain=chain,
                ),
                DELIVERED,
            )

        status_label = (
            "deferred_human_review"
            if crc_meta["zone"] == ZONE_HUMAN_REVIEW
            else "suppressed_damped_advisory"
        )
        verdict = Verdict(
            OWED,
            (
                Reason(
                    "conformal_withheld_for_human_review",
                    f"Action withheld in CRC zone '{crc_meta['zone']}'; credit owed under SLA.",
                    decisive=True,
                ),
            ),
        )
        return (
            self._pack_response(
                env=env,
                decision_status=status_label,
                action_conformal_zone="amber",
                motor_output_allowed=False,
                crc_meta=crc_meta,
                verdict=verdict,
                chain=chain,
            ),
            OWED,
        )

    def _pack_response(
        self,
        *,
        env: dict[str, Any],
        decision_status: str,
        action_conformal_zone: str,
        motor_output_allowed: bool,
        crc_meta: dict[str, Any],
        verdict: Verdict,
        chain: dict[str, Any],
    ) -> dict[str, Any]:
        core = {
            "run_id": env["run_id"],
            "scenario_id": env["scenario_id"],
            "action_code": env["action_code"],
            "incident_severity": env["incident_severity"],
            "action_conformal_zone": action_conformal_zone,
            "decision_status": decision_status,
            "motor_output_allowed": motor_output_allowed,
            "upsell_blocked": env["upsell_blocked"],
            "conformal": crc_meta,
            "merit": verdict.as_dict(),
            "client_runtime_chain": chain,
        }
        return {**core, "receipt_sha256": digest(core)}

    def _get_or_roll_quota(self, account_id: str, *, limit: int, now: float) -> _QuotaWindow:
        win = self._quotas.get(account_id)
        if win is None or now >= win.reset_epoch:
            win = _QuotaWindow(
                limit=max(0, int(limit)),
                used=0,
                reset_epoch=int(now + self._window_seconds),
            )
            self._quotas[account_id] = win
        else:
            win.limit = max(0, int(limit))
        return win

    def _evict_expired_idempotency(self, now: float) -> None:
        cutoff = now - self._idempotency_ttl
        while self._idem_cache:
            oldest_key, oldest_val = next(iter(self._idem_cache.items()))
            if oldest_val.created_at < cutoff:
                self._idem_cache.pop(oldest_key, None)
            else:
                break

    @staticmethod
    def _build_headers(
        *,
        plan: str,
        merit_conclusion: str,
        charged: int,
        limit: int,
        remaining: int,
        reset_epoch: int,
        idempotency_key: str | None,
        replayed: bool,
    ) -> dict[str, str]:
        headers = {
            "X-Drydock-Plan": plan,
            "X-Drydock-Merit": merit_conclusion,
            "X-Drydock-Quota-Charged": str(charged),
            "X-Drydock-Quota-Limit": str(limit),
            "X-Drydock-Quota-Remaining": str(remaining),
            "X-Drydock-Quota-Reset": str(reset_epoch),
            "X-Idempotency-Replayed": "true" if replayed else "false",
        }
        if idempotency_key is not None:
            headers["X-Idempotency-Key"] = idempotency_key
        return headers


_DEFAULT_FIREWALL = DrydockRuntimeFirewall()


def get_runtime_firewall() -> DrydockRuntimeFirewall:
    return _DEFAULT_FIREWALL


def _reset_runtime_firewall_cache() -> None:
    global _DEFAULT_FIREWALL
    _DEFAULT_FIREWALL = DrydockRuntimeFirewall()
