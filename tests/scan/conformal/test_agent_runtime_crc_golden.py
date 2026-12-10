"""Regression suite verifying three-zone Conformal Risk Control, client_runtime_chain
SHA-256 receipts, and three-valued Merit conclusions on the 24-case zero-PII golden corpus.
"""

from __future__ import annotations

import json
from pathlib import Path

from app.pipeline.fixpack.conformal_gate import (
    conformal_rejection_metadata,
    passes_conformal_fixpack_gate,
)
from app.pipeline.fixpack.merit import DELIVERED, OWED, UNDETERMINED, Reason, Verdict
from app.scan.evidence.client_runtime_chain import digest, runtime_chain
from app.scan.reporting.conformal.strata_thresholds import (
    ZONE_AUTO_FIX,
    ZONE_DAMPED_ADVISORY,
    ZONE_HUMAN_REVIEW,
)
from app.scan.reporting.scoring import conformal_summary_for_records

GOLDEN_PATH = Path(__file__).resolve().parent / "agent_runtime_crc_golden_24.json"


def test_golden_corpus_integrity_and_zero_pii() -> None:
    raw = GOLDEN_PATH.read_text(encoding="utf-8")
    for canary in (
        "PASS_SE_99887766",
        "+46709998877",
        "vip.guest.canary@sveavagen-hotel.example",
        "CARD_4111_9999_8888",
    ):
        assert canary not in raw

    payload = json.loads(raw)
    expected_sha = payload.pop("golden_sha256")
    assert digest(payload) == expected_sha
    assert payload["count"] == 24
    assert len(payload["records"]) == 24


def test_runtime_chain_receipts_conformal_zones_and_merit_slicing() -> None:
    payload = json.loads(GOLDEN_PATH.read_text(encoding="utf-8"))
    findings: list[dict] = []
    seen_zones: set[str] = set()

    for rec in payload["records"]:
        bundle = rec["bundle"]
        rt = bundle["client_runtime"]
        exported_chain = bundle["client_runtime_chain"]

        recomputed_chain = runtime_chain(rt, "kristina-1.4.4")
        assert exported_chain == recomputed_chain
        assert digest(exported_chain) == digest(recomputed_chain)
        assert exported_chain["project_code_executed"] is False

        finding = bundle["conformal_finding"]
        findings.append(finding)
        meta = conformal_rejection_metadata(finding)
        seen_zones.add(meta["zone"])

        if rec["action_conformal_zone"] == "amber":
            assert passes_conformal_fixpack_gate(finding) is False
            if rec["selected_path"] == "epistemic_prior_veto":
                assert meta["zone"] == ZONE_DAMPED_ADVISORY
            else:
                assert meta["zone"] == ZONE_HUMAN_REVIEW
                # Harmonized export contract (alignment Phase A): one event,
                # one truth — matches the firewall envelope's (source, confidence).
                assert (finding["source"], finding["confidence"]) == ("ast", 0.50)
        elif rec["action_conformal_zone"] == "red":
            # Runtime safety telemetry is never eligible for autonomous rewrites
            # (agent_runtime stratum, lambda_fix = 0.0 by construction).
            assert passes_conformal_fixpack_gate(finding) is False
            assert meta["stratum"] == "agent_runtime"
            assert meta["zone"] == ZONE_HUMAN_REVIEW
        elif rec["stratum_tag"] == "ast_compiled_habit":
            assert passes_conformal_fixpack_gate(finding) is True
            assert meta["zone"] == ZONE_AUTO_FIX

        merit_dict = bundle["merit"]
        assert merit_dict["conclusion"] in {DELIVERED, OWED, UNDETERMINED}
        reconstructed = Verdict(
            merit_dict["conclusion"],
            tuple(
                Reason(r["code"], r["detail"], r["decisive"])
                for r in merit_dict["reasons"]
            ),
        )
        assert reconstructed.as_dict() == merit_dict
        assert reconstructed.owed is (rec["action_conformal_zone"] == "amber")

    summary = conformal_summary_for_records(findings)
    assert seen_zones == {ZONE_AUTO_FIX, ZONE_HUMAN_REVIEW, ZONE_DAMPED_ADVISORY}
    assert summary["alpha_fix"] == 0.05
