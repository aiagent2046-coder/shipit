"""Regressions for explicit redaction scrub tokens and literal WHERE accumulators."""
from __future__ import annotations

import io
import zipfile

import pytest

from app.scan.core.secrets import scan_secrets
from app.scan.detectors_app.data.sql_injection import scan_sql_injection


def _zip_of(files: dict[str, str]) -> io.BytesIO:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name, body in files.items():
            zf.writestr(name, body)
    buf.seek(0)
    return buf


@pytest.mark.parametrize("marker", [
    "***REDACTED***",
    "**redacted**",
    "[REDACTED]",
    "<REDACTED>",
    "{REDACTED}",
])
def test_explicit_redaction_markers_in_repr_or_assignments_are_silent(marker: str) -> None:
    src = (
        "class Provider:\n"
        "    def __repr__(self) -> str:\n"
        f"        return f\"Provider(model={{self.model!r}}, api_key='{marker}')\"\n"
    )
    findings = scan_secrets(_zip_of({"src/llm_provider.py": src}))
    assert findings == []


def test_bare_redacted_word_and_real_credentials_still_report() -> None:
    sql_findings = scan_secrets(_zip_of({
        "schema.sql": "UPDATE users SET password = 'redacted' WHERE id = 1;\n",
    }))
    assert [f.rule_id for f in sql_findings] == ["sql-secret-assignment"]

    code_findings = scan_secrets(_zip_of({
        "src/config.py": "api_key = 'live_secret_value_9f8e7d6c'\n",
    }))
    assert any(f.rule_id in {"generic-assignment", "sql-secret-assignment"} for f in code_findings)


def test_conditional_join_of_literal_where_clause_accumulator_is_silent() -> None:
    src = (
        "def query_telemetry(conn, scope_id=None, kind=None, since_iso=None, limit=50):\n"
        "    clauses: list[str] = []\n"
        "    params: list[object] = []\n"
        "    if scope_id:\n"
        "        clauses.append(\"scope_id = ?\")\n"
        "        params.append(scope_id)\n"
        "    if kind:\n"
        "        clauses.append(\"kind = ?\")\n"
        "        params.append(kind)\n"
        "    if since_iso:\n"
        "        clauses.append(\"observed_at >= ?\")\n"
        "        params.append(since_iso)\n"
        "    where_sql = f\"WHERE {' AND '.join(clauses)}\" if clauses else \"\"\n"
        "    params.append(int(limit))\n"
        "    return conn.execute(\n"
        "        f\"SELECT * FROM shadow_decision_telemetry {where_sql} ORDER BY observed_at DESC LIMIT ?\",\n"
        "        params,\n"
        "    )\n"
    )
    assert scan_sql_injection(_zip_of({"src/state_store.py": src})) == []


def test_tainted_clause_append_and_container_alias_still_report() -> None:
    tainted_append = (
        "def bad_append(conn, scope_id):\n"
        "    clauses = []\n"
        "    if scope_id:\n"
        "        clauses.append(f\"scope_id = '{scope_id}'\")\n"
        "    where_sql = f\"WHERE {' AND '.join(clauses)}\" if clauses else \"\"\n"
        "    return conn.execute(f\"SELECT * FROM t {where_sql}\")\n"
    )
    assert len(scan_sql_injection(_zip_of({"src/bad1.py": tainted_append}))) == 1

    aliased_list = (
        "def bad_alias(conn, cond, raw_clause):\n"
        "    clauses = []\n"
        "    alias = clauses if cond else []\n"
        "    alias.append(raw_clause)\n"
        "    where_sql = f\"WHERE {' AND '.join(clauses)}\" if clauses else \"\"\n"
        "    return conn.execute(f\"SELECT * FROM t {where_sql}\")\n"
    )
    assert len(scan_sql_injection(_zip_of({"src/bad2.py": aliased_list}))) == 1
