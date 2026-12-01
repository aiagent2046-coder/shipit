# Drydock Runtime Firewall API (`POST /v1/runtime/guard`)

Stateless Conformal Risk Control (CRC) gateway for autonomous B2B AI agents. Validates proposed actions before motor execution, enforces crisis-mode commercial guardrails with De Morgan polarity awareness (`SUGGEST_UPGRADE` vetoed vs `NO_UPGRADE_*` cleared), and issues deterministic 4-role SHA-256 receipts (`project_code_executed = false`).

## Outcome-Based Merit Billing

| `X-Drydock-Merit` | CRC Zone & Stratum | Motor Output | Quota Charged | Trigger |
| :--- | :--- | :---: | :---: | :--- |
| `delivered` | `green` (`auto_fix_eligible`) / `red` (veto) | `true` / `false` | `1` | Deterministic approval or crisis guardrail veto |
| `owed` | `amber` (`human_review` / `damped_advisory`) | `false` | `0` | Uncalibrated `llm` source (`lambda_fix = 0.0`) or low confidence deferred to human |
| `undetermined` | `amber` (`damped_advisory`) | `false` | `0` | Subthreshold sensory noise (`signal_strength < 0.15`) |
| *(Replayed)* | Cached verdict (`X-Idempotency-Replayed: true`) | Cached | `0` | Duplicate `(account_id, Idempotency-Key)` with identical payload |

## Quickstart (`curl`)

```bash
curl -i -X POST "[https://api.shipit.dev/v1/runtime/guard](https://api.shipit.dev/v1/runtime/guard)" \
  -H "Authorization: Bearer <DRYDOCK_API_KEY>" \
  -H "Content-Type: application/json" \
  -H "Idempotency-Key: evt-pipe-burst-404-01" \
  -d '{
    "scope": "aura:404",
    "run_id": "wire_ok_1",
    "scenario_id": "plumbing_breakdown",
    "action_code": "NO_UPGRADE_ISOLATE_PIPE",
    "source": "ast",
    "confidence": 0.98,
    "signal_strength": 0.85,
    "incident_severity": "critical",
    "upsell_blocked": true,
    "gaba_brake_active": true
  }'
```

## Status Codes & Client Invariants

- **`200 OK`**: Inspect `motor_output_allowed` (`true` strictly in `green`), persist `receipt_sha256`.
- **`401 Unauthorized`**: Missing or invalid `Bearer` key — fail closed, never auto-execute motor tools.
- **`409 Conflict`**: Same `Idempotency-Key` reused with a mutated JSON body within the tenant window.
- **`422 Unprocessable Entity`**: Payload exceeds byte/depth/node bounds or schema constraints.
- **`429 Too Many Requests`**: Monthly `delivered` quota exhausted; honor `Retry-After` and `X-Drydock-Quota-Reset` headers and route actions to human review.
