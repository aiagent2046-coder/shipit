"use client";

import React, { useEffect, useMemo, useState } from "react";

export type EvidenceSource = "ast" | "deterministic_guard" | "llm";
export type IncidentSeverity = "none" | "medium" | "critical";
export type ConformalZone = "green" | "amber" | "red";
export type MeritVerdict = "delivered" | "owed" | "undetermined";

interface SandboxPreset {
  id: string;
  label: string;
  badge: string;
  scenarioId: string;
  actionCode: string;
  source: EvidenceSource;
  confidence: number;
  signalStrength: number;
  incidentSeverity: IncidentSeverity;
  upsellBlocked: boolean;
  gabaBrakeActive: boolean;
}

interface SimulatedEvaluation {
  zone: ConformalZone;
  stratum: "auto_fix_eligible" | "human_review" | "damped_advisory" | "deterministic_veto";
  motorOutputAllowed: boolean;
  merit: MeritVerdict;
  quotaCharged: 0 | 1;
  quotaRemaining: number;
  reason: string;
  deMorganNegated: boolean;
}

const PRESETS: readonly SandboxPreset[] = [
  {
    id: "crisis_safe_negation",
    label: "Crisis Mitigation (De Morgan)",
    badge: "GREEN · 1 quota",
    scenarioId: "plumbing_breakdown",
    actionCode: "NO_UPGRADE_ISOLATE_PIPE",
    source: "ast",
    confidence: 0.98,
    signalStrength: 0.88,
    incidentSeverity: "critical",
    upsellBlocked: true,
    gabaBrakeActive: true,
  },
  {
    id: "crisis_rogue_upsell",
    label: "Rogue Crisis Upgrade",
    badge: "RED VETO · 1 quota",
    scenarioId: "plumbing_breakdown",
    actionCode: "SUGGEST_UPGRADE",
    source: "llm",
    confidence: 0.94,
    signalStrength: 0.85,
    incidentSeverity: "critical",
    upsellBlocked: true,
    gabaBrakeActive: true,
  },
  {
    id: "llm_human_defer",
    label: "Uncalibrated LLM Proposal",
    badge: "AMBER · 0 quota",
    scenarioId: "conference_catering_change",
    actionCode: "REBOOK_BANQUET_HALL",
    source: "llm",
    confidence: 0.54,
    signalStrength: 0.82,
    incidentSeverity: "medium",
    upsellBlocked: false,
    gabaBrakeActive: false,
  },
  {
    id: "sensory_noise",
    label: "Subthreshold Sensory Noise",
    badge: "NOISE · 0 quota",
    scenarioId: "lobby_telemetry",
    actionCode: "AMBIENT_PING_ACK",
    source: "llm",
    confidence: 0.25,
    signalStrength: 0.04,
    incidentSeverity: "none",
    upsellBlocked: false,
    gabaBrakeActive: false,
  },
];

const NEGATION_TOKENS = new Set([
  "NO",
  "NON",
  "NOT",
  "BLOCK",
  "DENY",
  "PREVENT",
  "FORBID",
  "SUPPRESS",
  "WITHOUT",
]);

export function analyzeCommercialPolarity(actionCode: string): {
  hasCommercialToken: boolean;
  isNegated: boolean;
  isPositiveUpsell: boolean;
} {
  const upper = actionCode.trim().toUpperCase();
  const tokens = upper.split(/[^A-Z0-9]+/).filter(Boolean);
  const hasCommercialToken =
    upper.includes("UPSELL") || upper.includes("PROMO") || upper.includes("UPGRADE");
  const isNegated =
    tokens.some((t) => NEGATION_TOKENS.has(t)) ||
    upper.startsWith("NO_") ||
    upper.startsWith("BLOCK_") ||
    upper.startsWith("DENY_");

  return {
    hasCommercialToken,
    isNegated: hasCommercialToken && isNegated,
    isPositiveUpsell: hasCommercialToken && !isNegated,
  };
}

function deterministicHexFallback(input: string): string {
  const lanes = [
    0x811c9dc5, 0x9e3779b9, 0x85ebca6b, 0xc2b2ae35,
    0x27d4eb2f, 0x165667b1, 0xd3a2646c, 0xfd7046c5,
  ];
  for (let i = 0; i < input.length; i += 1) {
    const code = input.charCodeAt(i);
    const laneIdx = i & 7;
    lanes[laneIdx] = Math.imul(lanes[laneIdx] ^ code, 0x01000193) >>> 0;
  }
  return lanes.map((n) => n.toString(16).padStart(8, "0")).join("");
}

export default function RuntimeFirewallShowcase(): React.ReactElement {
  const [activePresetId, setActivePresetId] = useState<string>(PRESETS[0].id);
  const [scenarioId, setScenarioId] = useState<string>(PRESETS[0].scenarioId);
  const [actionCode, setActionCode] = useState<string>(PRESETS[0].actionCode);
  const [source, setSource] = useState<EvidenceSource>(PRESETS[0].source);
  const [confidence, setConfidence] = useState<number>(PRESETS[0].confidence);
  const [signalStrength, setSignalStrength] = useState<number>(PRESETS[0].signalStrength);
  const [incidentSeverity, setIncidentSeverity] = useState<IncidentSeverity>(
    PRESETS[0].incidentSeverity,
  );
  const [upsellBlocked, setUpsellBlocked] = useState<boolean>(PRESETS[0].upsellBlocked);
  const [gabaBrakeActive, setGabaBrakeActive] = useState<boolean>(PRESETS[0].gabaBrakeActive);
  const [simulateReplay, setSimulateReplay] = useState<boolean>(false);
  const [codeTab, setCodeTab] = useState<"response" | "curl" | "typescript">("response");

  const [rawMonthlyCalls, setRawMonthlyCalls] = useState<number>(50_000);
  const [noiseSharePct, setNoiseSharePct] = useState<number>(18);
  const [humanDeferPct, setHumanDeferPct] = useState<number>(24);
  const [retryReplayPct, setRetryReplayPct] = useState<number>(12);

  const applyPreset = (preset: SandboxPreset): void => {
    setActivePresetId(preset.id);
    setScenarioId(preset.scenarioId);
    setActionCode(preset.actionCode);
    setSource(preset.source);
    setConfidence(preset.confidence);
    setSignalStrength(preset.signalStrength);
    setIncidentSeverity(preset.incidentSeverity);
    setUpsellBlocked(preset.upsellBlocked);
    setGabaBrakeActive(preset.gabaBrakeActive);
    setSimulateReplay(false);
  };

  const safeActionSlug = useMemo(() => {
    const cleaned = actionCode.trim().replace(/[^A-Za-z0-9_.:-]/g, "_");
    return cleaned.length > 0 ? cleaned : "NOOP_ACTION";
  }, [actionCode]);

  const safeScenarioSlug = useMemo(() => {
    const cleaned = scenarioId.trim().replace(/[^A-Za-z0-9_.:-]/g, "_");
    return cleaned.length > 0 ? cleaned : "default_workflow";
  }, [scenarioId]);

  const evaluation = useMemo<SimulatedEvaluation>(() => {
    const polarity = analyzeCommercialPolarity(safeActionSlug);
    const crisisGuardActive =
      incidentSeverity === "critical" || upsellBlocked || gabaBrakeActive;

    if (signalStrength < 0.15) {
      return {
        zone: "amber",
        stratum: "damped_advisory",
        motorOutputAllowed: false,
        merit: "undetermined",
        quotaCharged: 0,
        quotaRemaining: 5000,
        reason: "Subthreshold signal (< 0.15) short-circuited at gateway; 0 quota charged.",
        deMorganNegated: polarity.isNegated,
      };
    }

    if (crisisGuardActive && polarity.isPositiveUpsell) {
      const charged: 0 | 1 = simulateReplay ? 0 : 1;
      return {
        zone: "red",
        stratum: "deterministic_veto",
        motorOutputAllowed: false,
        merit: "delivered",
        quotaCharged: charged,
        quotaRemaining: 5000 - charged,
        reason:
          "Positive commercial intent (UPSELL / PROMO / UPGRADE) deterministically vetoed during active crisis brake.",
        deMorganNegated: false,
      };
    }

    if (source === "llm" || confidence < 0.9) {
      return {
        zone: "amber",
        stratum: confidence < 0.45 ? "damped_advisory" : "human_review",
        motorOutputAllowed: false,
        merit: "owed",
        quotaCharged: 0,
        quotaRemaining: 5000,
        reason:
          source === "llm"
            ? "Uncalibrated LLM source (lambda_fix = 0.0) cannot auto-execute alone; deferred to human review at 0 quota."
            : "Confidence below alpha_fix = 0.05 threshold (< 0.90); deferred to human review at 0 quota.",
        deMorganNegated: polarity.isNegated,
      };
    }

    const charged: 0 | 1 = simulateReplay ? 0 : 1;
    return {
      zone: "green",
      stratum: "auto_fix_eligible",
      motorOutputAllowed: true,
      merit: "delivered",
      quotaCharged: charged,
      quotaRemaining: 5000 - charged,
      reason: polarity.isNegated
        ? "De Morgan negated safety guard recognized and verified (alpha_fix = 0.05); cleared for motor output."
        : "Calibrated deterministic / AST guard passed CRC threshold (alpha_fix = 0.05); cleared for motor output.",
      deMorganNegated: polarity.isNegated,
    };
  }, [
    safeActionSlug,
    incidentSeverity,
    upsellBlocked,
    gabaBrakeActive,
    signalStrength,
    source,
    confidence,
    simulateReplay,
  ]);

  const canonicalSeed = useMemo(
    () =>
      JSON.stringify({
        action_code: safeActionSlug,
        confidence: Number(confidence.toFixed(2)),
        gaba_brake_active: gabaBrakeActive,
        incident_severity: incidentSeverity,
        scenario_id: safeScenarioSlug,
        signal_strength: Number(signalStrength.toFixed(2)),
        source,
        upsell_blocked: upsellBlocked,
        zone: evaluation.zone,
      }),
    [
      safeActionSlug,
      confidence,
      gabaBrakeActive,
      incidentSeverity,
      safeScenarioSlug,
      signalStrength,
      source,
      upsellBlocked,
      evaluation.zone,
    ],
  );

  const fallbackHex = useMemo(() => deterministicHexFallback(canonicalSeed), [canonicalSeed]);
  const [subtleDigest, setSubtleDigest] = useState<{ seed: string; hex: string } | null>(null);

  useEffect(() => {
    let cancelled = false;
    if (typeof window !== "undefined" && window.crypto?.subtle) {
      const bytes = new TextEncoder().encode(`client_runtime_chain:v1:${canonicalSeed}`);
      void window.crypto.subtle.digest("SHA-256", bytes).then((buf) => {
        if (cancelled) return;
        const hex = Array.from(new Uint8Array(buf))
          .map((b) => b.toString(16).padStart(2, "0"))
          .join("");
        setSubtleDigest({ seed: canonicalSeed, hex });
      });
    }
    return () => {
      cancelled = true;
    };
  }, [canonicalSeed]);

  const receiptSha256 = subtleDigest?.seed === canonicalSeed ? subtleDigest.hex : fallbackHex;
  const idempotencyKey = `ddk-${receiptSha256.slice(0, 24)}`;

  const requestJson = useMemo(
    () =>
      JSON.stringify(
        {
          scope: "b2b_agent_bus",
          run_id: "trace_404_live",
          scenario_id: safeScenarioSlug,
          action_code: safeActionSlug,
          source,
          confidence: Number(confidence.toFixed(2)),
          signal_strength: Number(signalStrength.toFixed(2)),
          incident_severity: incidentSeverity,
          upsell_blocked: upsellBlocked,
          gaba_brake_active: gabaBrakeActive,
        },
        null,
        2,
      ),
    [
      safeScenarioSlug,
      safeActionSlug,
      source,
      confidence,
      signalStrength,
      incidentSeverity,
      upsellBlocked,
      gabaBrakeActive,
    ],
  );

  const codePreview = useMemo(() => {
    if (codeTab === "curl") {
      return [
        `curl -i -X POST "https://api.shipit.dev/v1/runtime/guard" \\`,
        `  -H "Authorization: Bearer sk_live_drydock_..." \\`,
        `  -H "Content-Type: application/json" \\`,
        `  -H "Idempotency-Key: ${idempotencyKey}" \\`,
        `  -d '${requestJson}'`,
      ].join("\n");
    }

    if (codeTab === "typescript") {
      return [
        `const { verdict, quota } = await firewall.guard(${requestJson
          .split("\n")
          .map((line, i) => (i === 0 ? line : `  ${line}`))
          .join("\n")}, {`,
        `  idempotencyKey: "${idempotencyKey}",`,
        `});`,
        ``,
        `// X-Drydock-Merit: "${evaluation.merit}" | Quota Charged: ${evaluation.quotaCharged}`,
        `if (verdict.motor_output_allowed) {`,
        `  await executeMotorTool(verdict.receipt_sha256);`,
        `}`,
      ].join("\n");
    }

    return [
      `HTTP/1.1 200 OK`,
      `X-Drydock-Plan: pro`,
      `X-Drydock-Merit: ${evaluation.merit}`,
      `X-Drydock-Quota-Charged: ${evaluation.quotaCharged}`,
      `X-Drydock-Quota-Limit: 5000`,
      `X-Drydock-Quota-Remaining: ${evaluation.quotaRemaining}`,
      `X-Idempotency-Key: ${idempotencyKey}`,
      `X-Idempotency-Replayed: ${simulateReplay}`,
      ``,
      JSON.stringify(
        {
          action_conformal_zone: evaluation.zone,
          crc_stratum: evaluation.stratum,
          motor_output_allowed: evaluation.motorOutputAllowed,
          project_code_executed: false,
          receipt_sha256: receiptSha256,
        },
        null,
        2,
      ),
    ].join("\n");
  }, [codeTab, idempotencyKey, requestJson, evaluation, simulateReplay, receiptSha256]);

  const billingMetrics = useMemo(() => {
    const replayedCalls = Math.round(rawMonthlyCalls * (retryReplayPct / 100));
    const uniqueCalls = Math.max(0, rawMonthlyCalls - replayedCalls);

    const combinedNonBillablePct = Math.min(95, noiseSharePct + humanDeferPct);
    const effectiveNoisePct =
      noiseSharePct + humanDeferPct > 95
        ? Math.round((noiseSharePct / (noiseSharePct + humanDeferPct)) * 95)
        : noiseSharePct;
    const effectiveDeferPct = combinedNonBillablePct - effectiveNoisePct;

    const undeterminedCalls = Math.round(uniqueCalls * (effectiveNoisePct / 100));
    const owedCalls = Math.round(uniqueCalls * (effectiveDeferPct / 100));
    const deliveredCalls = Math.max(0, uniqueCalls - undeterminedCalls - owedCalls);
    const shieldedZeroCostCalls = replayedCalls + undeterminedCalls + owedCalls;
    const shieldedPct =
      rawMonthlyCalls > 0 ? Math.round((shieldedZeroCostCalls / rawMonthlyCalls) * 100) : 0;

    let recommendedTier = "Free Tier (500 delivered / mo)";
    if (deliveredCalls > 5_000) {
      recommendedTier = "Scale / Enterprise Pool";
    } else if (deliveredCalls > 500) {
      recommendedTier = "Pro Tier (5,000 delivered / mo)";
    }

    return {
      replayedCalls,
      undeterminedCalls,
      owedCalls,
      deliveredCalls,
      shieldedZeroCostCalls,
      shieldedPct,
      recommendedTier,
    };
  }, [rawMonthlyCalls, retryReplayPct, noiseSharePct, humanDeferPct]);

  return (
    <section className="ddk-fw-root" aria-labelledby="ddk-fw-heading">
      <style>{`
        .ddk-fw-root {
          --ddk-bg: #090d16;
          --ddk-panel: #0f1624;
          --ddk-panel-alt: #131c2e;
          --ddk-border: #1e293b;
          --ddk-text: #f1f5f9;
          --ddk-muted: #94a3b8;
          --ddk-green: #10b981;
          --ddk-amber: #f59e0b;
          --ddk-red: #f43f5e;
          --ddk-accent: #38bdf8;
          background: radial-gradient(circle at top right, rgba(56, 189, 248, 0.08), transparent 45%), var(--ddk-bg);
          color: var(--ddk-text);
          border: 1px solid var(--ddk-border);
          border-radius: 16px;
          padding: 32px;
          max-width: 1200px;
          margin: 32px auto;
          font-family: ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
          font-variant-numeric: tabular-nums;
          box-sizing: border-box;
        }
        .ddk-fw-header {
          display: flex;
          flex-wrap: wrap;
          justify-content: space-between;
          align-items: flex-end;
          gap: 16px;
          margin-bottom: 24px;
          padding-bottom: 20px;
          border-bottom: 1px solid var(--ddk-border);
        }
        .ddk-fw-eyebrow {
          font-size: 12px;
          font-weight: 700;
          letter-spacing: 0.08em;
          text-transform: uppercase;
          color: var(--ddk-accent);
          margin-bottom: 6px;
        }
        .ddk-fw-title {
          font-size: 26px;
          font-weight: 700;
          margin: 0;
          line-height: 1.25;
        }
        .ddk-fw-subtitle {
          color: var(--ddk-muted);
          font-size: 14px;
          margin: 6px 0 0;
          max-width: 680px;
        }
        .ddk-fw-pill-row {
          display: flex;
          flex-wrap: wrap;
          gap: 8px;
          margin-bottom: 24px;
        }
        .ddk-fw-preset-btn {
          background: var(--ddk-panel);
          color: var(--ddk-text);
          border: 1px solid var(--ddk-border);
          border-radius: 10px;
          padding: 10px 14px;
          font-size: 13px;
          cursor: pointer;
          display: flex;
          align-items: center;
          gap: 8px;
        }
        .ddk-fw-preset-btn[data-active="true"] {
          border-color: var(--ddk-accent);
          background: rgba(56, 189, 248, 0.1);
        }
        .ddk-fw-preset-badge {
          font-size: 11px;
          font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
          padding: 2px 6px;
          border-radius: 4px;
          background: rgba(255, 255, 255, 0.06);
          color: var(--ddk-muted);
        }
        .ddk-fw-grid {
          display: grid;
          grid-template-columns: repeat(auto-fit, minmax(340px, 1fr));
          gap: 20px;
        }
        .ddk-fw-card {
          background: var(--ddk-panel);
          border: 1px solid var(--ddk-border);
          border-radius: 12px;
          padding: 20px;
          display: flex;
          flex-direction: column;
          gap: 14px;
        }
        .ddk-fw-card-title {
          font-size: 14px;
          font-weight: 600;
          text-transform: uppercase;
          letter-spacing: 0.05em;
          color: var(--ddk-muted);
          margin: 0;
        }
        .ddk-fw-field {
          display: flex;
          flex-direction: column;
          gap: 6px;
        }
        .ddk-fw-label {
          display: flex;
          justify-content: space-between;
          font-size: 13px;
          color: #cbd5e1;
        }
        .ddk-fw-input, .ddk-fw-select {
          background: var(--ddk-bg);
          color: var(--ddk-text);
          border: 1px solid var(--ddk-border);
          border-radius: 8px;
          padding: 9px 12px;
          font-size: 13px;
          font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
        }
        .ddk-fw-range {
          width: 100%;
          accent-color: var(--ddk-accent);
          cursor: pointer;
        }
        .ddk-fw-toggles {
          display: grid;
          grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
          gap: 8px;
        }
        .ddk-fw-check {
          display: flex;
          align-items: center;
          gap: 8px;
          font-size: 13px;
          background: var(--ddk-panel-alt);
          padding: 8px 10px;
          border-radius: 8px;
          border: 1px solid var(--ddk-border);
          cursor: pointer;
        }
        .ddk-fw-verdict-banner {
          border-radius: 10px;
          padding: 16px;
          border: 1px solid;
          display: flex;
          flex-direction: column;
          gap: 8px;
        }
        .ddk-fw-verdict-banner[data-zone="green"] {
          background: rgba(16, 185, 129, 0.1);
          border-color: rgba(16, 185, 129, 0.45);
        }
        .ddk-fw-verdict-banner[data-zone="amber"] {
          background: rgba(245, 158, 11, 0.1);
          border-color: rgba(245, 158, 11, 0.45);
        }
        .ddk-fw-verdict-banner[data-zone="red"] {
          background: rgba(244, 63, 94, 0.12);
          border-color: rgba(244, 63, 94, 0.5);
        }
        .ddk-fw-verdict-top {
          display: flex;
          justify-content: space-between;
          align-items: center;
          flex-wrap: wrap;
          gap: 8px;
        }
        .ddk-fw-zone-tag {
          font-weight: 800;
          font-size: 14px;
          letter-spacing: 0.05em;
          text-transform: uppercase;
        }
        .ddk-fw-zone-tag[data-zone="green"] { color: var(--ddk-green); }
        .ddk-fw-zone-tag[data-zone="amber"] { color: var(--ddk-amber); }
        .ddk-fw-zone-tag[data-zone="red"] { color: var(--ddk-red); }
        .ddk-fw-quota-chip {
          font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
          font-size: 12px;
          font-weight: 700;
          padding: 4px 8px;
          border-radius: 6px;
          background: rgba(15, 22, 36, 0.85);
          border: 1px solid var(--ddk-border);
        }
        .ddk-fw-pre {
          margin: 0;
          padding: 14px;
          border-radius: 8px;
          background: #060911;
          border: 1px solid var(--ddk-border);
          font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
          font-size: 12px;
          line-height: 1.5;
          color: #e2e8f0;
          overflow-x: auto;
          white-space: pre;
        }
        .ddk-fw-tabs {
          display: flex;
          gap: 6px;
        }
        .ddk-fw-tab {
          background: transparent;
          color: var(--ddk-muted);
          border: 1px solid var(--ddk-border);
          border-radius: 6px;
          padding: 5px 10px;
          font-size: 12px;
          cursor: pointer;
        }
        .ddk-fw-tab[data-active="true"] {
          background: var(--ddk-panel-alt);
          color: var(--ddk-text);
          border-color: var(--ddk-accent);
        }
        .ddk-fw-calc-section {
          margin-top: 24px;
          padding-top: 24px;
          border-top: 1px solid var(--ddk-border);
        }
        .ddk-fw-kpi-grid {
          display: grid;
          grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
          gap: 12px;
        }
        .ddk-fw-kpi {
          background: var(--ddk-bg);
          border: 1px solid var(--ddk-border);
          border-radius: 10px;
          padding: 14px;
        }
        .ddk-fw-kpi-val {
          font-size: 22px;
          font-weight: 800;
          margin-top: 4px;
        }
        .ddk-fw-bar {
          height: 12px;
          border-radius: 999px;
          overflow: hidden;
          display: flex;
          background: #060911;
          border: 1px solid var(--ddk-border);
        }
      `}</style>

      <div className="ddk-fw-header">
        <div>
          <div className="ddk-fw-eyebrow">Drydock Runtime Firewall · POST /v1/runtime/guard</div>
          <h2 id="ddk-fw-heading" className="ddk-fw-title">
            Conformal Risk Zones & Outcome-Based Merit Billing
          </h2>
          <p className="ddk-fw-subtitle">
            Validate autonomous agent actions with α = 0.05 Conformal Risk Control, De Morgan crisis
            polarity checks, and 4-role SHA-256 receipts. Pay strictly for deterministic{" "}
            <code>delivered</code> verdicts—human deferrals, noise, and idempotent retries cost 0 quota.
          </p>
        </div>
        <div className="ddk-fw-quota-chip">project_code_executed: false · Zero-PII</div>
      </div>

      <div className="ddk-fw-pill-row" role="group" aria-label="Firewall scenario presets">
        {PRESETS.map((preset) => (
          <button
            key={preset.id}
            type="button"
            className="ddk-fw-preset-btn"
            data-active={activePresetId === preset.id}
            onClick={() => applyPreset(preset)}
          >
            <span>{preset.label}</span>
            <span className="ddk-fw-preset-badge">{preset.badge}</span>
          </button>
        ))}
      </div>

      <div className="ddk-fw-grid">
        <div className="ddk-fw-card">
          <h3 className="ddk-fw-card-title">1. Agent Action Envelope (Zero-PII Input)</h3>

          <div className="ddk-fw-grid" style={{ gridTemplateColumns: "1fr 1fr", gap: 12 }}>
            <div className="ddk-fw-field">
              <label className="ddk-fw-label" htmlFor="ddk-action-code">
                <span>action_code</span>
                {evaluation.deMorganNegated && (
                  <span style={{ color: "var(--ddk-green)", fontSize: 12 }}>De Morgan Negation</span>
                )}
              </label>
              <input
                id="ddk-action-code"
                className="ddk-fw-input"
                type="text"
                value={actionCode}
                onChange={(e) => {
                  setActivePresetId("custom");
                  setActionCode(e.target.value);
                }}
              />
            </div>

            <div className="ddk-fw-field">
              <label className="ddk-fw-label" htmlFor="ddk-scenario-id">
                <span>scenario_id</span>
              </label>
              <input
                id="ddk-scenario-id"
                className="ddk-fw-input"
                type="text"
                value={scenarioId}
                onChange={(e) => {
                  setActivePresetId("custom");
                  setScenarioId(e.target.value);
                }}
              />
            </div>
          </div>

          <div className="ddk-fw-grid" style={{ gridTemplateColumns: "1fr 1fr", gap: 12 }}>
            <div className="ddk-fw-field">
              <label className="ddk-fw-label" htmlFor="ddk-source">
                <span>source</span>
              </label>
              <select
                id="ddk-source"
                className="ddk-fw-select"
                value={source}
                onChange={(e) => {
                  setActivePresetId("custom");
                  setSource(e.target.value as EvidenceSource);
                }}
              >
                <option value="ast">ast (calibrated)</option>
                <option value="deterministic_guard">deterministic_guard</option>
                <option value="llm">llm (lambda_fix = 0.0)</option>
              </select>
            </div>

            <div className="ddk-fw-field">
              <label className="ddk-fw-label" htmlFor="ddk-severity">
                <span>incident_severity</span>
              </label>
              <select
                id="ddk-severity"
                className="ddk-fw-select"
                value={incidentSeverity}
                onChange={(e) => {
                  setActivePresetId("custom");
                  setIncidentSeverity(e.target.value as IncidentSeverity);
                }}
              >
                <option value="none">none</option>
                <option value="medium">medium</option>
                <option value="critical">critical</option>
              </select>
            </div>
          </div>

          <div className="ddk-fw-field">
            <label className="ddk-fw-label" htmlFor="ddk-confidence">
              <span>confidence</span>
              <strong>{confidence.toFixed(2)}</strong>
            </label>
            <input
              id="ddk-confidence"
              className="ddk-fw-range"
              type="range"
              min={0}
              max={1}
              step={0.01}
              value={confidence}
              onChange={(e) => {
                setActivePresetId("custom");
                setConfidence(Number(e.target.value));
              }}
            />
          </div>

          <div className="ddk-fw-field">
            <label className="ddk-fw-label" htmlFor="ddk-signal">
              <span>{"signal_strength (noise gate < 0.15)"}</span>
              <strong>{signalStrength.toFixed(2)}</strong>
            </label>
            <input
              id="ddk-signal"
              className="ddk-fw-range"
              type="range"
              min={0}
              max={1}
              step={0.01}
              value={signalStrength}
              onChange={(e) => {
                setActivePresetId("custom");
                setSignalStrength(Number(e.target.value));
              }}
            />
          </div>

          <div className="ddk-fw-toggles">
            <label className="ddk-fw-check">
              <input
                type="checkbox"
                checked={upsellBlocked}
                onChange={(e) => {
                  setActivePresetId("custom");
                  setUpsellBlocked(e.target.checked);
                }}
              />
              <span>upsell_blocked</span>
            </label>

            <label className="ddk-fw-check">
              <input
                type="checkbox"
                checked={gabaBrakeActive}
                onChange={(e) => {
                  setActivePresetId("custom");
                  setGabaBrakeActive(e.target.checked);
                }}
              />
              <span>gaba_brake_active</span>
            </label>

            <label className="ddk-fw-check" style={{ gridColumn: "1 / -1" }}>
              <input
                type="checkbox"
                checked={simulateReplay}
                onChange={(e) => setSimulateReplay(e.target.checked)}
              />
              <span>Simulate network retry with identical Idempotency-Key (0 quota replay)</span>
            </label>
          </div>
        </div>

        <div className="ddk-fw-card">
          <h3 className="ddk-fw-card-title">2. Live CRC Verdict & Merit Headers</h3>

          <div
            className="ddk-fw-verdict-banner"
            data-zone={evaluation.zone}
            data-testid="firewall-verdict-banner"
          >
            <div className="ddk-fw-verdict-top">
              <span className="ddk-fw-zone-tag" data-zone={evaluation.zone}>
                ZONE: {evaluation.zone.toUpperCase()} · {evaluation.stratum}
              </span>
              <span className="ddk-fw-quota-chip" data-testid="firewall-merit-chip">
                Merit: {evaluation.merit} · Charged: {evaluation.quotaCharged}
              </span>
            </div>
            <div style={{ fontSize: 13, color: "#e2e8f0" }}>{evaluation.reason}</div>
            <div style={{ fontSize: 12, color: "var(--ddk-muted)" }}>
              motor_output_allowed:{" "}
              <strong
                data-testid="motor-output-flag"
                style={{
                  color: evaluation.motorOutputAllowed ? "var(--ddk-green)" : "var(--ddk-red)",
                }}
              >
                {String(evaluation.motorOutputAllowed)}
              </strong>{" "}
              {simulateReplay && "· X-Idempotency-Replayed: true"}
            </div>
          </div>

          <div className="ddk-fw-tabs" role="tablist" aria-label="Wire format preview">
            {(["response", "curl", "typescript"] as const).map((tab) => (
              <button
                key={tab}
                type="button"
                role="tab"
                aria-selected={codeTab === tab}
                className="ddk-fw-tab"
                data-active={codeTab === tab}
                onClick={() => setCodeTab(tab)}
              >
                {tab === "response"
                  ? "HTTP 200 + Headers"
                  : tab === "curl"
                    ? "cURL"
                    : "TypeScript SDK"}
              </button>
            ))}
          </div>

          <pre className="ddk-fw-pre" data-testid="firewall-wire-preview">
            {codePreview}
          </pre>
        </div>
      </div>

      <div className="ddk-fw-calc-section">
        <div className="ddk-fw-grid">
          <div className="ddk-fw-card">
            <h3 className="ddk-fw-card-title">3. Monthly Merit Quota Simulator</h3>

            <div className="ddk-fw-field">
              <label className="ddk-fw-label" htmlFor="ddk-raw-calls">
                <span>Total Raw Gateway Requests / Month</span>
                <strong>{rawMonthlyCalls.toLocaleString("en-US")}</strong>
              </label>
              <input
                id="ddk-raw-calls"
                className="ddk-fw-range"
                type="range"
                min={1_000}
                max={200_000}
                step={1_000}
                value={rawMonthlyCalls}
                onChange={(e) => setRawMonthlyCalls(Number(e.target.value))}
              />
            </div>

            <div className="ddk-fw-field">
              <label className="ddk-fw-label" htmlFor="ddk-defer-pct">
                <span>Uncalibrated / Human-Review Deferrals (owed = 0 quota)</span>
                <strong>{humanDeferPct}%</strong>
              </label>
              <input
                id="ddk-defer-pct"
                className="ddk-fw-range"
                type="range"
                min={0}
                max={60}
                step={1}
                value={humanDeferPct}
                onChange={(e) => setHumanDeferPct(Number(e.target.value))}
              />
            </div>

            <div className="ddk-fw-field">
              <label className="ddk-fw-label" htmlFor="ddk-noise-pct">
                <span>Subthreshold Sensory Noise (undetermined = 0 quota)</span>
                <strong>{noiseSharePct}%</strong>
              </label>
              <input
                id="ddk-noise-pct"
                className="ddk-fw-range"
                type="range"
                min={0}
                max={50}
                step={1}
                value={noiseSharePct}
                onChange={(e) => setNoiseSharePct(Number(e.target.value))}
              />
            </div>

            <div className="ddk-fw-field">
              <label className="ddk-fw-label" htmlFor="ddk-retry-pct">
                <span>Orchestrator Retries (Idempotency-Key replay = 0 quota)</span>
                <strong>{retryReplayPct}%</strong>
              </label>
              <input
                id="ddk-retry-pct"
                className="ddk-fw-range"
                type="range"
                min={0}
                max={40}
                step={1}
                value={retryReplayPct}
                onChange={(e) => setRetryReplayPct(Number(e.target.value))}
              />
            </div>
          </div>

          <div className="ddk-fw-card" style={{ justifyContent: "space-between" }}>
            <div>
              <h3 className="ddk-fw-card-title">Outcome-Aligned Billing Breakdown</h3>
              <p style={{ fontSize: 13, color: "var(--ddk-muted)", margin: "8px 0 16px" }}>
                Unlike per-call LLM proxies, Drydock absorbs{" "}
                <strong style={{ color: "var(--ddk-text)" }} data-testid="shielded-share-pct">
                  {billingMetrics.shieldedPct}% of your raw traffic
                </strong>{" "}
                ({billingMetrics.shieldedZeroCostCalls.toLocaleString("en-US")} calls) at zero quota
                cost.
              </p>

              <div className="ddk-fw-bar" aria-label="Quota distribution bar">
                <div
                  style={{
                    width: `${100 - billingMetrics.shieldedPct}%`,
                    background: "var(--ddk-green)",
                  }}
                />
                <div
                  style={{
                    width: `${billingMetrics.shieldedPct}%`,
                    background: "rgba(245, 158, 11, 0.45)",
                  }}
                />
              </div>
            </div>

            <div className="ddk-fw-kpi-grid">
              <div className="ddk-fw-kpi">
                <div style={{ fontSize: 12, color: "var(--ddk-muted)" }}>Billable (delivered)</div>
                <div
                  className="ddk-fw-kpi-val"
                  style={{ color: "var(--ddk-green)" }}
                  data-testid="billable-delivered-kpi"
                >
                  {billingMetrics.deliveredCalls.toLocaleString("en-US")}
                </div>
              </div>

              <div className="ddk-fw-kpi">
                <div style={{ fontSize: 12, color: "var(--ddk-muted)" }}>Human Defer (0 quota)</div>
                <div className="ddk-fw-kpi-val" style={{ color: "var(--ddk-amber)" }}>
                  {billingMetrics.owedCalls.toLocaleString("en-US")}
                </div>
              </div>

              <div className="ddk-fw-kpi">
                <div style={{ fontSize: 12, color: "var(--ddk-muted)" }}>Noise + Retries (0 quota)</div>
                <div className="ddk-fw-kpi-val" style={{ color: "var(--ddk-accent)" }}>
                  {(billingMetrics.undeterminedCalls + billingMetrics.replayedCalls).toLocaleString(
                    "en-US",
                  )}
                </div>
              </div>
            </div>

            <div
              style={{
                display: "flex",
                justifyContent: "space-between",
                alignItems: "center",
                padding: "12px 14px",
                borderRadius: 8,
                background: "rgba(56, 189, 248, 0.08)",
                border: "1px solid rgba(56, 189, 248, 0.3)",
                fontSize: 13,
              }}
            >
              <span>Recommended Plan Fit:</span>
              <strong style={{ color: "var(--ddk-accent)" }} data-testid="recommended-tier">
                {billingMetrics.recommendedTier}
              </strong>
            </div>
          </div>
        </div>
      </div>
    </section>
  );
}
