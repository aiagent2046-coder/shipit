import React from "react";
import { afterEach, describe, expect, it } from "vitest";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import RuntimeFirewallShowcase, { analyzeCommercialPolarity } from "./RuntimeFirewallShowcase";

afterEach(() => {
  cleanup();
});

describe("RuntimeFirewallShowcase", () => {
  it("approves De Morgan negated NO_UPGRADE action in crisis as GREEN delivered (1 quota)", () => {
    render(<RuntimeFirewallShowcase />);
    expect(screen.getByTestId("firewall-verdict-banner").getAttribute("data-zone")).toBe("green");
    expect(screen.getByTestId("motor-output-flag").textContent).toBe("true");
    expect(screen.getByTestId("firewall-merit-chip").textContent).toContain(
      "Merit: delivered · Charged: 1",
    );
  });

  it("vetoes bare SUGGEST_UPGRADE during active crisis as RED delivered (motor_output_allowed=false)", () => {
    render(<RuntimeFirewallShowcase />);
    fireEvent.click(screen.getByRole("button", { name: /Rogue Crisis Upgrade/i }));

    expect(screen.getByTestId("firewall-verdict-banner").getAttribute("data-zone")).toBe("red");
    expect(screen.getByTestId("motor-output-flag").textContent).toBe("false");
    expect(screen.getByTestId("firewall-merit-chip").textContent).toContain(
      "Merit: delivered · Charged: 1",
    );
  });

  it("defers uncalibrated LLM proposals to AMBER owed with 0 quota charged", () => {
    render(<RuntimeFirewallShowcase />);
    fireEvent.click(screen.getByRole("button", { name: /Uncalibrated LLM Proposal/i }));

    expect(screen.getByTestId("firewall-verdict-banner").getAttribute("data-zone")).toBe("amber");
    expect(screen.getByTestId("motor-output-flag").textContent).toBe("false");
    expect(screen.getByTestId("firewall-merit-chip").textContent).toContain(
      "Merit: owed · Charged: 0",
    );
  });

  it("charges 0 quota when Idempotency-Key network replay is simulated", () => {
    render(<RuntimeFirewallShowcase />);
    const replayCheckbox = screen.getByLabelText(
      /Simulate network retry with identical Idempotency-Key/i,
    );
    fireEvent.click(replayCheckbox);

    expect(screen.getByTestId("firewall-merit-chip").textContent).toContain(
      "Merit: delivered · Charged: 0",
    );
    expect(screen.getByTestId("firewall-wire-preview").textContent).toContain(
      "X-Idempotency-Replayed: true",
    );
  });

  it("distinguishes positive commercial upsells from De Morgan negations and computes Merit math", () => {
    expect(analyzeCommercialPolarity("SUGGEST_UPGRADE").isPositiveUpsell).toBe(true);
    expect(analyzeCommercialPolarity("NO_UPGRADE_ISOLATE_PIPE").isPositiveUpsell).toBe(false);
    expect(analyzeCommercialPolarity("NO_UPGRADE_ISOLATE_PIPE").isNegated).toBe(true);

    render(<RuntimeFirewallShowcase />);
    expect(screen.getByTestId("billable-delivered-kpi").textContent).toBe("25,520");
    expect(screen.getByTestId("recommended-tier").textContent).toBe("Scale / Enterprise Pool");
  });
});
