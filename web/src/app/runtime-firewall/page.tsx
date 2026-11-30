import type { Metadata } from "next";
import RuntimeFirewallShowcase from "@/components/RuntimeFirewallShowcase";

export const metadata: Metadata = {
  title: "Drydock Runtime Firewall — Conformal Risk & Merit Billing",
  description:
    "Stateless Conformal Risk Control (POST /v1/runtime/guard) with De Morgan crisis polarity checks and outcome-based Merit billing.",
};

export default function RuntimeFirewallPage() {
  return (
    <main>
      <RuntimeFirewallShowcase />
    </main>
  );
}
