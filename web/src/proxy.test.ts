import { describe, expect, it } from "vitest";
import { NextRequest } from "next/server";
import { buildCspHeader, proxy } from "./proxy";

describe("CSP nonce proxy", () => {
  it("attaches a fresh nonce-based Content-Security-Policy and forwards x-nonce", () => {
    const first = proxy(new NextRequest("https://drydock.co/runtime-firewall"));
    const second = proxy(new NextRequest("https://drydock.co/pricing"));

    const csp1 = first.headers.get("Content-Security-Policy");
    const csp2 = second.headers.get("Content-Security-Policy");
    expect(csp1).toBeTruthy();
    expect(csp2).toBeTruthy();

    const m1 = csp1!.match(/'nonce-([^']+)'/);
    const m2 = csp2!.match(/'nonce-([^']+)'/);
    expect(m1?.[1]).toBeTruthy();
    expect(m2?.[1]).toBeTruthy();
    expect(m1![1]).not.toBe(m2![1]);

    expect(first.headers.get("x-middleware-request-x-nonce")).toBe(m1![1]);
    expect(first.headers.get("x-middleware-request-content-security-policy")).toBe(csp1);
  });

  it("excludes unsafe-inline and unsafe-eval from production script-src", () => {
    const csp = buildCspHeader("test-nonce-123", false);
    const scriptDirective = csp
      .split("; ")
      .find((part) => part.startsWith("script-src "));
    expect(scriptDirective).toBe("script-src 'self' 'nonce-test-nonce-123'");
    expect(csp).toContain("connect-src 'self' https://api.drydock.co");
    expect(csp).toContain("object-src 'none'");
    expect(csp).toContain("base-uri 'none'");
    expect(csp).toContain("frame-ancestors 'none'");
  });

  it("leaves /scanner and /scanner/* untouched so the static WASM profile applies", () => {
    const rootScanner = proxy(new NextRequest("https://drydock.co/scanner"));
    const subScanner = proxy(new NextRequest("https://drydock.co/scanner/index.html"));

    expect(rootScanner.headers.get("Content-Security-Policy")).toBeNull();
    expect(subScanner.headers.get("Content-Security-Policy")).toBeNull();
  });
});
