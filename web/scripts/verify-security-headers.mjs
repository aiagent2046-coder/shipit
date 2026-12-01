import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import net from "node:net";
import { setTimeout as delay } from "node:timers/promises";

function getFreePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.unref();
    srv.on("error", reject);
    srv.listen(0, "127.0.0.1", () => {
      const addr = srv.address();
      const port = typeof addr === "object" && addr ? addr.port : 0;
      srv.close((err) => (err ? reject(err) : resolve(port)));
    });
  });
}

function extractExecutableInlineScriptNonces(html) {
  const nonces = [];
  const scriptTagPattern = /<script\b([^>]*)>/gi;
  for (const match of html.matchAll(scriptTagPattern)) {
    const attrs = match[1] ?? "";
    if (/\bsrc\s*=/i.test(attrs)) {
      continue;
    }
    const typeMatch = attrs.match(/\btype\s*=\s*["']([^"']+)["']/i);
    if (typeMatch) {
      const mime = typeMatch[1].toLowerCase().trim();
      if (mime !== "text/javascript" && mime !== "module" && mime !== "application/javascript") {
        continue;
      }
    }
    const nonceMatch = attrs.match(/\bnonce\s*=\s*["']([^"']*)["']/i);
    nonces.push(nonceMatch ? nonceMatch[1] : null);
  }
  return nonces;
}

function parseNonceFromCsp(csp, route) {
  assert.ok(csp, `Missing Content-Security-Policy header on ${route}`);
  const directives = csp.split(";").map((d) => d.trim());
  const scriptSrc = directives.find((d) => d.startsWith("script-src "));
  assert.ok(scriptSrc, `Missing script-src directive on ${route}: ${csp}`);
  assert.ok(
    !scriptSrc.includes("'unsafe-inline'"),
    `script-src must not allow 'unsafe-inline' on ${route}: ${scriptSrc}`,
  );
  assert.ok(
    !scriptSrc.includes("'unsafe-eval'"),
    `script-src must not allow 'unsafe-eval' in production on ${route}: ${scriptSrc}`,
  );

  const nonceMatch = scriptSrc.match(/'nonce-([^']+)'/);
  assert.ok(nonceMatch?.[1], `Missing cryptographic nonce in script-src on ${route}: ${scriptSrc}`);

  assert.ok(csp.includes("object-src 'none'"), `Missing object-src 'none' on ${route}`);
  assert.ok(csp.includes("base-uri 'none'"), `Missing base-uri 'none' on ${route}`);
  assert.ok(csp.includes("frame-ancestors 'none'"), `Missing frame-ancestors 'none' on ${route}`);

  return nonceMatch[1];
}

async function waitForServer(baseUrl, serverLogs) {
  for (let attempt = 1; attempt <= 40; attempt += 1) {
    try {
      const res = await fetch(`${baseUrl}/`, { redirect: "manual" });
      if (res.status > 0) {
        await res.arrayBuffer();
        return;
      }
    } catch {
      await delay(250);
    }
  }
  throw new Error(`Next.js production server did not start in time.\nLogs:\n${serverLogs.join("")}`);
}

async function verifyHtmlSecurityResponse(baseUrl, route, allowedStatuses = [200]) {
  const res = await fetch(`${baseUrl}${route}`);
  assert.ok(
    allowedStatuses.includes(res.status),
    `Expected HTTP ${allowedStatuses.join("/")} on ${route}, got ${res.status}`,
  );
  assert.equal(
    res.headers.get("x-powered-by"),
    null,
    `Unexpected X-Powered-By header on ${route}: ${res.headers.get("x-powered-by")}`,
  );
  assert.equal(
    res.headers.get("content-security-policy-report-only"),
    null,
    `Stale Content-Security-Policy-Report-Only header on ${route}`,
  );
  assert.equal(res.headers.get("x-content-type-options"), "nosniff");
  assert.equal(res.headers.get("x-frame-options"), "DENY");
  assert.equal(res.headers.get("referrer-policy"), "no-referrer");
  assert.match(res.headers.get("strict-transport-security") ?? "", /max-age=63072000/);

  const nonce = parseNonceFromCsp(res.headers.get("content-security-policy"), route);
  const html = await res.text();
  const inlineNonces = extractExecutableInlineScriptNonces(html);
  assert.ok(inlineNonces.length > 0, `Expected inline bootstrap/RSC scripts on ${route}`);
  for (const tagNonce of inlineNonces) {
    assert.equal(
      tagNonce,
      nonce,
      `Inline <script> nonce mismatch on ${route}: tag had '${tagNonce}', header expected '${nonce}'`,
    );
  }
  return nonce;
}

async function main() {
  const port = await getFreePort();
  const baseUrl = `http://127.0.0.1:${port}`;
  const logs = [];

  const server = spawn(
    process.execPath,
    ["./node_modules/next/dist/bin/next", "start", "-H", "127.0.0.1", "-p", String(port)],
    { stdio: ["ignore", "pipe", "pipe"], env: { ...process.env, NODE_ENV: "production" } },
  );
  server.stdout.on("data", (chunk) => logs.push(chunk.toString("utf8")));
  server.stderr.on("data", (chunk) => logs.push(chunk.toString("utf8")));

  try {
    await waitForServer(baseUrl, logs);

    const appRoutes = ["/", "/ru", "/pricing", "/runtime-firewall", "/terms"];
    let firstRootNonce = null;

    for (const route of appRoutes) {
      const nonce = await verifyHtmlSecurityResponse(baseUrl, route, [200]);
      if (route === "/") {
        firstRootNonce = nonce;
      }
    }

    // Dynamic segment /audit/[id] (plus 404 fallback) must carry the exact same CSP & Referrer-Policy
    await verifyHtmlSecurityResponse(
      baseUrl,
      "/audit/00000000-0000-0000-0000-000000000000",
      [200, 404],
    );

    const secondRoot = await fetch(`${baseUrl}/`);
    const secondRootNonce = parseNonceFromCsp(
      secondRoot.headers.get("content-security-policy"),
      "/ (second request)",
    );
    await secondRoot.text();
    assert.notEqual(
      secondRootNonce,
      firstRootNonce,
      "Root route returned identical CSP nonce across two requests (HTML must not be statically cached)",
    );

    const scannerRedirect = await fetch(`${baseUrl}/scanner`, { redirect: "manual" });
    assert.ok(
      scannerRedirect.status === 307 || scannerRedirect.status === 308,
      `Expected redirect on /scanner, got ${scannerRedirect.status}`,
    );
    assert.equal(scannerRedirect.headers.get("x-powered-by"), null);

    const scannerHtml = await fetch(`${baseUrl}/scanner/index.html`);
    assert.equal(scannerHtml.status, 200);
    assert.equal(scannerHtml.headers.get("x-powered-by"), null);
    const scannerCsp = scannerHtml.headers.get("content-security-policy") ?? "";
    await scannerHtml.text();
    assert.ok(
      scannerCsp.startsWith("default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; worker-src 'self';"),
      `/scanner/index.html WASM CSP was altered: ${scannerCsp}`,
    );
    assert.ok(!scannerCsp.includes("'nonce-"), `/scanner/index.html must not carry SSR nonce CSP: ${scannerCsp}`);

    const secTxt = await fetch(`${baseUrl}/.well-known/security.txt`);
    assert.equal(secTxt.status, 200);
    assert.equal(secTxt.headers.get("x-powered-by"), null);
    const secBody = await secTxt.text();
    assert.match(secBody, /Contact:\s*mailto:support@drydock\.co/);

    console.log(
      `Verified CSP nonces, inline <script> parity, X-Powered-By absence, /scanner WASM CSP, and security.txt across ${appRoutes.length + 4} probes.`,
    );
  } finally {
    server.stdout.destroy();
    server.stderr.destroy();
    server.kill("SIGTERM");
    await Promise.race([
      new Promise((resolve) => server.once("exit", resolve)),
      delay(3000).then(() => server.kill("SIGKILL")),
    ]);
  }
}

main().catch((err) => {
  console.error(err);
  process.exitCode = 1;
});
