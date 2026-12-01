/** @type {import('next').NextConfig} */
const nextConfig = {
  reactStrictMode: true,
  poweredByHeader: false,
  poweredByHeader: false,
  async redirects() {
    return [{ source: "/scanner", destination: "/scanner/index.html", permanent: false }];
  },
  async headers() {
    return [
      {
        // Baseline security headers on every frontend response. DENY is safe:
        // the frontend is never embedded in an iframe. Enforcing per-request
        // nonce Content-Security-Policy is attached by src/proxy.ts on all
        // non-/scanner routes so Next.js stamps inline runtime scripts;
        // /scanner/:path* keeps its own stricter static WASM CSP below.
        source: "/:path*",
        headers: [
          { key: "X-Content-Type-Options", value: "nosniff" },
          { key: "X-Frame-Options", value: "DENY" },
          { key: "Referrer-Policy", value: "no-referrer" },
          {
            key: "Strict-Transport-Security",
            value: "max-age=63072000; includeSubDomains",
          },
        ],
      },
      {
        source: "/scanner/:path*",
        headers: [
          { key: "Content-Security-Policy", value: "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; worker-src 'self'; connect-src 'self'; style-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'" },
          { key: "Referrer-Policy", value: "no-referrer" },
          { key: "Cache-Control", value: "no-cache" },
        ],
      },
      {
        // The audit results page carries the per-audit access token in the
        // URL (?token=...). no-referrer keeps that token out of the Referer
        // header on any outbound navigation or subresource from this page,
        // regardless of per-link rel attributes.
        source: "/audit/:path*",
        headers: [{ key: "Referrer-Policy", value: "no-referrer" }],
      },
    ];
  },
};

export default nextConfig;
