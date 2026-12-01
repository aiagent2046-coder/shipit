import { NextResponse, type NextRequest } from "next/server";

function resolveExtraConnectOrigin(): string | null {
  const raw =
    process.env.NEXT_PUBLIC_API_BASE_URL ||
    process.env.NEXT_PUBLIC_API_URL ||
    "";
  if (!raw) return null;
  try {
    const origin = new URL(raw).origin;
    if (origin && origin !== "https://api.drydock.co") {
      return origin;
    }
  } catch {
    return null;
  }
  return null;
}

export function buildCspHeader(
  nonce: string,
  isDev: boolean = process.env.NODE_ENV === "development",
): string {
  const scriptSources = ["'self'", `'nonce-${nonce}'`];
  if (isDev) {
    scriptSources.push("'unsafe-eval'");
  }

  const connectSources = ["'self'", "https://api.drydock.co"];
  const extraOrigin = resolveExtraConnectOrigin();
  if (extraOrigin) {
    connectSources.push(extraOrigin);
  }

  return [
    "default-src 'self'",
    `script-src ${scriptSources.join(" ")}`,
    "style-src 'self' 'unsafe-inline'",
    "img-src 'self' data: blob:",
    "font-src 'self'",
    `connect-src ${connectSources.join(" ")}`,
    "object-src 'none'",
    "base-uri 'none'",
    "form-action 'self'",
    "frame-ancestors 'none'",
  ].join("; ");
}

export function proxy(request: NextRequest): NextResponse {
  const { pathname } = request.nextUrl;
  if (pathname === "/scanner" || pathname.startsWith("/scanner/")) {
    return NextResponse.next();
  }

  const nonce = btoa(crypto.randomUUID());
  const csp = buildCspHeader(nonce);

  const requestHeaders = new Headers(request.headers);
  requestHeaders.set("x-nonce", nonce);
  requestHeaders.set("Content-Security-Policy", csp);

  const response = NextResponse.next({
    request: { headers: requestHeaders },
  });
  response.headers.set("Content-Security-Policy", csp);
  return response;
}

export const config = {
  matcher: [
    {
      source:
        "/((?!scanner(?:/|$)|_next/static|_next/image|favicon\\.ico|\\.well-known/).*)",
    },
  ],
};
