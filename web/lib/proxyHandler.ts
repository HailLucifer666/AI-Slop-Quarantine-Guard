/**
 * The BFF proxy handler, kept OUT of the route file on purpose.
 *
 * Next.js validates the exports of an App Router `route.ts`: the HTTP verb handlers plus
 * a small set of segment-config fields, and nothing else. Exporting a helper from the
 * route (`export const proxyRequest = handle`, which this file replaces) type-checks
 * under `tsc --noEmit` and then FAILS `next build`, because the failure lives in the
 * `.next/types` route contract that only the build generates. That is the false-green
 * shape: a green typecheck over code the build refuses.
 *
 * So the handler lives here, `route.ts` re-exports the four verbs, and the tests import
 * `proxyRequest` from this module. Nothing about the guards changed.
 *
 * The API token never reaches the browser: the browser calls `/api/proxy/<root>/...`,
 * this runs on the server, attaches `SQG_API_KEY` (a NON-public env var), and streams
 * the response back. Server-Sent Events work because a GET response body can stream
 * straight through, which is what the live scan view needs.
 *
 * Two guards, both deliberate:
 * * a named root allowlist (`lib/proxyPath`) — not an open relay;
 * * an explicit method set — the dashboard never needs HEAD/OPTIONS/TRACE forwarded.
 *
 * WHAT THIS DOES NOT DO: it authenticates the dashboard to the API; it does not
 * authenticate the CALLER to the dashboard. Anyone who can reach this route can use the
 * server's credential. Until server-side sessions land, deploy the dashboard behind the
 * platform's auth proxy.
 */
import type { NextRequest } from "next/server"

import { FORWARDED_METHODS, hasBody, targetUrl } from "@/lib/proxyPath"

/**
 * Configure the upstream per CALL, not per module load.
 *
 * Module-scope `const API_BASE = process.env...` froze the value at first import, which
 * made the handler untestable against a fresh environment and made a runtime env change
 * invisible until restart.
 */
function upstream(): { base: string; key: string } {
  return {
    base: process.env.SQG_API_URL ?? "http://localhost:8000",
    key: process.env.SQG_API_KEY ?? "",
  }
}

export async function proxyRequest(
  request: NextRequest,
  context: { params: Promise<{ path: string[] }> },
): Promise<Response> {
  if (!FORWARDED_METHODS.has(request.method)) {
    return new Response("method not allowed", { status: 405 })
  }
  const { base, key } = upstream()
  const { path } = await context.params
  const target = targetUrl(base, path, request.nextUrl.search)
  if (target === null) {
    return new Response("not found", { status: 404 })
  }

  const headers = new Headers()
  const contentType = request.headers.get("content-type")
  if (contentType) headers.set("content-type", contentType)
  if (key) headers.set("x-api-key", key)

  const init: RequestInit & { duplex?: "half" } = {
    method: request.method,
    headers,
    cache: "no-store",
  }
  if (hasBody(request.method)) {
    // Streaming the body avoids buffering an upload in the Next process.
    init.body = request.body
    init.duplex = "half"
  }

  let upstreamResponse: Response
  try {
    upstreamResponse = await fetch(target, init)
  } catch {
    // A dead API is a 502 for the dashboard's existing error state, not a crash here.
    return new Response("upstream API unreachable", { status: 502 })
  }

  const responseHeaders = new Headers()
  for (const name of ["content-type", "cache-control"]) {
    const value = upstreamResponse.headers.get(name)
    if (value) responseHeaders.set(name, value)
  }
  return new Response(upstreamResponse.body, {
    status: upstreamResponse.status,
    headers: responseHeaders,
  })
}
