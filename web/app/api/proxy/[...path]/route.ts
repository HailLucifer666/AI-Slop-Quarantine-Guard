/**
 * BFF proxy — the API token never reaches the browser.
 *
 * The browser calls `/api/proxy/<root>/...`; this handler runs on the server, attaches
 * `SQG_API_KEY` (a NON-public env var), forwards the request, and streams the response
 * back. Server-Sent Events work because a GET response body can stream straight
 * through, which is what the live scan view needs.
 *
 * Two guards, both deliberate:
 * * a named root allowlist (`lib/proxyPath`) — not an open relay;
 * * an explicit method set — the dashboard never needs HEAD/OPTIONS/TRACE forwarded.
 *
 * WHAT THIS DOES NOT DO: it authenticates the dashboard to the API; it does not
 * authenticate the CALLER to the dashboard. Anyone who can reach this route can use the
 * server's credential. Until server-side sessions land (the auth wave), deploy the
 * dashboard behind the platform's auth proxy — the same requirement the localStorage
 * demo gate already implies.
 *
 * `runtime = "nodejs"` because streaming bodies and SSE are not supported on the edge
 * runtime in the same way, and this app is deployed as a Node server.
 */
import type { NextRequest } from "next/server"

import { FORWARDED_METHODS, hasBody, targetUrl } from "@/lib/proxyPath"

export const runtime = "nodejs"
export const dynamic = "force-dynamic"

const API_BASE = process.env.SQG_API_URL ?? "http://localhost:8000"
const API_KEY = process.env.SQG_API_KEY ?? ""

async function handle(
  request: NextRequest,
  context: { params: Promise<{ path: string[] }> },
): Promise<Response> {
  if (!FORWARDED_METHODS.has(request.method)) {
    return new Response("method not allowed", { status: 405 })
  }
  const { path } = await context.params
  const target = targetUrl(API_BASE, path, request.nextUrl.search)
  if (target === null) {
    return new Response("not found", { status: 404 })
  }

  const headers = new Headers()
  const contentType = request.headers.get("content-type")
  if (contentType) headers.set("content-type", contentType)
  if (API_KEY) headers.set("x-api-key", API_KEY)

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

  let upstream: Response
  try {
    upstream = await fetch(target, init)
  } catch {
    // A dead API is a 502 for the dashboard's existing error state, not a crash here.
    return new Response("upstream API unreachable", { status: 502 })
  }

  const responseHeaders = new Headers()
  for (const name of ["content-type", "cache-control"]) {
    const value = upstream.headers.get(name)
    if (value) responseHeaders.set(name, value)
  }
  return new Response(upstream.body, {
    status: upstream.status,
    headers: responseHeaders,
  })
}

export const GET = handle
export const POST = handle
export const PATCH = handle
export const DELETE = handle

/**
 * Exported so the method guard is testable. Next returns 405 for an unexported verb on
 * its own, but the guard inside `handle` is what protects this module if a future edit
 * exports another verb — and an untested guard is not a guard.
 */
export const proxyRequest = handle
