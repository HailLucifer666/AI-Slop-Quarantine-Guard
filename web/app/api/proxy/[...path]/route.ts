/**
 * BFF proxy route — the API token never reaches the browser.
 *
 * The handler itself lives in `lib/proxyHandler` because a Next.js route file may export
 * only the HTTP verb handlers and segment config. Exporting a helper from here type-checks
 * under `tsc --noEmit` and fails `next build` (the failure is generated into
 * `.next/types`), which is a false green this file no longer produces. See that module
 * for the guards, the allowlist and the token handling.
 *
 * `runtime = "nodejs"` because streaming bodies and SSE are not supported on the edge
 * runtime in the same way, and this app is deployed as a Node server.
 */
import { proxyRequest } from "@/lib/proxyHandler"

export const runtime = "nodejs"
export const dynamic = "force-dynamic"

export const GET = proxyRequest
export const POST = proxyRequest
export const PATCH = proxyRequest
export const DELETE = proxyRequest
