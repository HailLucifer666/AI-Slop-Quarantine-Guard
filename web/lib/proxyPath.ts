/**
 * Pure URL/allowlist logic for the BFF proxy (no Next imports, so it is testable).
 *
 * The proxy exists so the API token never reaches the browser. That only holds if the
 * proxy is not an open relay: it forwards a NAMED set of roots and nothing else, and a
 * path segment that could escape the prefix is refused rather than normalised. An
 * "encode and hope" proxy is how a dashboard becomes an SSRF primitive.
 */

/** Roots the dashboard actually uses. Anything else is a 404, not a forward. */
export const PROXY_ROOTS: ReadonlySet<string> = new Set([
  "scans",
  "audit",
  "settings",
  "crew",
  "health",
  "healthz",
])

const UNSAFE_SEGMENT = /[\\/]|^\.\.?$/

export function safeSegments(path: readonly string[]): boolean {
  if (path.length === 0) return false
  return path.every((segment) => segment.length > 0 && !UNSAFE_SEGMENT.test(segment))
}

/**
 * The upstream URL for a proxied request, or null when it must not be forwarded.
 *
 * `healthz` lives outside /api (it is the liveness probe); every other root is an API
 * route. `search` is passed through verbatim because it is only ever a query string.
 */
export function targetUrl(
  base: string,
  path: readonly string[],
  search: string,
  roots: ReadonlySet<string> = PROXY_ROOTS,
): string | null {
  if (!safeSegments(path)) return null
  const root = path[0]
  if (!roots.has(root)) return null
  const prefix = root === "healthz" ? "" : "/api"
  const trimmed = base.replace(/\/+$/, "")
  return `${trimmed}${prefix}/${path.join("/")}${search}`
}

/** Methods the dashboard needs. HEAD/OPTIONS/TRACE are not forwarded. */
export const FORWARDED_METHODS: ReadonlySet<string> = new Set([
  "GET",
  "POST",
  "PATCH",
  "DELETE",
])

/** Methods that carry no body, so the proxy must not try to stream one. */
export function hasBody(method: string): boolean {
  return method !== "GET" && method !== "HEAD"
}
