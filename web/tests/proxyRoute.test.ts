/**
 * The route handler itself, not only its helpers.
 *
 * `proxyPath` is unit-tested for URL building; this file drives the real handler so the
 * guards INSIDE it (method allowlist, 404 on a refused target, the x-api-key attach, the
 * 502 on an unreachable API, response-header copy) each have a test that fails when the
 * line is broken. A thin adapter whose guards are untested is still an open relay
 * waiting to happen.
 *
 * The handler lives in `lib/proxyHandler`, NOT in the route file: a Next.js route may
 * export only verb handlers and segment config, and exporting a helper there type-checks
 * and then fails `next build`. Both modules are loaded together so the verb wiring in
 * `route.ts` is tested too.
 */
import { NextRequest } from "next/server"
import { afterEach, describe, expect, it, vi } from "vitest"

async function loadRoute(env: { url?: string; key?: string } = {}) {
  vi.resetModules()
  process.env.SQG_API_URL = env.url ?? "http://api.test"
  process.env.SQG_API_KEY = env.key ?? ""
  return {
    route: await import("../app/api/proxy/[...path]/route"),
    handler: await import("../lib/proxyHandler"),
  }
}

function request(
  method: string,
  path: string,
  headers: Record<string, string> = {},
  body?: string,
): NextRequest {
  return new NextRequest(new Request(`http://web.test${path}`, { method, headers, body }))
}

function context(path: string[]) {
  return { params: Promise.resolve({ path }) }
}

afterEach(() => {
  vi.unstubAllGlobals()
  delete process.env.SQG_API_URL
  delete process.env.SQG_API_KEY
})

describe("the proxy route", () => {
  it("refuses a method the dashboard never uses", async () => {
    const { handler } = await loadRoute()
    const fetchSpy = vi.fn()
    vi.stubGlobal("fetch", fetchSpy)
    const response = await handler.proxyRequest(
      request("HEAD", "/api/proxy/scans"), context(["scans"]),
    )
    expect(response.status).toBe(405)
    expect(fetchSpy).not.toHaveBeenCalled()
  })

  it("refuses a root outside the allowlist", async () => {
    const { route } = await loadRoute()
    const fetchSpy = vi.fn()
    vi.stubGlobal("fetch", fetchSpy)
    const response = await route.GET(
      request("GET", "/api/proxy/admin/tenants"),
      context(["admin", "tenants"]),
    )
    expect(response.status).toBe(404)
    expect(fetchSpy).not.toHaveBeenCalled()
  })

  it("forwards an allowed GET with the token attached on the server", async () => {
    const { route } = await loadRoute({ key: "s3cret" })
    const fetchSpy = vi.fn(async (_url: string, _init?: RequestInit) => new Response("[]", { status: 200 }))
    vi.stubGlobal("fetch", fetchSpy)
    const response = await route.GET(
      request("GET", "/api/proxy/scans?limit=2"),
      context(["scans"]),
    )
    expect(response.status).toBe(200)
    const [target, init] = fetchSpy.mock.calls[0]
    expect(target).toBe("http://api.test/api/scans?limit=2")
    const headers = new Headers(init?.headers)
    expect(headers.get("x-api-key")).toBe("s3cret")
  })

  it("passes the content type through for a body-carrying method", async () => {
    const { route } = await loadRoute()
    const fetchSpy = vi.fn(async (_url: string, _init?: RequestInit) => new Response("{}", { status: 202 }))
    vi.stubGlobal("fetch", fetchSpy)
    await route.POST(
      request("POST", "/api/proxy/scans", { "content-type": "application/json" }, '{"a":1}'),
      context(["scans"]),
    )
    const [, init] = fetchSpy.mock.calls[0]
    const headers = new Headers(init?.headers)
    expect(headers.get("content-type")).toBe("application/json")
    // The body must be forwarded, not dropped: `hasBody` decides whether it is attached.
    expect(init?.body).toBeTruthy()
  })

  it("answers 502 when the API is unreachable instead of throwing", async () => {
    const { route } = await loadRoute()
    vi.stubGlobal("fetch", vi.fn(async (_url: string, _init?: RequestInit) => {
      throw new Error("ECONNREFUSED")
    }))
    const response = await route.GET(request("GET", "/api/proxy/scans"), context(["scans"]))
    expect(response.status).toBe(502)
  })

  it("keeps the liveness probe at /healthz", async () => {
    const { route } = await loadRoute()
    const fetchSpy = vi.fn(async (_url: string, _init?: RequestInit) => new Response("ok", { status: 200 }))
    vi.stubGlobal("fetch", fetchSpy)
    await route.GET(request("GET", "/api/proxy/healthz"), context(["healthz"]))
    expect(fetchSpy.mock.calls[0][0]).toBe("http://api.test/healthz")
  })

  it("copies the upstream status and content type back", async () => {
    const { route } = await loadRoute()
    vi.stubGlobal("fetch", vi.fn(async (_url: string, _init?: RequestInit) => new Response("payload", {
      status: 429,
      headers: { "content-type": "application/json" },
    })))
    const response = await route.GET(request("GET", "/api/proxy/scans"), context(["scans"]))
    expect(response.status).toBe(429)
    expect(response.headers.get("content-type")).toBe("application/json")
  })
})
