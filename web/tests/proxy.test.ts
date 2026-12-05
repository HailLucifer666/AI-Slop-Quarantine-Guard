/**
 * The BFF proxy's contract: forward a named set of roots, refuse everything else, and
 * never let the browser hold a token.
 */
import { readFileSync } from "node:fs"
import { resolve } from "node:path"

import { describe, expect, it } from "vitest"

import {
  FORWARDED_METHODS,
  hasBody,
  PROXY_ROOTS,
  safeSegments,
  targetUrl,
} from "../lib/proxyPath"

const BASE = "http://localhost:8000"

describe("targetUrl", () => {
  it("builds an API URL under the allowlisted root", () => {
    expect(targetUrl(BASE, ["scans", "12"], "?x=1")).toBe(
      "http://localhost:8000/api/scans/12?x=1",
    )
  })

  it("keeps the liveness probe outside /api", () => {
    expect(targetUrl(BASE, ["healthz"], "")).toBe("http://localhost:8000/healthz")
  })

  it("strips a trailing slash from the base", () => {
    expect(targetUrl("http://api/", ["audit"], "")).toBe("http://api/api/audit")
  })

  it("refuses a root the dashboard does not use", () => {
    expect(targetUrl(BASE, ["admin", "tenants"], "")).toBeNull()
  })

  it("refuses traversal instead of normalising it", () => {
    expect(targetUrl(BASE, ["scans", "..", "admin"], "")).toBeNull()
    expect(targetUrl(BASE, ["scans", "..\\admin"], "")).toBeNull()
    expect(targetUrl(BASE, ["scans", "a/b"], "")).toBeNull()
  })

  it("refuses an empty path", () => {
    expect(targetUrl(BASE, [], "")).toBeNull()
    expect(safeSegments([])).toBe(false)
  })
})

describe("methods", () => {
  it("forwards exactly what the dashboard uses", () => {
    expect([...FORWARDED_METHODS].sort()).toEqual(["DELETE", "GET", "PATCH", "POST"])
    expect(FORWARDED_METHODS.has("HEAD")).toBe(false)
    expect(FORWARDED_METHODS.has("OPTIONS")).toBe(false)
  })

  it("only streams a body for methods that have one", () => {
    expect(hasBody("POST")).toBe(true)
    expect(hasBody("PATCH")).toBe(true)
    expect(hasBody("GET")).toBe(false)
  })
})

describe("the browser bundle", () => {
  it("never reads a public API URL or the token", () => {
    // Read the CLIENT module's SOURCE CODE (comments stripped): a NEXT_PUBLIC_ API URL
    // or an SQG_API_KEY reference in code here would ship the credential to every
    // visitor, which is exactly what the BFF exists to prevent. Comments are allowed
    // to name the variable — that is documentation, not a credential leak.
    const source = readFileSync(resolve(__dirname, "../lib/api.ts"), "utf8")
    const code = source
      .replace(/\/\*[\s\S]*?\*\//g, "")
      .replace(/\/\/.*$/gm, "")
    expect(code).not.toMatch(/NEXT_PUBLIC_API_URL/)
    expect(code).not.toMatch(/SQG_API_KEY/)
    expect(code).toMatch(/\/api\/proxy/)
  })

  it("allowlists only dashboard roots", () => {
    expect([...PROXY_ROOTS].sort()).toEqual(
      ["audit", "crew", "health", "healthz", "scans", "settings"],
    )
  })
})
