import { describe, it, expect } from "vitest"

import { CHECKS, RULE_IDS, checkName } from "@/lib/checks"
import type { CheckMeta } from "@/lib/checks"

/**
 * Integrity test for the SQG check catalog. The catalog is the single source the
 * UI iterates; every rule the backend can emit must appear here, and nothing
 * unimplemented may leak into the display.
 */

describe("web/lib/checks.ts — catalog integrity", () => {
  it("registers every implemented rule and no gaps in the shipped range", () => {
    // NOT a hand-kept literal: that assertion listed eight rules and failed the moment
    // five more shipped, while the UI silently omitted them (independent review,
    // 2026-12-04). The SET is pinned against `app.coverage.CAPABILITIES` by
    // `api/tests/test_decision_corpus.py::test_the_web_rule_catalog_matches_capabilities`
    // — one authority, read as text across the language boundary. Here we assert only
    // what this file can know: no duplicates, no unimplemented SQG008, and a contiguous
    // range, which is what "every rule the backend can emit" means locally.
    const ids = Object.keys(CHECKS).sort()
    expect(new Set(ids).size).toBe(ids.length)
    expect(ids).not.toContain("SQG008")
    const numbers = ids.map((id) => Number(id.slice(3)))
    for (let i = 1; i < numbers.length; i += 1) {
      // SQG008 is the one deliberate hole; every other step is +1.
      const gap = numbers[i] - numbers[i - 1]
      const isTheKnownHole = numbers[i - 1] === 7 && numbers[i] === 9
      expect(gap === 1 || isTheKnownHole).toBe(true)
    }
    expect(ids[0]).toBe("SQG001")
    expect(ids[ids.length - 1]).toBe("SQG014")
  })

  it("RULE_IDS mirrors CHECKS keys", () => {
    expect(RULE_IDS.sort()).toEqual(Object.keys(CHECKS).sort())
  })

  it("every registered check has id, name, blurb, blockEligible and severity", () => {
    Object.values(CHECKS).forEach((check) => {
      expect(check).toHaveProperty("id")
      expect(check).toHaveProperty("name")
      expect(check).toHaveProperty("blurb")
      expect(check).toHaveProperty("blockEligible")
      expect(check).toHaveProperty("severity")
      expect(typeof check.name).toBe("string")
      expect(check.name.length).toBeGreaterThan(0)
      expect(check.id).toMatch(/^SQG\d{3}$/)
      expect(typeof check.blockEligible).toBe("boolean")
      expect(["certain", "high", "medium", "clean"]).toContain(check.severity)
    })
  })

  it("severity matches the warm-ramp mapping in design/dashboard-overhaul.md §1a/§3.2", () => {
    expect(CHECKS.SQG001.severity).toBe("certain")
    expect(CHECKS.SQG002.severity).toBe("certain")
    expect(CHECKS.SQG003.severity).toBe("medium")
    expect(CHECKS.SQG004.severity).toBe("high")
    expect(CHECKS.SQG005.severity).toBe("high")
    expect(CHECKS.SQG006.severity).toBe("high")
    expect(CHECKS.SQG007.severity).toBe("medium")
    expect(CHECKS.SQG009.severity).toBe("medium")
    // The five v2 rules follow the same ONE colour axis: severity, never a second
    // palette. SQG011 is the only CERTAIN-tier newcomer (a proven absence fact).
    expect(CHECKS.SQG010.severity).toBe("high")
    expect(CHECKS.SQG011.severity).toBe("certain")
    expect(CHECKS.SQG012.severity).toBe("high")
    expect(CHECKS.SQG013.severity).toBe("medium")
    expect(CHECKS.SQG014.severity).toBe("medium")
  })

  it("SQG008 is absent by design", () => {
    expect(CHECKS).not.toHaveProperty("SQG008")
    expect(RULE_IDS).not.toContain("SQG008")
    expect(checkName("SQG008")).toBe("SQG008") // no lookup => id fallback
  })

  it("checkName resolves registered ids to human names", () => {
    expect(checkName("SQG001")).toBe("Hallucinated package")
    expect(checkName("SQG006")).toBe("Security issue")
  })

  it("blockEligible exactly on the G2 pair (SQG001/SQG002)", () => {
    expect(CHECKS.SQG001.blockEligible).toBe(true)
    expect(CHECKS.SQG002.blockEligible).toBe(true)
    Object.entries(CHECKS).forEach(([id, check]) => {
      if (!["SQG001", "SQG002"].includes(id)) {
        expect(check.blockEligible).toBe(false)
      }
    })
  })
})
