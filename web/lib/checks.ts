/** SQG check catalog — plain-English metadata for non-technical users. */
import type { Confidence } from "./types"
import type { SeverityKey } from "./severity"

export interface CheckMeta {
  id: string
  name: string
  blurb: string
  /** True only for SQG001/SQG002 — the two rules whose CERTAIN findings may block (G2). */
  blockEligible: boolean
  /** This rule's typical severity tier — the ONE color axis for per-check UI
   * (charts, dots). Never a second, unrelated color palette (see severity.ts). */
  severity: SeverityKey
}

export const CHECKS: Record<string, CheckMeta> = {
  SQG001: { id: "SQG001", name: "Hallucinated package", blurb: "A dependency that doesn't exist in its registry — a classic AI invention.", blockEligible: true, severity: "certain" },
  SQG002: { id: "SQG002", name: "Leaked secret", blurb: "An API key, token, or password committed into the code.", blockEligible: true, severity: "certain" },
  SQG003: { id: "SQG003", name: "Placeholder code", blurb: "TODO/FIXME or unimplemented stubs left behind.", blockEligible: false, severity: "medium" },
  SQG004: { id: "SQG004", name: "Vulnerable dependency", blurb: "A package version with a known security advisory (CVE).", blockEligible: false, severity: "high" },
  SQG005: { id: "SQG005", name: "Risky license", blurb: "A dependency whose license may conflict with your project.", blockEligible: false, severity: "high" },
  SQG006: { id: "SQG006", name: "Security issue", blurb: "A potentially dangerous code pattern flagged by static analysis.", blockEligible: false, severity: "high" },
  SQG007: { id: "SQG007", name: "Possible typosquat", blurb: "A dependency whose name closely resembles a popular package — verify it's the one you meant. Advisory only.", blockEligible: false, severity: "medium" },
  // SQG008 is specified but not built, so it is deliberately absent rather than shown
  // as a check that always finds nothing.
  SQG009: { id: "SQG009", name: "Longer than it needs to be", blurb: "Several lines of code that one equivalent line replaces. Each finding shows the shorter version, worked out from the code itself. Python only, advisory.", blockEligible: false, severity: "medium" },
  // SQG010-SQG014 shipped AFTER this catalogue was written and were never added, so the
  // dashboard counted their findings in the total and showed them in no breakdown. Kept
  // in sync with `app.coverage.CAPABILITIES` by name — the backend list is derived, this
  // one cannot be (a different language at build time), so it is the one place that
  // needs a human when a rule lands. `test_rule_catalog_matches_capabilities` in the
  // backend pins the SET so a missing entry fails CI instead of vanishing from a chart.
  SQG010: { id: "SQG010", name: "Unresolved ref", blurb: "A CI action or container image tag that its registry answers 404 for — the reference does not exist. Proven when the registry answered.", blockEligible: false, severity: "high" },
  SQG011: { id: "SQG011", name: "Invented API", blurb: "A symbol or keyword argument the pinned SDK does not declare — code that would raise ImportError or TypeError. Read from the exact pinned wheel, never executed.", blockEligible: false, severity: "certain" },
  SQG012: { id: "SQG012", name: "Broken local import", blurb: "An import of a name nothing in this repository declares — usually a rename or delete that left the old name behind.", blockEligible: false, severity: "high" },
  SQG013: { id: "SQG013", name: "Vacuous test", blurb: "A test that calls code and asserts nothing, so it passes whatever the code does.", blockEligible: false, severity: "medium" },
  SQG014: { id: "SQG014", name: "Swallowed error", blurb: "An error handler whose entire body does nothing — the failure is discarded and nobody can see why.", blockEligible: false, severity: "medium" },
}

/**
 * Every implemented rule, in display order — the ONE list the UI iterates.
 *
 * Six components used to hardcode their own `["SQG001" … "SQG006"]`, so adding SQG007
 * left typosquat findings counted by the backend and invisible in every chart. Deriving
 * from CHECKS means a new rule appears everywhere the moment it is registered above,
 * instead of silently vanishing from whichever list nobody remembered to update.
 */
export const RULE_IDS: string[] = Object.keys(CHECKS)

export function checkName(ruleId: string): string {
  return CHECKS[ruleId]?.name ?? ruleId
}

/** Confidence → plain-English meaning. */
export const CONFIDENCE_LABEL: Record<Confidence, string> = {
  CERTAIN: "Proven fact",
  HIGH: "Likely",
  MEDIUM: "Worth a look",
}

export const CONFIDENCE_ORDER: Confidence[] = ["CERTAIN", "HIGH", "MEDIUM"]
