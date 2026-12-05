/**
 * Frontend mirror of the Stage 2 scan API JSON (api/app/store.py _row_to_dict +
 * api/app/scan.py finding_to_dict/aggregate). Keep these in lockstep with the backend.
 */

export type Confidence = "CERTAIN" | "HIGH" | "MEDIUM"
export type ScanStatus = "queued" | "running" | "completed" | "failed"
export type ScanSource = "url" | "zip" | "local"
// SQG008 is specified but not implemented, so it is absent by design.
export type RuleId =
  | "SQG001" | "SQG002" | "SQG003" | "SQG004"
  | "SQG005" | "SQG006" | "SQG007" | "SQG009"

export interface Evidence {
  snippet: string
  context_before: string[]
  context_after: string[]
}

export interface Advisory {
  id: string
  url: string
}

/** How a finding can be fixed.
 *
 * `kind: "patch"` means the replacement was derived mechanically from an authoritative
 * source (an OSV-named fixed version, a Semgrep autofix), so it is safe to render as a
 * one-click apply. Anything else is `"guidance"` — prose only, never a fake diff.
 */
export interface Remediation {
  kind: "patch" | "guidance"
  text: string
  suggested_replacement: string | null
  basis: string
  applicable: boolean
}

/** How strong the CLAIM is, orthogonal to confidence (which says how sure). Only a
 * PROVEN finding carries a witness a third party can re-check, and only PROVEN may
 * block. Absent on rows stored before RULE_VERSION 3.0 — treat undefined as heuristic. */
export type VerificationTier = "PROVEN" | "HEURISTIC" | "EXTERNAL_ADVISORY"

/** A machine-checkable reason to believe a finding: WHERE the fact was read, and
 * WHAT it said. Only present on proven findings. */
export interface Witness {
  kind: string
  authority: string
  observed: string
  digest: string
}

export interface Finding {
  rule_id: string
  category: string
  confidence: Confidence
  block_eligible: boolean
  /** 3.0 axes. Optional: findings stored before they shipped render as heuristic. */
  tier?: VerificationTier
  evidence_strength?: string
  verification_state?: string
  introduced_state?: string
  context_engine?: string
  source_engine?: string
  witness?: Witness | null
  counterevidence?: string[]
  limitations?: string[]
  /** Per-occurrence identity (fingerprint + position). Two identical snippets on ten
   * lines share a fingerprint but never an occurrence id. */
  occurrence_id?: string
  group_key?: string
  input_class?: string
  file_path: string
  line_start: number
  line_end: number
  message: string
  tool: string
  fix_suggestion: string | null
  evidence: Evidence
  /** Provenance. Render these — a finding a user can't trace is a claim, not a result. */
  analyzer_version: string
  rule_version: string
  tool_version: string
  evidence_hash: string
  /** Content-derived id, stable across scans and line moves. */
  fingerprint: string
  /** Empty means "not known", never "none apply" — do not render as "no CWE".
   * Absent (undefined) occurs on findings stored before these fields shipped:
   * historical rows are rendered as-is, so readers must treat absence the same
   * as empty. */
  cwe?: string[]
  advisories?: Advisory[]
  severity: string | null
  cvss_score: number | null
  cvss_vector: string | null
  fix_versions: string[]
  rule_url: string
  remediation: Remediation | null
}

/** Status of one check on one scan. Only `ran` makes "found nothing" meaningful;
 * `not_applicable` means the repository had nothing this check could read. */
export type RuleStatus =
  | "ran"
  | "partial"
  | "not_applicable"
  | "not_run_unsupported"
  | "not_run_engine_missing"
  | "not_run_disabled"
  | "errored"
  | "timed_out"

export interface RuleCoverage {
  rule_id: string
  title: string
  status: RuleStatus
  engine: string
  engine_version: string
  duration_ms: number | null
  findings: number
  /** Human-readable, e.g. ["Python (128 files)"] or ["npm"]. */
  covered: string[]
  /** What this check could NOT read, e.g. ["SQL (80 files)", "semgrep not installed"]. */
  not_covered: string[]
  detail: string
}

/** Per-rule coverage rollup. This is what makes a zero-findings result interpretable:
 * `clean` is true only when every check reached a conclusive result AND found nothing. */
export interface Coverage {
  rules_total: number
  rules_ran: number
  /** Required checks that had nothing in this repository to read. They do not
   * disqualify a clean result and are not counted as incomplete. */
  rules_applicable?: number
  rules_not_applicable?: number
  rules_incomplete: number
  fully_covered: boolean
  clean: boolean
  rules: RuleCoverage[]
}

/** One issue and every place it occurs, so volume can't bury severity. */
export interface FindingGroupOccurrence {
  file_path: string
  line_start: number
  line_end: number
  snippet: string
  fingerprint: string
}

export interface FindingGroup {
  key: string
  rule_id: string
  title: string
  confidence: Confidence
  /** True total, even when `occurrences` is capped. Always show this number. */
  count: number
  file_count: number
  grouped: boolean
  occurrences_shown: number
  occurrences: FindingGroupOccurrence[]
}

export interface FindingGroups {
  groups_total: number
  findings_total: number
  collapsed_groups: number
  groups: FindingGroup[]
}

export interface TopFile {
  file_path: string
  count: number
}

export interface Analytics {
  total_findings: number
  by_confidence: Record<string, number> // CERTAIN / HIGH / MEDIUM
  by_rule: Record<string, number> // rule id -> count (see lib/checks RULE_IDS)
  block_eligible: number
  top_files: TopFile[]
  files_scanned: number
  files_skipped: number
  /** Excluded by the SCANNED repository's own .gitignore/.dockerignore directory rules.
   * Separate from files_skipped because the cause differs: that is our size/type caps,
   * this is the repo's own rules. Both mean "not read". */
  files_suppressed: number
  /** Every check ran, found nothing, AND every file was actually read. NOT the same as
   * `total_findings === 0` — a scan where three checks could not run, or where files
   * went unread, is inconclusive, not clean. */
  clean: boolean
  fully_covered: boolean
  /** Eligible files the ingest could examine (read + unexamined). The honest
   * denominator: without it, a scan that read 43 of 15,703 files shows 43/43. */
  files_total?: number
  files_read?: number
  unexamined_by_reason?: Record<string, number>
  /** True when the memory budget stopped the read; results are explicitly partial. */
  truncated?: boolean
  budget_bytes?: number
  rules_ran: number
  rules_total: number
  rules_applicable?: number
  rules_not_applicable?: number
  rules_incomplete: number
  /** files_skipped + files_suppressed. Any value > 0 forces clean/fully_covered false. */
  unexamined_files: number
}

/** Live phase progress while a scan runs (cleared on finish). Honest: real phase
 * index over the analyzers, no invented %/ETA. The worker also emits pre-analyzer
 * phases (cloning / reading) where total is 0 (indeterminate) and files_total is
 * null until the file set is known. */
export interface ScanProgress {
  phase: string // cloning | reading | dependencies | placeholders | secrets | vulnerabilities | sast | licenses | typosquat | simplify | reporting
  index: number // completed analyzer count, 1..total (0 during pre-analyzer phases)
  total: number // 0 for the pre-analyzer phases
  findings_so_far: number
  files_total: number | null
}

export interface ScanSummary {
  id: number
  source: ScanSource
  ref: string
  status: ScanStatus
  files_scanned: number
  files_skipped: number
  /** Present on scans recorded after the inventory work: the eligible universe and
   * the true unexamined file count. Optional for historical rows. */
  files_total?: number
  files_read?: number
  unexamined_files?: number
  truncated?: boolean
  duration_ms: number | null
  error: string | null
  analytics: Analytics | null
  coverage: Coverage | null
  /** Clustered findings, computed server-side so the dashboard and the PR comment
   * always report the same totals. Null for scans stored before grouping existed. */
  groups: FindingGroups | null
  progress: ScanProgress | null
  skipped: string[]
  suppressed: string[]
  created_at: string | null
  completed_at: string | null
  heartbeat_at: string | null
  /** Provenance: exactly what was analyzed. A re-scan of unchanged code produces a NEW
   * id with a MATCHING content_hash — evidence of a fresh run, not a cached one. */
  resolved_sha: string | null
  content_hash: string | null
  file_count: number | null
  ingested_at: string | null
  engine_versions: { rules_version?: string; engines?: Record<string, string | null> } | null
}

export interface ScanDetail extends ScanSummary {
  findings: Finding[]
  /** How many queued scans precede this one — set by the DETAIL endpoint only
   * while status is queued (0 = next up; a running scan is not queued and counts
   * for nobody). The list endpoint never sets it: computing it per row would be
   * a count per scan (review finding, 2026-11-13). */
  queue_position?: number | null
}

export interface ScanListPage {
  scans: ScanSummary[]
  total: number
  has_more: boolean
}

/** GET /api/scans/summary — cross-scan rollup for the dashboard overview. */
export interface ScansSummary {
  scanned_in_range: number
  /** null when no scans completed in range — "no data", never 100%. */
  clean_pass_rate: number | null
  /** How many of those scans had at least one check that couldn't finish — the caveat
   * that belongs next to any pass rate. */
  scans_with_incomplete_coverage: number
  certain_total: number
  findings_total: number
  by_rule: Record<string, number>
  top_files: TopFile[]
}

export const TERMINAL_STATUSES: ScanStatus[] = ["completed", "failed"]
export const isTerminal = (s: ScanStatus) => TERMINAL_STATUSES.includes(s)

/** The Crew (Phase 7) — advisory AI explanation of one finding. */
export interface Explanation {
  explanation: string
  why_it_matters: string
  how_to_fix: string
}

/** Global gate settings (Phase 8). Saved prefs only — blocking enforcement is Phase 9. */
export interface AppSettings {
  block_mode: boolean
  blocked_rules: string[]
  retention_days: number
  updated_at: string | null
}

/** One audit-trail entry — the lifecycle record of a Guard action. */
export interface AuditEntry {
  id: number
  action: string
  details: Record<string, unknown> | null
  created_at: string | null
}
