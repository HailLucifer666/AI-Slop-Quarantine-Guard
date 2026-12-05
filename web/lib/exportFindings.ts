import type { Finding, FindingGroup, ScanDetail } from "./types"
import { checkName } from "./checks"
import { shortRef } from "./format"

/**
 * Consolidate a scan into one structured, AI-ready Markdown prompt.
 *
 * Rewritten 2026-12-02 after audit. The previous version exported every finding as
 * flat prose with a fixed ``` fence and carried `fix_suggestion` verbatim — so a
 * destructive instruction ("Remove 'pkg'") reached an assistant even when the finding
 * was a heuristic, and a repository-controlled snippet containing ``` could close the
 * fence and have the rest read as instructions. Three structural changes:
 *
 *  1. It opens with what was NOT examined. An export that omits the blind spots is
 *     the same lie as an on-screen report that hides them.
 *  2. Findings are split by tier: only PROVEN findings get details, witnesses and
 *     remediation; heuristics are grouped counts plus sample locations; low-severity
 *     noise collapses to one line per rule.
 *  3. Every repo-controlled string is fence-escaped (a fence longer than any run
 *     inside the content) and stripped of control and bidirectional characters.
 *
 * Only an APPLICABLE patch is exported as a suggested change. Unvalidated prose is
 * not exported at all — the reader is told to fix by hand and verify the witness.
 */

/** Strip C0/C1 controls (except \n and \t) and all bidi override characters.
 *
 * Bidi overrides (U+202A–U+202E, U+2066–U+2069) reorder rendered text, which is how a
 * snippet can display one thing while an assistant reads another.
 */
export function stripUnsafeCharacters(text: string): string {
  let out = ""
  for (const ch of text) {
    const code = ch.codePointAt(0) ?? 0
    const isControl =
      (code < 0x20 && ch !== "\n" && ch !== "\t") || (code >= 0x7f && code <= 0x9f)
    const isBidi =
      (code >= 0x202a && code <= 0x202e) || (code >= 0x2066 && code <= 0x2069)
    if (!isControl && !isBidi) out += ch
  }
  return out
}

/** A fence strictly longer than the longest backtick/tilde run inside `text`.
 *
 * Markdown closes a fence on a line holding at least as many of the same character,
 * so a snippet containing ``` would end ours and let the rest be read as instructions.
 */
export function safeFence(text: string): string {
  let longestBacktick = 0
  let longestTilde = 0
  let runChar = ""
  let run = 0
  for (const ch of text) {
    if (ch === runChar) {
      run += 1
    } else {
      runChar = ch
      run = 1
    }
    if (ch === "`") longestBacktick = Math.max(longestBacktick, run)
    if (ch === "~") longestTilde = Math.max(longestTilde, run)
  }
  const backtick = "`".repeat(Math.max(3, longestBacktick + 1))
  const tilde = "~".repeat(Math.max(3, longestTilde + 1))
  // Prefer backticks unless the content would need an absurdly long one.
  return backtick.length <= 8 ? backtick : tilde
}

function fenced(text: string, language = ""): string[] {
  const fence = safeFence(text)
  return [`${fence}${language}`, text, fence]
}

function safe(text: string | null | undefined): string {
  return stripUnsafeCharacters(text ?? "")
}

function location(f: Finding): string {
  const end = f.line_end && f.line_end !== f.line_start ? `-${f.line_end}` : ""
  return `${safe(f.file_path)}:${f.line_start}${end}`
}

function tierOf(f: Finding): "PROVEN" | "HEURISTIC" | "EXTERNAL_ADVISORY" {
  // Absent tier = a row stored before RULE_VERSION 3.0. Read it as heuristic: the
  // conservative reading, and the one that matches "no witness, no proof".
  return f.tier ?? "HEURISTIC"
}

function scopeSection(scan: ScanDetail): string[] {
  const filesRead = scan.analytics?.files_read ?? scan.files_read ?? scan.files_scanned
  const filesTotal = scan.analytics?.files_total ?? scan.files_total ?? filesRead
  const unexamined = scan.analytics?.unexamined_files ?? scan.unexamined_files ?? 0
  const suppressed = scan.analytics?.files_suppressed ?? 0
  const truncated = scan.analytics?.truncated ?? scan.truncated ?? false

  const lines: string[] = ["## Verification Scope & Blind Spots", ""]
  lines.push(
    `- Files examined: ${filesRead} of ${filesTotal}${truncated ? " (memory budget reached)" : ""}`,
  )
  if (unexamined > 0) {
    lines.push(`- Eligible files NOT read: ${unexamined}`)
    for (const [reason, count] of Object.entries(scan.analytics?.unexamined_by_reason ?? {})) {
      lines.push(`  - ${safe(reason)}: ${count}`)
    }
  }
  if (suppressed > 0) {
    lines.push(`- Directories excluded by the repository's own ignore rules: ${suppressed}`)
  }
  if (scan.files_skipped > 0) {
    lines.push(`- Files skipped during ingest: ${scan.files_skipped}`)
  }
  const gaps = (scan.coverage?.rules ?? []).filter(
    (r) => r.status !== "ran" && r.status !== "not_applicable",
  )
  if (gaps.length > 0) {
    lines.push("- Checks that did not reach a conclusion:")
    for (const rule of gaps) {
      lines.push(`  - ${rule.rule_id} (${safe(rule.title)}): ${safe(rule.detail) || safe(rule.status)}`)
    }
  }
  const notCovered = (scan.coverage?.rules ?? []).filter((r) => r.not_covered.length > 0)
  if (notCovered.length > 0) {
    lines.push("- What each check could not read:")
    for (const rule of notCovered) {
      lines.push(`  - ${rule.rule_id}: ${rule.not_covered.map(safe).join(", ")}`)
    }
  }
  lines.push("")
  lines.push(
    "**Do not assume anything outside this scope is clean.** Unread files, unsupported " +
      "languages and unfinished checks are UNKNOWN, not absent. If a fix depends on a file " +
      "listed above as unread, say so instead of guessing.",
  )
  lines.push("")
  return lines
}

/** Root-cause grouping for the export, independent of whether the backend grouped. */
function groupFindings(findings: Finding[]): Map<string, Finding[]> {
  const groups = new Map<string, Finding[]>()
  for (const f of findings) {
    const key = `${f.rule_id}|${f.message}`
    const bucket = groups.get(key)
    if (bucket) bucket.push(f)
    else groups.set(key, [f])
  }
  return groups
}

function provenSection(findings: Finding[]): string[] {
  const lines: string[] = [`## 1. Proven findings — ${findings.length}`, ""]
  if (findings.length === 0) {
    lines.push("None. Nothing below this heading is a machine-checkable claim about the real world.")
    lines.push("")
    return lines
  }
  lines.push(
    "Each item carries a witness: a source a third party can re-open and see the same " +
      "fact. These are the only findings that can block a merge.",
  )
  lines.push("")
  findings.forEach((f, i) => {
    lines.push(`### 1.${i + 1} [PROVEN] ${f.rule_id} — ${safe(checkName(f.rule_id))}`)
    lines.push(`- Where: \`${location(f)}\``)
    lines.push(`- Problem: ${safe(f.message)}`)
    if (f.witness) {
      lines.push(
        `- Witness: ${safe(f.witness.kind)} — ${safe(f.witness.authority)} → ${safe(f.witness.observed)}`,
      )
    }
    const snippet = f.evidence?.snippet?.trim()
    if (snippet) {
      lines.push("- Evidence:")
      lines.push(...fenced(safe(snippet)))
    }
    // Only an applicable patch is exportable. `fix_suggestion` is detector prose;
    // acting on it can delete a live dependency or a real credential.
    if (f.remediation?.applicable && f.remediation.suggested_replacement) {
      lines.push("- Validated change:")
      lines.push(...fenced(safe(f.remediation.suggested_replacement), "diff"))
      if (f.remediation.basis) lines.push(`  (${safe(f.remediation.basis)})`)
    } else {
      lines.push("- Action: verify the witness, then fix by hand. No automatic patch is offered.")
    }
    lines.push("")
  })
  return lines
}

function heuristicSection(findings: Finding[]): string[] {
  const lines: string[] = [`## 2. Heuristic and external findings — ${findings.length}`, ""]
  if (findings.length === 0) {
    lines.push("None.")
    lines.push("")
    return lines
  }
  lines.push(
    "Pattern matches and third-party reports. Review before changing anything: a heuristic " +
      "is not a proof, and an external tool's finding cannot be re-checked from here.",
  )
  lines.push("")
  const groups = [...groupFindings(findings).entries()].sort((a, b) => b[1].length - a[1].length)
  for (const [, bucket] of groups) {
    const first = bucket[0]
    lines.push(
      `- **${first.rule_id}** ${safe(checkName(first.rule_id))} · ${tierOf(first)} · ` +
        `${bucket.length} occurrence${bucket.length === 1 ? "" : "s"} in ` +
        `${new Set(bucket.map((f) => f.file_path)).size} file(s)`,
    )
    lines.push(
      `  - Sample locations: ${bucket.slice(0, 3).map((f) => `\`${location(f)}\``).join(", ")}`,
    )
  }
  lines.push("")
  return lines
}

function lowPrioritySection(findings: Finding[]): string[] {
  if (findings.length === 0) return []
  const byRule = new Map<string, number>()
  for (const f of findings) byRule.set(f.rule_id, (byRule.get(f.rule_id) ?? 0) + 1)
  const lines = ["## 3. Low-priority counts", "", "Collapsed: this is volume, not priority.", ""]
  for (const [rule, count] of byRule) {
    lines.push(`- ${rule} ${safe(checkName(rule))}: ${count}`)
  }
  lines.push("")
  return lines
}

export function buildFixPrompt(scan: ScanDetail): string {
  const all = scan.findings
  const proven = all.filter((f) => tierOf(f) === "PROVEN")
  const heuristic = all.filter((f) => tierOf(f) === "HEURISTIC")
  const external = all.filter((f) => tierOf(f) === "EXTERNAL_ADVISORY")
  // Medium-confidence non-proven findings are noise in an export: counted, not itemized.
  const lowPriority = heuristic.filter((f) => f.confidence === "MEDIUM")
  const lowSet = new Set(lowPriority)
  const heuristicDetailed = heuristic.filter((f) => !lowSet.has(f))

  const filesRead = scan.analytics?.files_read ?? scan.files_read ?? scan.files_scanned
  const filesTotal = scan.analytics?.files_total ?? scan.files_total ?? filesRead
  const shaPart = scan.resolved_sha ? ` · commit ${scan.resolved_sha.slice(0, 10)}` : ""
  const rulesVer = scan.engine_versions?.rules_version
  const rulesPart = rulesVer ? ` · rules v${rulesVer}` : ""

  const out: string[] = []
  out.push(`# Code-scan findings — ${safe(shortRef(scan.ref))} (scan #${scan.id}${shaPart}${rulesPart})`)
  out.push(
    `${all.length} finding${all.length === 1 ? "" : "s"} · ${proven.length} proven · ` +
      `${heuristicDetailed.length + external.length} heuristic/advisory · ` +
      `${lowPriority.length} low-priority · ${filesRead} of ${filesTotal} files examined`,
  )
  out.push("")
  out.push(...scopeSection(scan))
  out.push(...provenSection(proven))
  out.push(...heuristicSection([...heuristicDetailed, ...external]))
  out.push(...lowPrioritySection(lowPriority))
  out.push(
    "Work in this order: prove or disprove each witnessed item, then review the heuristic " +
      "groups against their sample locations. Ask before changing anything whose evidence " +
      "you could not re-read.",
  )
  return out.join("\n")
}

/** Grouped findings straight from the backend, for callers that want the raw structure. */
export function exportGroups(scan: ScanDetail): FindingGroup[] {
  return scan.groups?.groups ?? []
}
