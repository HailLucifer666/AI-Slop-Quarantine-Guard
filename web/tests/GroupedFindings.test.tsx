import { render, screen } from "@testing-library/react"
import { describe, expect, it } from "vitest"

import { GroupedFindings } from "@/components/findings/GroupedFindings"
import type { Finding, FindingGroups } from "@/lib/types"

function mkFinding(line: number, overrides: Partial<Finding> = {}): Finding {
  return {
    rule_id: "SQG002",
    category: "secret",
    confidence: "CERTAIN",
    block_eligible: true,
    file_path: "src/gemini.test.ts",
    line_start: line,
    line_end: line,
    // Every occurrence shares the snippet, so every occurrence shares the fingerprint.
    message: "AWS_ACCESS_KEY_ID detected",
    tool: "regex",
    fix_suggestion: null,
    evidence: { snippet: "AKIA…", context_before: [], context_after: [] },
    analyzer_version: "0.1",
    rule_version: "3.0",
    tool_version: "",
    evidence_hash: "h",
    fingerprint: "9dcc48135d8828c4",
    severity: null,
    cvss_score: null,
    cvss_vector: null,
    fix_versions: [],
    rule_url: "",
    remediation: null,
    ...overrides,
  }
}

const groups: FindingGroups = {
  groups_total: 1,
  findings_total: 2,
  collapsed_groups: 0,
  groups: [
    {
      key: "SQG002:src/gemini.test.ts",
      rule_id: "SQG002",
      title: "Leaked secrets",
      confidence: "CERTAIN",
      count: 2,
      file_count: 1,
      grouped: false,
      occurrences_shown: 2,
      occurrences: [
        {
          file_path: "src/gemini.test.ts",
          line_start: 2227,
          line_end: 2227,
          snippet: "AKIA…",
          fingerprint: "9dcc48135d8828c4",
        },
        {
          file_path: "src/gemini.test.ts",
          line_start: 2310,
          line_end: 2310,
          snippet: "AKIA…",
          fingerprint: "9dcc48135d8828c4",
        },
      ],
    },
  ],
}

describe("GroupedFindings — occurrence identity", () => {
  it("renders each occurrence with its OWN line, not the last one's", () => {
    // Two findings share one fingerprint (identical snippet, different lines). Looking
    // the finding up by fingerprint returned the second for both, so both cards showed
    // line 2310 — the scan #42 "seven identical cards for one line" corruption.
    const findings = [mkFinding(2227), mkFinding(2310)]
    render(<GroupedFindings groups={groups} findings={findings} />)
    expect(screen.getAllByText(/2227/).length).toBeGreaterThan(0)
    expect(screen.getAllByText(/2310/).length).toBeGreaterThan(0)
  })
})
