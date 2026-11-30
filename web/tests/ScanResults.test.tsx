import { describe, it, expect } from "vitest"
import { render } from "@testing-library/react"

import { ScanResults } from "@/components/wall/panels/ScanResults"
import type { Analytics, ScanDetail } from "@/lib/types"
import { mkScan } from "./fixtures"

function scanDetail(analytics: Partial<Analytics>): ScanDetail {
  const base = mkScan()
  return {
    ...base,
    analytics: { ...base.analytics!, ...analytics },
    findings: [],
    groups: null,
  } as unknown as ScanDetail
}

/**
 * Scan #40 regression: the file-coverage ring divided by files_read + files_skipped,
 * so a scan that read 43 of 15,703 files rendered 43/43 = 100%. The denominator is
 * the eligible universe, and the unexamined count is shown as files, not notes.
 */
describe("ScanResults — file coverage honesty", () => {
  it("uses the eligible universe as the denominator, not the files read", () => {
    const { container } = render(
      <ScanResults
        scan={scanDetail({
          files_total: 15703,
          files_read: 43,
          files_scanned: 43,
          unexamined_files: 15660,
          truncated: false,
        })}
      />,
    )

    expect(container.textContent).toContain("of 15,703")
    expect(container.textContent).toContain("15,660 eligible file(s) were not read")
    expect(container.textContent).not.toContain("of 43")
  })

  it("shows an empty state when no eligible file was read", () => {
    const { container } = render(
      <ScanResults
        scan={scanDetail({
          files_total: 0,
          files_read: 0,
          files_scanned: 0,
          unexamined_files: 0,
        })}
      />,
    )

    expect(container.textContent).toContain("No eligible files were read")
  })
})
