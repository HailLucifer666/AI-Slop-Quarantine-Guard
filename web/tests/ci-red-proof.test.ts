import { describe, expect, it } from "vitest"

// TEMPORARY red-proof control, 2026-11-29. This test must make the web CI job
// fail, proving .github/workflows/ci.yml actually executes Vitest. It is deleted
// with this throwaway branch immediately after the failing run is captured.
describe("CI Vitest red proof", () => {
  it("fails deliberately", () => {
    expect("CI did not run Vitest").toBe("CI ran Vitest and reported this failure")
  })
})
