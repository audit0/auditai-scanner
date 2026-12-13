import type { Finding } from "@auditai/core";
import { describe, expect, it } from "vitest";
import { ENTERPRISE_LINE, enterpriseLine } from "./format.js";

const f = (status: Finding["status"]) => ({ status }) as Finding;

describe("enterpriseLine", () => {
  it("is shown when at least one finding is not suppressed", () => {
    expect(enterpriseLine([f("likely")])).toBe(ENTERPRISE_LINE);
    expect(enterpriseLine([f("suppressed"), f("confirmed")])).toBe(ENTERPRISE_LINE);
  });

  it("is never shown on a clean scan or when every finding is suppressed", () => {
    expect(enterpriseLine([])).toBeNull();
    expect(enterpriseLine([f("suppressed"), f("suppressed")])).toBeNull();
  });

  it("claims nothing it cannot back", () => {
    expect(ENTERPRISE_LINE).not.toMatch(/accepted by|auditor-accepted|our (security )?engineers/i);
    expect(ENTERPRISE_LINE).toContain("https://auditai.sh/enterprise");
  });
});
