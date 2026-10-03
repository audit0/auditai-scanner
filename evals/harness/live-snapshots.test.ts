import { existsSync, readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { scanSnapshot } from "@auditai/scanner";
import { describe, expect, it } from "vitest";

/**
 * Eval gate for the database check: a fixture with `live-snapshot/` holds the snapshot the product's
 * query returns from a real Supabase Postgres after each variant's migrations
 * (evals/scripts/live-snapshots.sh). The rule must fire on the vulnerable database and stay silent on
 * the secure one, as it does on the migrations. Regenerate the snapshots when the query changes;
 * never edit them by hand.
 */
const FIXTURES = fileURLToPath(new URL("../fixtures/", import.meta.url));

const fixtures = readdirSync(FIXTURES).filter(
  (d) =>
    existsSync(join(FIXTURES, d, "expected-finding.json")) &&
    existsSync(join(FIXTURES, d, "live-snapshot", "vulnerable.json")),
);

const ruleHits = (fixture: string, variant: string, ruleId: string) => {
  const out = scanSnapshot(
    readFileSync(join(FIXTURES, fixture, "live-snapshot", `${variant}.json`), "utf8"),
    { now: "2026-10-03T00:00:00.000Z" },
  );
  if (!out.ok) throw new Error(out.error);
  return out.result.findings.filter((f) => f.ruleId === ruleId && f.status !== "suppressed");
};

describe("live snapshots of the fixture databases", () => {
  it("cover the rules that need triggers to judge a database", () => {
    expect(fixtures).toEqual(
      expect.arrayContaining([
        "047-self-assignable-role-column",
        "048-role-from-signup-metadata",
        "049-self-writable-entitlement-column",
      ]),
    );
  });

  describe.each(fixtures)("fixture %s", (name) => {
    const { ruleId } = JSON.parse(
      readFileSync(join(FIXTURES, name, "expected-finding.json"), "utf8"),
    ) as { ruleId: string };

    // vulnerable.json, secure.json and any further secure database (secure-trigger.json: the
    // vulnerable migrations held by a BEFORE trigger instead).
    const variants = readdirSync(join(FIXTURES, name, "live-snapshot"))
      .filter((f) => f.endsWith(".json"))
      .map((f) => f.slice(0, -".json".length));
    const secure = variants.filter((v) => v !== "vulnerable");

    it("were taken by a query that reads triggers", () => {
      expect(secure).toContain("secure");
      for (const variant of variants) {
        const raw = JSON.parse(
          readFileSync(join(FIXTURES, name, "live-snapshot", `${variant}.json`), "utf8"),
        ) as { triggers?: unknown };
        expect(Array.isArray(raw.triggers), variant).toBe(true);
      }
    });

    it("vulnerable database yields the expected finding", () => {
      expect(ruleHits(name, "vulnerable", ruleId).length).toBeGreaterThan(0);
    });

    it("every secure database yields none", () => {
      for (const variant of secure) expect(ruleHits(name, variant, ruleId), variant).toEqual([]);
    });
  });
});
