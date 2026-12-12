import { describe, expect, it } from "vitest";
import {
  KNOWN_RULE_IDS,
  type TelemetryEventPayload,
} from "../../shared/pipelineTypes";
import { createMockD1Database } from "./mockD1";
import {
  createEmptyTelemetryStats,
  readTelemetryStats,
  recordTelemetryEvent,
  telemetryEventSchema,
} from "./telemetryStore";

const VALID_AUDIT_EVENT: TelemetryEventPayload = {
  eventType: "audit",
  target: "github-actions",
  stack: null,
  score: 60,
  grade: "D",
  criticalCount: 1,
  highCount: 1,
  mediumCount: 0,
  lowCount: 0,
  topRuleId: "GHA-001",
};

describe("telemetryEventSchema (Zero-Code-Retention .strict())", () => {
  it("accepts valid anonymous events and every one of the 22 closed rule IDs", () => {
    expect(KNOWN_RULE_IDS).toHaveLength(22);
    for (const ruleId of KNOWN_RULE_IDS) {
      const parsed = telemetryEventSchema.safeParse({
        ...VALID_AUDIT_EVENT,
        topRuleId: ruleId,
      });
      expect(parsed.success).toBe(true);
    }

    expect(
      telemetryEventSchema.safeParse({ ...VALID_AUDIT_EVENT, topRuleId: null })
        .success,
    ).toBe(true);
  });

  it("rejects unknown or code-bearing fields (yaml, code, content, snippet, filename)", () => {
    const forbiddenFields = ["yaml", "code", "content", "snippet", "filename"];
    for (const field of forbiddenFields) {
      const result = telemetryEventSchema.safeParse({
        ...VALID_AUDIT_EVENT,
        [field]: "name: secret-workflow",
      });
      expect(result.success).toBe(false);
    }
  });

  it("rejects rule IDs outside the 22 known rules and out-of-range scores", () => {
    expect(
      telemetryEventSchema.safeParse({
        ...VALID_AUDIT_EVENT,
        topRuleId: "GHA-999",
      }).success,
    ).toBe(false);

    expect(
      telemetryEventSchema.safeParse({
        ...VALID_AUDIT_EVENT,
        score: 101,
      }).success,
    ).toBe(false);

    expect(
      telemetryEventSchema.safeParse({
        ...VALID_AUDIT_EVENT,
        score: -1,
      }).success,
    ).toBe(false);
  });
});

describe("telemetryStore D1 operations & degradation", () => {
  it("degrades cleanly when AUDIT_DB is undefined", async () => {
    const recordRes = await recordTelemetryEvent(undefined, VALID_AUDIT_EVENT);
    expect(recordRes).toEqual({
      recorded: false,
      reason: "telemetry_disabled",
    });

    const stats = await readTelemetryStats(undefined);
    expect(stats).toEqual(createEmptyTelemetryStats(false));
  });

  it("degrades cleanly when D1 table is unmigrated or throws", async () => {
    const { db } = createMockD1Database({ failOnQuery: true });

    const recordRes = await recordTelemetryEvent(db, VALID_AUDIT_EVENT);
    expect(recordRes).toEqual({
      recorded: false,
      reason: "telemetry_disabled",
    });

    const stats = await readTelemetryStats(db);
    expect(stats).toEqual(createEmptyTelemetryStats(false));
  });

  it("records anonymous events in mock D1 and computes accurate aggregates + Top rules", async () => {
    const { db, rows } = createMockD1Database();

    expect(await recordTelemetryEvent(db, VALID_AUDIT_EVENT)).toEqual({
      recorded: true,
    });
    expect(
      await recordTelemetryEvent(db, {
        ...VALID_AUDIT_EVENT,
        target: "dockerfile",
        score: 40,
        grade: "F",
        topRuleId: "DOC-001",
      }),
    ).toEqual({ recorded: true });
    expect(
      await recordTelemetryEvent(db, {
        eventType: "builder",
        target: "azure-pipelines",
        stack: "node",
        score: 100,
        grade: "A+",
        criticalCount: 0,
        highCount: 0,
        mediumCount: 0,
        lowCount: 0,
        topRuleId: null,
      }),
    ).toEqual({ recorded: true });
    expect(
      await recordTelemetryEvent(db, {
        ...VALID_AUDIT_EVENT,
        score: 80,
        grade: "B",
        topRuleId: "GHA-001",
      }),
    ).toEqual({ recorded: true });

    expect(rows).toHaveLength(4);

    const stats = await readTelemetryStats(db);
    expect(stats.enabled).toBe(true);
    expect(stats.totalEvents).toBe(4);
    expect(stats.totalAudits).toBe(3);
    expect(stats.totalBuilds).toBe(1);
    expect(stats.averageAuditScore).toBe(60);
    expect(stats.gradeDistribution).toEqual({
      "A+": 1,
      A: 0,
      B: 1,
      C: 0,
      D: 1,
      F: 1,
    });
    expect(stats.targetDistribution).toEqual({
      "github-actions": 2,
      "azure-pipelines": 1,
      dockerfile: 1,
    });
    expect(stats.topRules).toEqual([
      { ruleId: "GHA-001", count: 2 },
      { ruleId: "DOC-001", count: 1 },
    ]);
  });
});
