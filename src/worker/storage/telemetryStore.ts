import { z } from "zod";
import {
  AUDIT_GRADES,
  BUILDER_STACKS,
  KNOWN_RULE_IDS,
  PIPELINE_TARGETS,
  TELEMETRY_EVENT_TYPES,
  type AuditGrade,
  type KnownRuleId,
  type PipelineTarget,
  type TelemetryEventPayload,
  type TelemetryRecordResponse,
  type TelemetryStatsResponse,
  type TopRuleStat,
} from "../../shared/pipelineTypes";

export const MAX_TELEMETRY_BODY_BYTES = 2048;

export const telemetryEventSchema = z
  .object({
    eventType: z.enum(TELEMETRY_EVENT_TYPES),
    target: z.enum(PIPELINE_TARGETS),
    stack: z.enum(BUILDER_STACKS).nullable(),
    score: z.number().int().min(0).max(100),
    grade: z.enum(AUDIT_GRADES),
    criticalCount: z.number().int().min(0).max(500),
    highCount: z.number().int().min(0).max(500),
    mediumCount: z.number().int().min(0).max(500),
    lowCount: z.number().int().min(0).max(500),
    topRuleId: z.enum(KNOWN_RULE_IDS).nullable(),
  })
  .strict();

const KNOWN_RULE_SET = new Set<string>(KNOWN_RULE_IDS);

function isKnownRuleId(value: unknown): value is KnownRuleId {
  return typeof value === "string" && KNOWN_RULE_SET.has(value);
}

function toSafeInt(value: unknown): number {
  if (typeof value === "number" && Number.isFinite(value)) {
    return Math.max(0, Math.trunc(value));
  }
  return 0;
}

function toSafeNullableNumber(value: unknown): number | null {
  if (typeof value === "number" && Number.isFinite(value)) {
    return Math.round(value * 10) / 10;
  }
  return null;
}

export function createEmptyTelemetryStats(
  enabled: boolean,
): TelemetryStatsResponse {
  const gradeDistribution: Record<AuditGrade, number> = {
    "A+": 0,
    A: 0,
    B: 0,
    C: 0,
    D: 0,
    F: 0,
  };
  const targetDistribution: Record<PipelineTarget, number> = {
    "github-actions": 0,
    "azure-pipelines": 0,
    dockerfile: 0,
  };

  return {
    enabled,
    totalEvents: 0,
    totalAudits: 0,
    totalBuilds: 0,
    averageAuditScore: null,
    gradeDistribution,
    targetDistribution,
    topRules: [],
  };
}

interface AggregateRow {
  readonly total_events: unknown;
  readonly total_audits: unknown;
  readonly total_builds: unknown;
  readonly avg_audit_score: unknown;
  readonly grade_a_plus: unknown;
  readonly grade_a: unknown;
  readonly grade_b: unknown;
  readonly grade_c: unknown;
  readonly grade_d: unknown;
  readonly grade_f: unknown;
  readonly target_gha: unknown;
  readonly target_azp: unknown;
  readonly target_doc: unknown;
}

interface TopRuleRow {
  readonly rule_id: unknown;
  readonly hit_count: unknown;
}

export async function recordTelemetryEvent(
  db: D1Database | undefined,
  event: TelemetryEventPayload,
): Promise<TelemetryRecordResponse> {
  if (db === undefined) {
    return { recorded: false, reason: "telemetry_disabled" };
  }

  try {
    await db
      .prepare(
        `INSERT INTO ci_telemetry (
          event_type,
          target,
          stack,
          score,
          grade,
          critical_count,
          high_count,
          medium_count,
          low_count,
          top_rule_id
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .bind(
        event.eventType,
        event.target,
        event.stack,
        event.score,
        event.grade,
        event.criticalCount,
        event.highCount,
        event.mediumCount,
        event.lowCount,
        event.topRuleId,
      )
      .run();

    return { recorded: true };
  } catch {
    return { recorded: false, reason: "telemetry_disabled" };
  }
}

export async function readTelemetryStats(
  db: D1Database | undefined,
): Promise<TelemetryStatsResponse> {
  if (db === undefined) {
    return createEmptyTelemetryStats(false);
  }

  try {
    const aggregateQuery = db
      .prepare(
        `SELECT
          COUNT(*) AS total_events,
          COALESCE(SUM(CASE WHEN event_type = 'audit' THEN 1 ELSE 0 END), 0) AS total_audits,
          COALESCE(SUM(CASE WHEN event_type = 'builder' THEN 1 ELSE 0 END), 0) AS total_builds,
          AVG(CASE WHEN event_type = 'audit' THEN score END) AS avg_audit_score,
          COALESCE(SUM(CASE WHEN grade = 'A+' THEN 1 ELSE 0 END), 0) AS grade_a_plus,
          COALESCE(SUM(CASE WHEN grade = 'A' THEN 1 ELSE 0 END), 0) AS grade_a,
          COALESCE(SUM(CASE WHEN grade = 'B' THEN 1 ELSE 0 END), 0) AS grade_b,
          COALESCE(SUM(CASE WHEN grade = 'C' THEN 1 ELSE 0 END), 0) AS grade_c,
          COALESCE(SUM(CASE WHEN grade = 'D' THEN 1 ELSE 0 END), 0) AS grade_d,
          COALESCE(SUM(CASE WHEN grade = 'F' THEN 1 ELSE 0 END), 0) AS grade_f,
          COALESCE(SUM(CASE WHEN target = 'github-actions' THEN 1 ELSE 0 END), 0) AS target_gha,
          COALESCE(SUM(CASE WHEN target = 'azure-pipelines' THEN 1 ELSE 0 END), 0) AS target_azp,
          COALESCE(SUM(CASE WHEN target = 'dockerfile' THEN 1 ELSE 0 END), 0) AS target_doc
        FROM ci_telemetry`,
      )
      .first<AggregateRow>();

    const topRulesQuery = db
      .prepare(
        `SELECT top_rule_id AS rule_id, COUNT(*) AS hit_count
        FROM ci_telemetry
        WHERE top_rule_id IS NOT NULL
        GROUP BY top_rule_id
        ORDER BY hit_count DESC, top_rule_id ASC
        LIMIT 5`,
      )
      .all<TopRuleRow>();

    const [aggregateRow, topRulesResult] = await Promise.all([
      aggregateQuery,
      topRulesQuery,
    ]);

    if (aggregateRow === null) {
      return createEmptyTelemetryStats(true);
    }

    const totalEvents = toSafeInt(aggregateRow.total_events);
    if (totalEvents === 0) {
      return createEmptyTelemetryStats(true);
    }

    const topRules: TopRuleStat[] = [];
    for (const row of topRulesResult.results) {
      if (isKnownRuleId(row.rule_id)) {
        const count = toSafeInt(row.hit_count);
        if (count > 0) {
          topRules.push({ ruleId: row.rule_id, count });
        }
      }
    }

    return {
      enabled: true,
      totalEvents,
      totalAudits: toSafeInt(aggregateRow.total_audits),
      totalBuilds: toSafeInt(aggregateRow.total_builds),
      averageAuditScore: toSafeNullableNumber(aggregateRow.avg_audit_score),
      gradeDistribution: {
        "A+": toSafeInt(aggregateRow.grade_a_plus),
        A: toSafeInt(aggregateRow.grade_a),
        B: toSafeInt(aggregateRow.grade_b),
        C: toSafeInt(aggregateRow.grade_c),
        D: toSafeInt(aggregateRow.grade_d),
        F: toSafeInt(aggregateRow.grade_f),
      },
      targetDistribution: {
        "github-actions": toSafeInt(aggregateRow.target_gha),
        "azure-pipelines": toSafeInt(aggregateRow.target_azp),
        dockerfile: toSafeInt(aggregateRow.target_doc),
      },
      topRules,
    };
  } catch {
    return createEmptyTelemetryStats(false);
  }
}
