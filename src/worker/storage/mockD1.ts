export interface StoredTelemetryRow {
  readonly event_type: string;
  readonly target: string;
  readonly stack: string | null;
  readonly score: number;
  readonly grade: string;
  readonly critical_count: number;
  readonly high_count: number;
  readonly medium_count: number;
  readonly low_count: number;
  readonly top_rule_id: string | null;
}

export function createMockD1Database(options?: {
  readonly failOnQuery?: boolean;
  readonly initialRows?: readonly StoredTelemetryRow[];
}): { readonly db: D1Database; readonly rows: StoredTelemetryRow[] } {
  const rows: StoredTelemetryRow[] = [...(options?.initialRows ?? [])];
  const failOnQuery = options?.failOnQuery === true;

  const mockDb = {
    prepare(sql: string) {
      let boundValues: unknown[] = [];

      const statement = {
        bind(...values: unknown[]) {
          boundValues = values;
          return statement;
        },
        async run() {
          if (failOnQuery) {
            throw new Error("D1_ERROR: no such table: ci_telemetry");
          }
          if (sql.includes("INSERT INTO ci_telemetry")) {
            rows.push({
              event_type: String(boundValues[0] ?? ""),
              target: String(boundValues[1] ?? ""),
              stack:
                boundValues[2] === null || boundValues[2] === undefined
                  ? null
                  : String(boundValues[2]),
              score: Number(boundValues[3] ?? 0),
              grade: String(boundValues[4] ?? "F"),
              critical_count: Number(boundValues[5] ?? 0),
              high_count: Number(boundValues[6] ?? 0),
              medium_count: Number(boundValues[7] ?? 0),
              low_count: Number(boundValues[8] ?? 0),
              top_rule_id:
                boundValues[9] === null || boundValues[9] === undefined
                  ? null
                  : String(boundValues[9]),
            });
          }
          return { success: true, meta: {}, results: [] };
        },
        async first<T = Record<string, unknown>>(): Promise<T | null> {
          if (failOnQuery) {
            throw new Error("D1_ERROR: no such table: ci_telemetry");
          }
          if (sql.includes("COUNT(*) AS total_events")) {
            const audits = rows.filter((r) => r.event_type === "audit");
            const builds = rows.filter((r) => r.event_type === "builder");
            const avgAuditScore =
              audits.length > 0
                ? audits.reduce((sum, r) => sum + r.score, 0) / audits.length
                : null;

            const aggregate = {
              total_events: rows.length,
              total_audits: audits.length,
              total_builds: builds.length,
              avg_audit_score: avgAuditScore,
              grade_a_plus: rows.filter((r) => r.grade === "A+").length,
              grade_a: rows.filter((r) => r.grade === "A").length,
              grade_b: rows.filter((r) => r.grade === "B").length,
              grade_c: rows.filter((r) => r.grade === "C").length,
              grade_d: rows.filter((r) => r.grade === "D").length,
              grade_f: rows.filter((r) => r.grade === "F").length,
              target_gha: rows.filter((r) => r.target === "github-actions")
                .length,
              target_azp: rows.filter((r) => r.target === "azure-pipelines")
                .length,
              target_doc: rows.filter((r) => r.target === "dockerfile").length,
            };
            return aggregate as unknown as T;
          }
          return null;
        },
        async all<T = Record<string, unknown>>(): Promise<{
          results: T[];
          success: boolean;
          meta: Record<string, unknown>;
        }> {
          if (failOnQuery) {
            throw new Error("D1_ERROR: no such table: ci_telemetry");
          }
          if (sql.includes("GROUP BY top_rule_id")) {
            const counts = new Map<string, number>();
            for (const row of rows) {
              if (row.top_rule_id !== null) {
                counts.set(
                  row.top_rule_id,
                  (counts.get(row.top_rule_id) ?? 0) + 1,
                );
              }
            }
            const sorted = [...counts.entries()]
              .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
              .slice(0, 5)
              .map(([rule_id, hit_count]) => ({ rule_id, hit_count }));

            return {
              results: sorted as unknown as T[],
              success: true,
              meta: {},
            };
          }
          return { results: [], success: true, meta: {} };
        },
      };

      return statement;
    },
  } as unknown as D1Database;

  return { db: mockDb, rows };
}
