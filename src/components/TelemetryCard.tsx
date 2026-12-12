import { Activity, Database, ShieldAlert } from "lucide-react";
import {
  AUDIT_GRADES,
  PIPELINE_TARGETS,
  type PipelineTarget,
  type TelemetryStatsResponse,
} from "../shared/pipelineTypes";

interface TelemetryCardProps {
  readonly stats: TelemetryStatsResponse | null;
}

const TARGET_LABELS: Readonly<Record<PipelineTarget, string>> = {
  "github-actions": "GitHub Actions",
  "azure-pipelines": "Azure Pipelines",
  dockerfile: "Dockerfile",
};

export function TelemetryCard({ stats }: TelemetryCardProps) {
  if (stats === null || !stats.enabled || stats.totalEvents <= 0) {
    return null;
  }

  const maxTargetCount = Math.max(
    1,
    stats.targetDistribution["github-actions"],
    stats.targetDistribution["azure-pipelines"],
    stats.targetDistribution.dockerfile,
  );

  return (
    <section
      aria-label="Pulso comunitario"
      className="no-print flex flex-col gap-4 rounded-xl border border-white/[0.08] bg-[#11151c] p-4 sm:p-5"
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <Activity
            className="h-4 w-4 text-emerald-400"
            aria-hidden="true"
          />
          <h2 className="font-mono text-xs font-semibold uppercase tracking-wider text-[#edf0f5]">
            Pulso comunitario
          </h2>
        </div>

        <span className="inline-flex items-center gap-1.5 rounded-md border border-emerald-500/25 bg-emerald-500/10 px-2 py-0.5 font-mono text-[11px] text-emerald-300">
          <Database className="h-3 w-3" aria-hidden="true" />
          Zero-PII · D1 agregado
        </span>
      </div>

      <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-3">
        <div className="flex flex-col gap-0.5 rounded-lg border border-white/[0.07] bg-[#0d1015] p-3">
          <span className="font-mono text-[11px] text-[#7c8594]">
            Auditorías registradas
          </span>
          <span className="font-mono text-xl font-bold text-[#edf0f5]">
            {stats.totalAudits.toLocaleString("es")}
          </span>
        </div>

        <div className="flex flex-col gap-0.5 rounded-lg border border-white/[0.07] bg-[#0d1015] p-3">
          <span className="font-mono text-[11px] text-[#7c8594]">
            Pipelines generados
          </span>
          <span className="font-mono text-xl font-bold text-[#edf0f5]">
            {stats.totalBuilds.toLocaleString("es")}
          </span>
        </div>

        <div className="flex flex-col gap-0.5 rounded-lg border border-white/[0.07] bg-[#0d1015] p-3">
          <span className="font-mono text-[11px] text-[#7c8594]">
            Promedio global (auditorías)
          </span>
          <span className="font-mono text-xl font-bold text-emerald-300">
            {stats.averageAuditScore !== null
              ? `${stats.averageAuditScore}/100`
              : "—"}
          </span>
        </div>
      </div>

      <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
        <div className="flex flex-col gap-2.5 rounded-lg border border-white/[0.07] bg-[#0d1015] p-3">
          <span className="font-mono text-[11px] uppercase tracking-wider text-[#9aa3b2]">
            Desglose por plataforma
          </span>
          <div className="flex flex-col gap-2">
            {PIPELINE_TARGETS.map((target) => {
              const count = stats.targetDistribution[target];
              const pct = Math.round((count / maxTargetCount) * 100);
              return (
                <div key={target} className="flex flex-col gap-1">
                  <div className="flex items-center justify-between font-mono text-[11px]">
                    <span className="text-[#c6cdd8]">
                      {TARGET_LABELS[target]}
                    </span>
                    <span className="text-[#9aa3b2]">
                      {count.toLocaleString("es")}
                    </span>
                  </div>
                  <div className="h-1.5 w-full overflow-hidden rounded-full bg-white/[0.06]">
                    <div
                      className="h-full rounded-full bg-emerald-400/80"
                      style={{ width: `${pct}%` }}
                    />
                  </div>
                </div>
              );
            })}
          </div>

          <div className="mt-1 flex flex-wrap items-center gap-1.5 border-t border-white/[0.06] pt-2">
            {AUDIT_GRADES.map((grade) => (
              <span
                key={grade}
                className="rounded border border-white/[0.08] bg-[#12161d] px-2 py-0.5 font-mono text-[10px] text-[#9aa3b2]"
              >
                <span className="font-semibold text-[#edf0f5]">{grade}</span>:{" "}
                {stats.gradeDistribution[grade]}
              </span>
            ))}
          </div>
        </div>

        <div className="flex flex-col gap-2.5 rounded-lg border border-white/[0.07] bg-[#0d1015] p-3">
          <span className="inline-flex items-center gap-1.5 font-mono text-[11px] uppercase tracking-wider text-[#9aa3b2]">
            <ShieldAlert
              className="h-3.5 w-3.5 text-amber-400"
              aria-hidden="true"
            />
            Top reglas más detectadas
          </span>

          {stats.topRules.length === 0 ? (
            <p className="text-xs text-[#7c8594]">
              Sin reglas disparadas registradas todavía.
            </p>
          ) : (
            <ul className="flex flex-col gap-1.5">
              {stats.topRules.map((item) => (
                <li
                  key={item.ruleId}
                  className="flex items-center justify-between rounded-md border border-white/[0.06] bg-[#12161d] px-2.5 py-1.5 font-mono text-xs"
                >
                  <span className="rounded border border-amber-500/30 bg-amber-500/10 px-1.5 py-0.5 text-[11px] font-semibold text-amber-200">
                    {item.ruleId}
                  </span>
                  <span className="text-[11px] text-[#9aa3b2]">
                    {item.count.toLocaleString("es")}{" "}
                    {item.count === 1 ? "detección" : "detecciones"}
                  </span>
                </li>
              ))}
            </ul>
          )}
        </div>
      </div>
    </section>
  );
}
