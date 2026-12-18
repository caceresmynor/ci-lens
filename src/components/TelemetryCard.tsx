import { Activity, Database, ShieldAlert } from "lucide-react";
import { useI18n } from "../i18n/I18nContext";
import {
  AUDIT_GRADES,
  PIPELINE_TARGETS,
  type TelemetryStatsResponse,
} from "../shared/pipelineTypes";

interface TelemetryCardProps {
  readonly stats: TelemetryStatsResponse | null;
}

export function TelemetryCard({ stats }: TelemetryCardProps) {
  const { locale, messages } = useI18n();
  const t = messages.telemetry;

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
      aria-label={t.sectionTitle}
      className="no-print flex flex-col gap-4 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-4 sm:p-5"
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <Activity
            className="h-4 w-4 text-emerald-400"
            aria-hidden="true"
          />
          <h2 className="font-mono text-xs font-semibold uppercase tracking-wider text-[var(--text-primary)]">
            {t.sectionTitle}
          </h2>
        </div>

        <span className="inline-flex items-center gap-1.5 rounded-md border border-emerald-500/25 bg-emerald-500/10 px-2 py-0.5 font-mono text-[11px] text-emerald-300">
          <Database className="h-3 w-3" aria-hidden="true" />
          {t.badgeLabel}
        </span>
      </div>

      <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-3">
        <div className="flex flex-col gap-0.5 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-elevated)] p-3">
          <span className="font-mono text-[11px] text-[var(--text-muted)]">
            {t.recordedAudits}
          </span>
          <span className="font-mono text-xl font-bold text-[var(--text-primary)]">
            {stats.totalAudits.toLocaleString(locale)}
          </span>
        </div>

        <div className="flex flex-col gap-0.5 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-elevated)] p-3">
          <span className="font-mono text-[11px] text-[var(--text-muted)]">
            {t.generatedPipelines}
          </span>
          <span className="font-mono text-xl font-bold text-[var(--text-primary)]">
            {stats.totalBuilds.toLocaleString(locale)}
          </span>
        </div>

        <div className="flex flex-col gap-0.5 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-elevated)] p-3">
          <span className="font-mono text-[11px] text-[var(--text-muted)]">
            {t.globalAverage}
          </span>
          <span className="font-mono text-xl font-bold text-emerald-300">
            {stats.averageAuditScore !== null
              ? `${stats.averageAuditScore}/100`
              : "—"}
          </span>
        </div>
      </div>

      <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
        <div className="flex flex-col gap-2.5 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-elevated)] p-3">
          <span className="font-mono text-[11px] uppercase tracking-wider text-[var(--text-secondary)]">
            {t.platformBreakdown}
          </span>
          <div className="flex flex-col gap-2">
            {PIPELINE_TARGETS.map((target) => {
              const count = stats.targetDistribution[target];
              const pct = Math.round((count / maxTargetCount) * 100);
              return (
                <div key={target} className="flex flex-col gap-1">
                  <div className="flex items-center justify-between font-mono text-[11px]">
                    <span className="text-[var(--text-primary)]">
                      {messages.targets[target]}
                    </span>
                    <span className="text-[var(--text-secondary)]">
                      {count.toLocaleString(locale)}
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

          <div className="mt-1 flex flex-wrap items-center gap-1.5 border-t border-[var(--border-subtle)] pt-2">
            {AUDIT_GRADES.map((grade) => (
              <span
                key={grade}
                className="rounded border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-2 py-0.5 font-mono text-[10px] text-[var(--text-secondary)]"
              >
                <span className="font-semibold text-[var(--text-primary)]">
                  {grade}
                </span>
                : {stats.gradeDistribution[grade]}
              </span>
            ))}
          </div>
        </div>

        <div className="flex flex-col gap-2.5 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-elevated)] p-3">
          <span className="inline-flex items-center gap-1.5 font-mono text-[11px] uppercase tracking-wider text-[var(--text-secondary)]">
            <ShieldAlert
              className="h-3.5 w-3.5 text-amber-400"
              aria-hidden="true"
            />
            {t.topDetectedRules}
          </span>

          {stats.topRules.length === 0 ? (
            <p className="text-xs text-[var(--text-muted)]">{t.noRulesYet}</p>
          ) : (
            <ul className="flex flex-col gap-1.5">
              {stats.topRules.map((item) => (
                <li
                  key={item.ruleId}
                  className="flex items-center justify-between rounded-md border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-2.5 py-1.5 font-mono text-xs"
                >
                  <span className="rounded border border-amber-500/30 bg-amber-500/10 px-1.5 py-0.5 text-[11px] font-semibold text-amber-200">
                    {item.ruleId}
                  </span>
                  <span className="text-[11px] text-[var(--text-secondary)]">
                    {item.count.toLocaleString(locale)}{" "}
                    {item.count === 1
                      ? t.detectionSingular
                      : t.detectionPlural}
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
