import { AlertOctagon, AlertTriangle, Info, Wrench } from "lucide-react";
import { useMemo, useState } from "react";
import {
  OWASP_CICD_NAMES,
  type AuditReport,
  type FindingSeverity,
} from "../shared/pipelineTypes";

interface FindingsListProps {
  readonly report: AuditReport;
}

type SeverityFilter = "all" | "critical" | "high" | "medium" | "low";

const SEVERITY_META: Readonly<
  Record<
    FindingSeverity,
    { readonly label: string; readonly badge: string; readonly border: string }
  >
> = {
  critical: {
    label: "Crítico",
    badge: "border-red-500/45 bg-red-500/15 text-red-300",
    border: "border-l-red-400",
  },
  high: {
    label: "Alto",
    badge: "border-amber-500/45 bg-amber-500/15 text-amber-300",
    border: "border-l-amber-400",
  },
  medium: {
    label: "Medio",
    badge: "border-yellow-500/35 bg-yellow-500/10 text-yellow-200",
    border: "border-l-yellow-300",
  },
  low: {
    label: "Bajo",
    badge: "border-white/15 bg-white/[0.06] text-[#c6cdd8]",
    border: "border-l-slate-400",
  },
  info: {
    label: "Info",
    badge: "border-sky-500/35 bg-sky-500/10 text-sky-300",
    border: "border-l-sky-400",
  },
};

export function FindingsList({ report }: FindingsListProps) {
  const [severityFilter, setSeverityFilter] = useState<SeverityFilter>("all");

  const filteredFindings = useMemo(() => {
    if (severityFilter === "all") {
      return report.findings;
    }
    return report.findings.filter(
      (finding) => finding.severity === severityFilter,
    );
  }, [report.findings, severityFilter]);

  if (report.findings.length === 0) {
    return null;
  }

  const filterOptions: readonly {
    readonly key: SeverityFilter;
    readonly label: string;
    readonly count: number;
  }[] = [
    { key: "all", label: "Todos", count: report.findings.length },
    { key: "critical", label: "Crítico", count: report.summary.critical },
    { key: "high", label: "Alto", count: report.summary.high },
    { key: "medium", label: "Medio", count: report.summary.medium },
    { key: "low", label: "Bajo", count: report.summary.low },
  ];

  return (
    <div className="flex flex-col gap-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2 className="font-mono text-xs font-semibold uppercase tracking-wider text-[#9aa3b2]">
          Hallazgos detectados ({filteredFindings.length})
        </h2>

        <div
          role="group"
          aria-label="Filtrar hallazgos por severidad"
          className="flex flex-wrap items-center gap-1.5"
        >
          {filterOptions.map((option) => {
            const active = severityFilter === option.key;
            return (
              <button
                key={option.key}
                type="button"
                onClick={() => setSeverityFilter(option.key)}
                className={`inline-flex items-center gap-1.5 rounded-md border px-2.5 py-1 font-mono text-[11px] transition-colors ${
                  active
                    ? "border-emerald-500/45 bg-emerald-500/15 text-emerald-200"
                    : "border-white/[0.08] bg-[#12161d] text-[#9aa3b2] hover:border-white/20 hover:text-[#edf0f5]"
                }`}
              >
                <span>{option.label}</span>
                <span className="rounded bg-black/30 px-1 text-[10px]">
                  {option.count}
                </span>
              </button>
            );
          })}
        </div>
      </div>

      {filteredFindings.length === 0 ? (
        <div className="rounded-xl border border-white/[0.08] bg-[#12161d] p-4 text-xs text-[#9aa3b2]">
          No hay hallazgos con la severidad seleccionada.
        </div>
      ) : (
        <ul className="flex flex-col gap-3">
          {filteredFindings.map((finding) => {
            const meta = SEVERITY_META[finding.severity];
            return (
              <li
                key={finding.id}
                className={`flex flex-col gap-3 rounded-xl border border-white/[0.08] border-l-2 bg-[#12161d] p-4 ${meta.border}`}
              >
                <div className="flex flex-wrap items-center gap-2 font-mono text-[11px]">
                  <span
                    className={`inline-flex items-center gap-1 rounded border px-2 py-0.5 font-semibold uppercase ${meta.badge}`}
                  >
                    {finding.severity === "critical" ? (
                      <AlertOctagon className="h-3 w-3" aria-hidden="true" />
                    ) : finding.severity === "high" ||
                      finding.severity === "medium" ? (
                      <AlertTriangle className="h-3 w-3" aria-hidden="true" />
                    ) : (
                      <Info className="h-3 w-3" aria-hidden="true" />
                    )}
                    {meta.label}
                  </span>

                  <span className="rounded border border-white/10 bg-[#0c0e11] px-2 py-0.5 font-semibold text-[#edf0f5]">
                    {finding.ruleId}
                  </span>

                  <span className="rounded border border-white/10 bg-[#0c0e11] px-2 py-0.5 text-[#c6cdd8]">
                    Línea {finding.line}
                  </span>

                  <span
                    title={OWASP_CICD_NAMES[finding.owaspCicd]}
                    className="rounded border border-amber-500/25 bg-amber-500/10 px-2 py-0.5 text-amber-200"
                  >
                    {finding.owaspCicd}
                  </span>

                  <span className="rounded border border-white/10 bg-white/[0.04] px-2 py-0.5 text-[#9aa3b2]">
                    {finding.cwe}
                  </span>
                </div>

                <div className="flex flex-col gap-1">
                  <h3 className="text-sm font-semibold text-[#edf0f5]">
                    {finding.title}
                  </h3>
                  <p className="text-xs leading-relaxed text-[#b2bac7]">
                    {finding.message}
                  </p>
                </div>

                {finding.snippet.length > 0 && (
                  <pre className="overflow-x-auto rounded-lg border border-white/[0.06] bg-[#0a0c0f] px-3 py-2 font-mono text-xs text-red-200/90">
                    <code>
                      {finding.line}: {finding.snippet}
                    </code>
                  </pre>
                )}

                <div className="flex items-start gap-2 rounded-lg border border-emerald-500/20 bg-emerald-500/[0.06] px-3 py-2 text-xs text-emerald-100/90">
                  <Wrench
                    className="mt-0.5 h-3.5 w-3.5 shrink-0 text-emerald-400"
                    aria-hidden="true"
                  />
                  <p className="leading-relaxed">
                    <span className="font-semibold text-emerald-300">
                      Remediación:{" "}
                    </span>
                    {finding.remediation}
                  </p>
                </div>
              </li>
            );
          })}
        </ul>
      )}
    </div>
  );
}
