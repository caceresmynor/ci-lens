import {
  CheckCircle2,
  Download,
  FileCode,
  FileJson,
  FileSpreadsheet,
  FileText,
  Printer,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import {
  OWASP_CICD_NAMES,
  type AuditGrade,
  type AuditReport,
  type OwaspCicdRisk,
  type PipelineTarget,
} from "../shared/pipelineTypes";
import {
  downloadTextFile,
  exportToCsv,
  exportToJson,
  exportToMarkdown,
  exportToSarif,
  getReportExportFilename,
} from "../utils/exporters";

interface ScoreCardProps {
  readonly report: AuditReport;
}

const TARGET_LABELS: Readonly<Record<PipelineTarget, string>> = {
  "github-actions": "GitHub Actions",
  "azure-pipelines": "Azure Pipelines",
  dockerfile: "Dockerfile",
};

function getGradeStyles(grade: AuditGrade): {
  readonly badge: string;
  readonly printBadge: string;
  readonly bar: string;
  readonly scoreText: string;
} {
  if (grade === "A+" || grade === "A") {
    return {
      badge: "border-emerald-500/40 bg-emerald-500/15 text-emerald-300",
      printBadge: "print-badge-pass",
      bar: "bg-emerald-400",
      scoreText: "text-emerald-300",
    };
  }
  if (grade === "B" || grade === "C") {
    return {
      badge: "border-amber-500/40 bg-amber-500/15 text-amber-300",
      printBadge: "print-badge-warn",
      bar: "bg-amber-400",
      scoreText: "text-amber-300",
    };
  }
  return {
    badge: "border-red-500/40 bg-red-500/15 text-red-300",
    printBadge: "print-badge-fail",
    bar: "bg-red-400",
    scoreText: "text-red-300",
  };
}

export function ScoreCard({ report }: ScoreCardProps) {
  const styles = getGradeStyles(report.grade);
  const owaspSet = new Set<OwaspCicdRisk>();
  for (const finding of report.findings) {
    owaspSet.add(finding.owaspCicd);
  }
  const activeOwasp = [...owaspSet].sort();

  function handleExportSarif(): void {
    downloadTextFile(
      getReportExportFilename(report.target, "sarif"),
      exportToSarif(report),
      "application/sarif+json;charset=utf-8",
    );
  }

  function handleExportMarkdown(): void {
    downloadTextFile(
      getReportExportFilename(report.target, "md"),
      exportToMarkdown(report),
      "text/markdown;charset=utf-8",
    );
  }

  function handleExportJson(): void {
    downloadTextFile(
      getReportExportFilename(report.target, "json"),
      exportToJson(report),
      "application/json;charset=utf-8",
    );
  }

  function handleExportCsv(): void {
    downloadTextFile(
      getReportExportFilename(report.target, "csv"),
      exportToCsv(report),
      "text/csv;charset=utf-8",
    );
  }

  function handleExportPdf(): void {
    window.print();
  }

  return (
    <div className="print-surface print-avoid-break flex flex-col gap-4 rounded-xl border border-white/[0.08] bg-[#12161d] p-4 sm:p-5">
      <div className="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
        <div className="flex items-center gap-3.5">
          <div
            className={`flex h-14 w-14 shrink-0 items-center justify-center rounded-xl border font-mono text-2xl font-bold ${styles.badge} ${styles.printBadge}`}
            aria-label={`Calificación ${report.grade}`}
          >
            {report.grade}
          </div>

          <div className="flex flex-col gap-1">
            <div className="flex flex-wrap items-baseline gap-2">
              <span
                className={`print-text-primary font-mono text-2xl font-bold tracking-tight ${styles.scoreText}`}
              >
                {report.score}
              </span>
              <span className="print-text-muted font-mono text-xs text-[#7c8594]">
                / 100
              </span>
              <span className="print-badge-info rounded-md border border-white/10 bg-[#0d1015] px-2 py-0.5 font-mono text-[11px] text-[#edf0f5]">
                {TARGET_LABELS[report.target]}
              </span>
            </div>

            <div className="print-text-muted flex flex-wrap items-center gap-2 font-mono text-[11px] text-[#9aa3b2]">
              <span>
                {report.findings.length}{" "}
                {report.findings.length === 1 ? "hallazgo" : "hallazgos"}
              </span>
              <span aria-hidden="true">·</span>
              <span>{report.lineCount} líneas analizadas</span>
              <span aria-hidden="true">·</span>
              <span>motor v{report.engineVersion}</span>
            </div>
          </div>
        </div>

        <div className="grid grid-cols-4 gap-2 sm:w-auto">
          <div className="print-badge-fail flex flex-col items-center rounded-lg border border-red-500/25 bg-red-500/[0.08] px-3 py-1.5">
            <span className="font-mono text-sm font-bold text-red-300 print:text-red-900">
              {report.summary.critical}
            </span>
            <span className="font-mono text-[10px] uppercase text-red-200/80 print:text-red-800">
              Crítico
            </span>
          </div>
          <div className="print-badge-warn flex flex-col items-center rounded-lg border border-amber-500/30 bg-amber-500/[0.08] px-3 py-1.5">
            <span className="font-mono text-sm font-bold text-amber-300 print:text-amber-900">
              {report.summary.high}
            </span>
            <span className="font-mono text-[10px] uppercase text-amber-200/80 print:text-amber-800">
              Alto
            </span>
          </div>
          <div className="print-badge-warn flex flex-col items-center rounded-lg border border-yellow-500/25 bg-yellow-500/[0.06] px-3 py-1.5">
            <span className="font-mono text-sm font-bold text-yellow-200 print:text-amber-900">
              {report.summary.medium}
            </span>
            <span className="font-mono text-[10px] uppercase text-yellow-200/75 print:text-amber-800">
              Medio
            </span>
          </div>
          <div className="print-badge-info flex flex-col items-center rounded-lg border border-white/10 bg-white/[0.03] px-3 py-1.5">
            <span className="font-mono text-sm font-bold text-[#c6cdd8] print:text-gray-800">
              {report.summary.low}
            </span>
            <span className="font-mono text-[10px] uppercase text-[#9aa3b2] print:text-gray-700">
              Bajo
            </span>
          </div>
        </div>
      </div>

      <div
        className="h-1.5 w-full overflow-hidden rounded-full bg-white/[0.06] print:bg-gray-200"
        role="progressbar"
        aria-valuenow={report.score}
        aria-valuemin={0}
        aria-valuemax={100}
        aria-label="Puntaje de seguridad CI/CD"
      >
        <div
          className={`h-full rounded-full transition-all duration-300 ${styles.bar}`}
          style={{ width: `${report.score}%` }}
        />
      </div>

      {activeOwasp.length > 0 ? (
        <div className="flex flex-col gap-2 border-t border-white/[0.08] pt-3 print:border-gray-300">
          <span className="print-text-muted inline-flex items-center gap-1.5 font-mono text-[11px] uppercase tracking-wider text-[#9aa3b2]">
            <ShieldAlert
              className="h-3.5 w-3.5 text-amber-400 print:text-amber-700"
              aria-hidden="true"
            />
            Categorías OWASP Top 10 CI/CD activadas
          </span>
          <div className="flex flex-wrap gap-1.5">
            {activeOwasp.map((risk) => (
              <span
                key={risk}
                title={OWASP_CICD_NAMES[risk]}
                className="print-badge-warn inline-flex items-center gap-1.5 rounded-md border border-amber-500/25 bg-amber-500/10 px-2 py-0.5 font-mono text-[11px] text-amber-200"
              >
                <span className="font-semibold">{risk}</span>
                <span className="hidden text-amber-200/75 sm:inline print:inline print:text-amber-900">
                  · {OWASP_CICD_NAMES[risk]}
                </span>
              </span>
            ))}
          </div>
        </div>
      ) : (
        <div className="print-badge-pass flex items-center gap-2.5 rounded-lg border border-emerald-500/30 bg-emerald-500/10 px-3.5 py-2.5 text-xs text-emerald-200">
          <ShieldCheck
            className="h-4 w-4 shrink-0 text-emerald-400 print:text-emerald-700"
            aria-hidden="true"
          />
          <span>
            Sin hallazgos detectados. La configuración cumple las reglas
            estáticas de endurecimiento para {TARGET_LABELS[report.target]}.
          </span>
          <CheckCircle2
            className="ml-auto hidden h-4 w-4 shrink-0 text-emerald-400 sm:block"
            aria-hidden="true"
          />
        </div>
      )}

      <div className="no-print flex flex-wrap items-center justify-between gap-2 border-t border-white/[0.08] pt-3">
        <span className="inline-flex items-center gap-1.5 font-mono text-[11px] uppercase tracking-wider text-[#9aa3b2]">
          <Download className="h-3.5 w-3.5 text-emerald-400" aria-hidden="true" />
          Exportar reporte
        </span>

        <div className="flex flex-wrap items-center gap-1.5">
          <button
            type="button"
            onClick={handleExportSarif}
            title="SARIF 2.1.0 para GitHub Code Scanning o Azure DevOps Advanced Security"
            className="inline-flex items-center gap-1.5 rounded-md border border-emerald-500/35 bg-emerald-500/10 px-2.5 py-1 font-mono text-[11px] font-medium text-emerald-200 transition-colors hover:bg-emerald-500/20"
          >
            <FileCode className="h-3.5 w-3.5" aria-hidden="true" />
            <span>SARIF 2.1.0</span>
          </button>

          <button
            type="button"
            onClick={handleExportMarkdown}
            title="Informe Markdown listo para Pull Requests o Jira"
            className="inline-flex items-center gap-1.5 rounded-md border border-white/[0.1] bg-[#0d1015] px-2.5 py-1 font-mono text-[11px] text-[#edf0f5] transition-colors hover:border-white/25 hover:bg-white/[0.04]"
          >
            <FileText className="h-3.5 w-3.5 text-[#9aa3b2]" aria-hidden="true" />
            <span>Markdown</span>
          </button>

          <button
            type="button"
            onClick={handleExportJson}
            title="Reporte estructurado JSON sin código fuente del usuario"
            className="inline-flex items-center gap-1.5 rounded-md border border-white/[0.1] bg-[#0d1015] px-2.5 py-1 font-mono text-[11px] text-[#edf0f5] transition-colors hover:border-white/25 hover:bg-white/[0.04]"
          >
            <FileJson className="h-3.5 w-3.5 text-[#9aa3b2]" aria-hidden="true" />
            <span>JSON</span>
          </button>

          <button
            type="button"
            onClick={handleExportCsv}
            title="CSV compatible con Excel con protección anti-Formula Injection (CWE-1236)"
            className="inline-flex items-center gap-1.5 rounded-md border border-white/[0.1] bg-[#0d1015] px-2.5 py-1 font-mono text-[11px] text-[#edf0f5] transition-colors hover:border-white/25 hover:bg-white/[0.04]"
          >
            <FileSpreadsheet
              className="h-3.5 w-3.5 text-[#9aa3b2]"
              aria-hidden="true"
            />
            <span>CSV</span>
          </button>

          <button
            type="button"
            onClick={handleExportPdf}
            title="Abrir vista ejecutiva de impresión para guardar como PDF"
            className="inline-flex items-center gap-1.5 rounded-md border border-white/[0.1] bg-[#0d1015] px-2.5 py-1 font-mono text-[11px] text-[#edf0f5] transition-colors hover:border-white/25 hover:bg-white/[0.04]"
          >
            <Printer className="h-3.5 w-3.5 text-[#9aa3b2]" aria-hidden="true" />
            <span>PDF</span>
          </button>
        </div>
      </div>
    </div>
  );
}
