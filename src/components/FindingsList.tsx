import {
  AlertOctagon,
  AlertTriangle,
  Check,
  ChevronDown,
  ChevronUp,
  Copy,
  FileDiff,
  Info,
  Wrench,
} from "lucide-react";
import { useMemo, useState } from "react";
import { getSuggestedPatch } from "../engine/patches";
import { useI18n } from "../i18n/I18nContext";
import {
  OWASP_CICD_NAMES,
  type AuditReport,
  type Finding,
  type FindingSeverity,
} from "../shared/pipelineTypes";

interface FindingsListProps {
  readonly report: AuditReport;
}

type SeverityFilter = "all" | "critical" | "high" | "medium" | "low";

const SNIPPET_COLLAPSE_THRESHOLD = 160;

const SEVERITY_STYLES: Readonly<
  Record<
    FindingSeverity,
    {
      readonly badge: string;
      readonly printBadge: string;
      readonly border: string;
    }
  >
> = {
  critical: {
    badge: "border-rose-500/45 bg-rose-500/15 text-rose-300",
    printBadge: "print-badge-fail",
    border: "border-l-[#f43f5e]",
  },
  high: {
    badge: "border-amber-500/45 bg-amber-500/15 text-amber-300",
    printBadge: "print-badge-warn",
    border: "border-l-[#f59e0b]",
  },
  medium: {
    badge: "border-yellow-500/35 bg-yellow-500/10 text-yellow-200",
    printBadge: "print-badge-warn",
    border: "border-l-yellow-300",
  },
  low: {
    badge: "border-white/15 bg-white/[0.06] text-[#cbd5e1]",
    printBadge: "print-badge-info",
    border: "border-l-slate-400",
  },
  info: {
    badge: "border-sky-500/35 bg-sky-500/10 text-sky-300",
    printBadge: "print-badge-info",
    border: "border-l-[#38bdf8]",
  },
};

function FindingItem({ finding }: { readonly finding: Finding }) {
  const { locale, messages } = useI18n();
  const fl = messages.findingsList;
  const [patchOpen, setPatchOpen] = useState(false);
  const [copiedPatch, setCopiedPatch] = useState(false);
  const [snippetExpanded, setSnippetExpanded] = useState(false);

  const style = SEVERITY_STYLES[finding.severity];
  const severityLabel = messages.severities[finding.severity];
  const patch = useMemo(
    () => getSuggestedPatch(finding, locale),
    [finding, locale],
  );

  const isLongSnippet = finding.snippet.length > SNIPPET_COLLAPSE_THRESHOLD;
  const displayedSnippet =
    isLongSnippet && !snippetExpanded
      ? `${finding.snippet.slice(0, SNIPPET_COLLAPSE_THRESHOLD)}…`
      : finding.snippet;

  async function handleCopyPatch(): Promise<void> {
    try {
      await navigator.clipboard.writeText(patch.unifiedDiff);
      setCopiedPatch(true);
      window.setTimeout(() => {
        setCopiedPatch(false);
      }, 2000);
    } catch {
      setCopiedPatch(false);
    }
  }

  return (
    <li
      className={`print-surface print-avoid-break flex flex-col gap-3 rounded-xl border border-[var(--border-subtle)] border-l-2 bg-[var(--bg-surface)] p-4 ${style.border}`}
    >
      <div className="flex flex-wrap items-center gap-2 font-mono text-[11px]">
        <span
          className={`inline-flex items-center gap-1 rounded border px-2 py-0.5 font-semibold uppercase ${style.badge} ${style.printBadge}`}
        >
          {finding.severity === "critical" ? (
            <AlertOctagon className="h-3 w-3" aria-hidden="true" />
          ) : finding.severity === "high" || finding.severity === "medium" ? (
            <AlertTriangle className="h-3 w-3" aria-hidden="true" />
          ) : (
            <Info className="h-3 w-3" aria-hidden="true" />
          )}
          {severityLabel}
        </span>

        <span className="print-badge-info rounded border border-[var(--border-subtle)] bg-[var(--bg-canvas)] px-2 py-0.5 font-semibold text-[var(--text-primary)]">
          {finding.ruleId}
        </span>

        <span className="print-badge-info rounded border border-[var(--border-subtle)] bg-[var(--bg-canvas)] px-2 py-0.5 text-[var(--text-secondary)]">
          {fl.lineLabel(finding.line)}
        </span>

        <span
          title={OWASP_CICD_NAMES[finding.owaspCicd]}
          className="print-badge-warn rounded border border-amber-500/25 bg-amber-500/10 px-2 py-0.5 text-amber-200"
        >
          {finding.owaspCicd}
        </span>

        <span className="print-badge-info rounded border border-[var(--border-subtle)] bg-[var(--bg-elevated)] px-2 py-0.5 text-[var(--text-secondary)]">
          {finding.cwe}
        </span>
      </div>

      <div className="flex flex-col gap-1">
        <h3 className="print-text-primary text-sm font-semibold text-[var(--text-primary)]">
          {finding.title}
        </h3>
        <p className="print-text-muted text-xs leading-relaxed text-[var(--text-secondary)]">
          {finding.message}
        </p>
      </div>

      {finding.snippet.length > 0 && (
        <div className="flex flex-col gap-1.5">
          <pre className="print-code-box overflow-x-auto rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-canvas)] px-3 py-2 font-mono text-xs text-rose-200/90 print:whitespace-pre-wrap print:break-all">
            <code className="no-print">
              {finding.line}: {displayedSnippet}
            </code>
            <code className="print-show hidden">
              {finding.line}: {finding.snippet}
            </code>
          </pre>

          {isLongSnippet && (
            <button
              type="button"
              onClick={() => setSnippetExpanded((prev) => !prev)}
              className="no-print self-start font-mono text-[11px] text-emerald-300 underline-offset-2 hover:underline"
            >
              {snippetExpanded ? fl.hideFullSnippet : fl.showFullSnippet}
            </button>
          )}
        </div>
      )}

      <div className="print-badge-pass flex items-start gap-2 rounded-lg border border-emerald-500/20 bg-emerald-500/[0.06] px-3 py-2 text-xs text-emerald-100/90">
        <Wrench
          className="mt-0.5 h-3.5 w-3.5 shrink-0 text-emerald-400 print:text-emerald-700"
          aria-hidden="true"
        />
        <p className="leading-relaxed">
          <span className="font-semibold text-emerald-300 print:text-emerald-900">
            {fl.remediationPrefix}
          </span>
          {finding.remediation}
        </p>
      </div>

      <div className="no-print flex flex-col gap-2">
        <button
          type="button"
          onClick={() => setPatchOpen((prev) => !prev)}
          aria-expanded={patchOpen}
          className="inline-flex w-full items-center justify-between gap-2 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-elevated)] px-3 py-2 font-mono text-xs text-[var(--text-primary)] transition-colors hover:border-emerald-500/35 hover:text-emerald-200"
        >
          <span className="inline-flex items-center gap-2">
            <FileDiff
              className="h-3.5 w-3.5 text-emerald-400"
              aria-hidden="true"
            />
            <span>{fl.viewSuggestedPatch}</span>
          </span>
          {patchOpen ? (
            <ChevronUp
              className="h-4 w-4 text-[var(--text-secondary)]"
              aria-hidden="true"
            />
          ) : (
            <ChevronDown
              className="h-4 w-4 text-[var(--text-secondary)]"
              aria-hidden="true"
            />
          )}
        </button>

        {patchOpen && (
          <div className="overflow-hidden rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-canvas)]">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[var(--border-subtle)] bg-[var(--bg-elevated)] px-3 py-2">
              <p className="text-[11px] leading-snug text-[var(--text-secondary)]">
                {patch.summary}
              </p>

              <button
                type="button"
                onClick={() => void handleCopyPatch()}
                className="inline-flex shrink-0 items-center gap-1.5 rounded-md border border-[var(--border-subtle)] bg-[var(--bg-canvas)] px-2.5 py-1 font-mono text-[11px] text-[var(--text-primary)] transition-colors hover:border-emerald-500/40 hover:text-emerald-200"
              >
                {copiedPatch ? (
                  <>
                    <Check
                      className="h-3 w-3 text-emerald-400"
                      aria-hidden="true"
                    />
                    <span className="text-emerald-300">{fl.copied}</span>
                  </>
                ) : (
                  <>
                    <Copy className="h-3 w-3" aria-hidden="true" />
                    <span>{fl.copyPatch}</span>
                  </>
                )}
              </button>
            </div>

            <div className="overflow-x-auto p-2.5 font-mono text-xs leading-6">
              {patch.lines.map((line, index) => {
                const rowClass =
                  line.kind === "remove"
                    ? "bg-rose-500/12 text-rose-200 print-diff-remove"
                    : line.kind === "add"
                      ? "bg-emerald-500/12 text-emerald-200 print-diff-add"
                      : "text-[var(--text-secondary)]";
                const prefix =
                  line.kind === "remove"
                    ? "-"
                    : line.kind === "add"
                      ? "+"
                      : " ";
                return (
                  <div
                    key={`${finding.id}-patch-${index}`}
                    className={`whitespace-pre rounded px-2 py-0.5 ${rowClass}`}
                  >
                    <span className="mr-2 select-none font-bold">{prefix}</span>
                    <span>{line.text}</span>
                  </div>
                );
              })}
            </div>
          </div>
        )}
      </div>
    </li>
  );
}

export function FindingsList({ report }: FindingsListProps) {
  const { messages } = useI18n();
  const fl = messages.findingsList;
  const sev = messages.severities;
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
    { key: "all", label: fl.filterAll, count: report.findings.length },
    { key: "critical", label: sev.critical, count: report.summary.critical },
    { key: "high", label: sev.high, count: report.summary.high },
    { key: "medium", label: sev.medium, count: report.summary.medium },
    { key: "low", label: sev.low, count: report.summary.low },
  ];

  return (
    <div className="flex flex-col gap-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2 className="print-text-primary font-mono text-xs font-semibold uppercase tracking-wider text-[var(--text-secondary)]">
          {fl.heading(filteredFindings.length)}
        </h2>

        <div
          role="group"
          aria-label={fl.filterAriaLabel}
          className="no-print flex flex-wrap items-center gap-1.5"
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
                    : "border-[var(--border-subtle)] bg-[var(--bg-surface)] text-[var(--text-secondary)] hover:border-[var(--border-hover)] hover:text-[var(--text-primary)]"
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
        <div className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-4 text-xs text-[var(--text-secondary)]">
          {fl.emptyFilterMessage}
        </div>
      ) : (
        <ul className="flex flex-col gap-3">
          {filteredFindings.map((finding) => (
            <FindingItem key={finding.id} finding={finding} />
          ))}
        </ul>
      )}
    </div>
  );
}
