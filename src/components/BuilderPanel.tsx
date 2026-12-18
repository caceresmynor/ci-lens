import {
  AlertTriangle,
  ArrowRight,
  Check,
  Copy,
  Download,
  FileCode2,
  ShieldCheck,
} from "lucide-react";
import { useMemo, useState } from "react";
import { auditPipeline } from "../engine/auditor";
import { generatePipeline } from "../engine/builder";
import { useI18n } from "../i18n/I18nContext";
import {
  BUILDER_PLATFORMS,
  BUILDER_STACKS,
  SECURITY_GATE_KEYS,
  type AuditGrade,
  type AuditReport,
  type BuilderPlatform,
  type BuilderStack,
  type SecurityGateKey,
  type SecurityGates,
} from "../shared/pipelineTypes";
import {
  downloadTextFile,
  getBuilderDownloadFilename,
} from "../utils/exporters";

interface BuilderPanelProps {
  readonly target: BuilderPlatform;
  readonly stack: BuilderStack;
  readonly gates: SecurityGates;
  readonly onTargetChange: (target: BuilderPlatform) => void;
  readonly onStackChange: (stack: BuilderStack) => void;
  readonly onToggleGate: (gate: SecurityGateKey) => void;
  readonly onOpenInAuditor: (yaml: string, target: BuilderPlatform) => void;
  readonly onPipelineAction?: (
    action: "copy" | "download",
    target: BuilderPlatform,
    stack: BuilderStack,
    liveReport: AuditReport | null,
  ) => void;
}

const CORE_HARDENING_GATES = new Set<SecurityGateKey>([
  "leastPrivilege",
  "pinActions",
]);

function getGradeBadgeClass(grade: AuditGrade): string {
  if (grade === "A+" || grade === "A") {
    return "border-emerald-500/45 bg-emerald-500/15 text-emerald-300";
  }
  if (grade === "B" || grade === "C") {
    return "border-amber-500/45 bg-amber-500/15 text-amber-300";
  }
  return "border-rose-500/45 bg-rose-500/15 text-rose-300";
}

export function BuilderPanel({
  target,
  stack,
  gates,
  onTargetChange,
  onStackChange,
  onToggleGate,
  onOpenInAuditor,
  onPipelineAction,
}: BuilderPanelProps) {
  const { locale, messages } = useI18n();
  const b = messages.builder;
  const [copied, setCopied] = useState(false);

  const generated = useMemo(
    () => generatePipeline({ target, stack, gates }, locale),
    [target, stack, gates, locale],
  );

  const liveAudit = useMemo(
    () =>
      auditPipeline({
        content: generated.yaml,
        target: generated.target,
        locale,
      }),
    [generated.yaml, generated.target, locale],
  );

  const enabledGateCount = useMemo(
    () => SECURITY_GATE_KEYS.filter((key) => gates[key]).length,
    [gates],
  );

  const liveReport = liveAudit.ok ? liveAudit.report : null;

  async function handleCopyYaml(): Promise<void> {
    try {
      await navigator.clipboard.writeText(generated.yaml);
      setCopied(true);
      onPipelineAction?.("copy", generated.target, generated.stack, liveReport);
      window.setTimeout(() => {
        setCopied(false);
      }, 2000);
    } catch {
      setCopied(false);
    }
  }

  function handleDownloadYaml(): void {
    downloadTextFile(
      getBuilderDownloadFilename(generated.target, generated.stack),
      generated.yaml,
      "text/yaml;charset=utf-8",
    );
    onPipelineAction?.(
      "download",
      generated.target,
      generated.stack,
      liveReport,
    );
  }

  const downloadFilename = getBuilderDownloadFilename(
    generated.target,
    generated.stack,
  );

  return (
    <div className="flex flex-col gap-5">
      <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
        <div className="flex flex-col gap-4 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-4">
          <div className="flex flex-col gap-2">
            <span className="font-mono text-xs uppercase tracking-wider text-[var(--text-muted)]">
              {b.step1Platform}
            </span>
            <div className="grid grid-cols-2 gap-2">
              {BUILDER_PLATFORMS.map((platform) => {
                const active = target === platform;
                return (
                  <button
                    key={platform}
                    type="button"
                    onClick={() => onTargetChange(platform)}
                    className={`rounded-lg border px-3 py-2.5 text-left font-mono text-xs font-medium transition-colors ${
                      active
                        ? "border-emerald-500/45 bg-emerald-500/15 text-emerald-200"
                        : "border-[var(--border-subtle)] bg-[var(--bg-elevated)] text-[var(--text-secondary)] hover:border-[var(--border-hover)] hover:text-[var(--text-primary)]"
                    }`}
                  >
                    {messages.platforms[platform]}
                  </button>
                );
              })}
            </div>
          </div>

          <div className="flex flex-col gap-2">
            <span className="font-mono text-xs uppercase tracking-wider text-[var(--text-muted)]">
              {b.step2Stack}
            </span>
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
              {BUILDER_STACKS.map((stackKey) => {
                const active = stack === stackKey;
                const meta = b.stacks[stackKey];
                return (
                  <button
                    key={stackKey}
                    type="button"
                    onClick={() => onStackChange(stackKey)}
                    className={`flex flex-col gap-1 rounded-lg border p-3 text-left transition-colors ${
                      active
                        ? "border-emerald-500/45 bg-emerald-500/15"
                        : "border-[var(--border-subtle)] bg-[var(--bg-elevated)] hover:border-[var(--border-hover)]"
                    }`}
                  >
                    <span className="font-mono text-xs font-semibold text-[var(--text-primary)]">
                      {meta.name}
                    </span>
                    <span className="text-[11px] leading-snug text-[var(--text-secondary)]">
                      {meta.detail}
                    </span>
                  </button>
                );
              })}
            </div>
          </div>
        </div>

        <div className="flex flex-col gap-3 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="font-mono text-xs uppercase tracking-wider text-[var(--text-muted)]">
              {b.step3Gates(enabledGateCount, SECURITY_GATE_KEYS.length)}
            </span>
            <span className="font-mono text-[11px] text-emerald-300">
              {messages.platforms[target]} · {b.stacks[stack].name}
            </span>
          </div>

          <div className="grid grid-cols-1 gap-2">
            {SECURITY_GATE_KEYS.map((gateKey) => {
              const checked = gates[gateKey];
              const meta = b.gates[gateKey];
              const isWeakenedCore =
                CORE_HARDENING_GATES.has(gateKey) && !checked;

              return (
                <label
                  key={gateKey}
                  className={`flex cursor-pointer items-start gap-3 rounded-lg border p-2.5 transition-colors ${
                    isWeakenedCore
                      ? "border-rose-500/40 bg-rose-500/[0.08]"
                      : checked
                        ? "border-emerald-500/35 bg-emerald-500/[0.07]"
                        : "border-[var(--border-subtle)] bg-[var(--bg-elevated)] hover:border-[var(--border-hover)]"
                  }`}
                >
                  <input
                    type="checkbox"
                    checked={checked}
                    onChange={() => onToggleGate(gateKey)}
                    className="mt-0.5 h-4 w-4 rounded border-white/20 bg-[var(--bg-canvas)] accent-emerald-400"
                  />
                  <div className="flex flex-1 flex-col gap-0.5">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-mono text-xs font-medium text-[var(--text-primary)]">
                        {meta.label}
                      </span>
                      {isWeakenedCore && (
                        <span className="rounded bg-rose-500/20 px-1.5 py-0.5 font-mono text-[10px] text-rose-300">
                          {b.openRiskBadge}
                        </span>
                      )}
                    </div>
                    <span className="text-[11px] text-[var(--text-secondary)]">
                      {meta.detail}
                    </span>
                  </div>
                </label>
              );
            })}
          </div>
        </div>
      </div>

      {liveReport !== null && (
        <div
          className={`flex flex-col gap-3 rounded-xl border p-4 ${
            liveReport.findings.length === 0
              ? "border-emerald-500/30 bg-emerald-500/[0.06]"
              : "border-amber-500/35 bg-amber-500/[0.07]"
          }`}
        >
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-2.5">
              {liveReport.findings.length === 0 ? (
                <ShieldCheck
                  className="h-5 w-5 shrink-0 text-emerald-400"
                  aria-hidden="true"
                />
              ) : (
                <AlertTriangle
                  className="h-5 w-5 shrink-0 text-amber-400"
                  aria-hidden="true"
                />
              )}
              <div className="flex flex-col">
                <span className="font-mono text-xs font-semibold text-[var(--text-primary)]">
                  {b.liveAuditTitle}
                </span>
                <span className="text-xs text-[var(--text-secondary)]">
                  {liveReport.findings.length === 0
                    ? b.liveAuditClean
                    : b.liveAuditRisks(liveReport.findings.length)}
                </span>
              </div>
            </div>

            <div className="flex items-center gap-2">
              <span className="font-mono text-lg font-bold text-[var(--text-primary)]">
                {liveReport.score}
                <span className="text-xs font-normal text-[var(--text-muted)]">
                  /100
                </span>
              </span>
              <span
                className={`rounded-md border px-2 py-0.5 font-mono text-xs font-bold ${getGradeBadgeClass(
                  liveReport.grade,
                )}`}
              >
                {liveReport.grade}
              </span>
            </div>
          </div>

          {liveReport.findings.length > 0 && (
            <div className="flex flex-wrap gap-1.5 border-t border-[var(--border-subtle)] pt-2.5">
              {liveReport.findings.slice(0, 6).map((finding) => (
                <span
                  key={finding.id}
                  className="inline-flex items-center gap-1.5 rounded-md border border-rose-500/30 bg-rose-500/10 px-2 py-0.5 font-mono text-[11px] text-rose-200"
                >
                  <span className="font-semibold">{finding.ruleId}</span>
                  <span>·</span>
                  <span>{finding.owaspCicd}</span>
                  <span className="hidden text-rose-200/75 sm:inline">
                    (L{finding.line})
                  </span>
                </span>
              ))}
              {liveReport.findings.length > 6 && (
                <span className="rounded-md border border-[var(--border-subtle)] bg-[var(--bg-elevated)] px-2 py-0.5 font-mono text-[11px] text-[var(--text-secondary)]">
                  {b.moreFindings(liveReport.findings.length - 6)}
                </span>
              )}
            </div>
          )}
        </div>
      )}

      <div className="overflow-hidden rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)]">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[var(--border-subtle)] bg-[var(--bg-elevated)] px-3.5 py-2.5">
          <div className="flex items-center gap-2">
            <FileCode2
              className="h-4 w-4 text-emerald-400"
              aria-hidden="true"
            />
            <span className="font-mono text-xs font-medium text-[var(--text-primary)]">
              {generated.filename}
            </span>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={() => void handleCopyYaml()}
              className="inline-flex items-center gap-1.5 rounded-md border border-[var(--border-subtle)] bg-[var(--bg-canvas)] px-3 py-1.5 font-mono text-xs text-[var(--text-primary)] transition-colors hover:border-emerald-500/40 hover:text-emerald-200"
            >
              {copied ? (
                <>
                  <Check
                    className="h-3.5 w-3.5 text-emerald-400"
                    aria-hidden="true"
                  />
                  <span className="text-emerald-300">{b.copied}</span>
                </>
              ) : (
                <>
                  <Copy className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>{b.copyYaml}</span>
                </>
              )}
            </button>

            <button
              type="button"
              onClick={handleDownloadYaml}
              title={b.downloadFileTitle(downloadFilename)}
              className="inline-flex items-center gap-1.5 rounded-md border border-[var(--border-subtle)] bg-[var(--bg-canvas)] px-3 py-1.5 font-mono text-xs text-[var(--text-primary)] transition-colors hover:border-emerald-500/40 hover:text-emerald-200"
            >
              <Download className="h-3.5 w-3.5" aria-hidden="true" />
              <span>{b.downloadFile}</span>
            </button>

            <button
              type="button"
              onClick={() => onOpenInAuditor(generated.yaml, generated.target)}
              className="inline-flex items-center gap-1.5 rounded-md border border-emerald-500/45 bg-emerald-500/15 px-3 py-1.5 font-mono text-xs font-medium text-emerald-200 transition-colors hover:bg-emerald-500/25"
            >
              <span>{b.openInAuditor}</span>
              <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
            </button>
          </div>
        </div>

        <pre className="max-h-[520px] overflow-auto bg-[var(--bg-canvas)] p-4 font-mono text-xs leading-6 text-[var(--text-primary)] sm:text-[13px]">
          <code>{generated.yaml}</code>
        </pre>
      </div>
    </div>
  );
}
