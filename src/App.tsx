import {
  AlertTriangle,
  Code2,
  Database,
  ExternalLink,
  FileCode2,
  Hammer,
  Lock,
  Play,
  ScanSearch,
  Shield,
  ShieldAlert,
  Sparkles,
  Trash2,
  WifiOff,
} from "lucide-react";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { BuilderPanel } from "./components/BuilderPanel";
import { FindingsList } from "./components/FindingsList";
import { ScoreCard } from "./components/ScoreCard";
import { TelemetryCard } from "./components/TelemetryCard";
import { SUITE_LINKS } from "./config/suiteLinks";
import { auditPipeline, type AuditPipelineResult } from "./engine/auditor";
import { DEFAULT_BUILDER_GATES } from "./engine/builder";
import {
  MAX_PAYLOAD_BYTES,
  MAX_PAYLOAD_LINES,
  countLines,
  getUtf8ByteLength,
  guardPipelineInput,
  normalizeNewlines,
} from "./engine/inputGuard";
import { getLocalizedSamples } from "./engine/samples";
import { useI18n } from "./i18n/I18nContext";
import {
  KNOWN_RULE_IDS,
  LOCALES,
  PIPELINE_TARGETS,
  SERVICE_NAME,
  SERVICE_VERSION,
  type AuditReport,
  type BuilderPlatform,
  type BuilderStack,
  type HealthResponse,
  type KnownRuleId,
  type Locale,
  type PipelineSample,
  type PipelineTarget,
  type SecurityGateKey,
  type SecurityGates,
  type TelemetryEventPayload,
  type TelemetryStatsResponse,
} from "./shared/pipelineTypes";

type StudioTab = "auditor" | "builder";
type TargetOverride = "auto" | PipelineTarget;
type AuditTriggerSource = "manual" | "sample" | "builder";

type HealthState =
  | { readonly kind: "loading" }
  | { readonly kind: "online"; readonly health: HealthResponse }
  | { readonly kind: "offline" };

interface AuditedSnapshot {
  readonly content: string;
  readonly override: TargetOverride;
}

const KNOWN_RULE_SET = new Set<string>(KNOWN_RULE_IDS);

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null;
}

function isKnownRuleId(value: string): value is KnownRuleId {
  return KNOWN_RULE_SET.has(value);
}

function isHealthResponse(value: unknown): value is HealthResponse {
  if (!isRecord(value) || !isRecord(value.capabilities)) {
    return false;
  }
  return (
    value.status === "ok" &&
    value.service === SERVICE_NAME &&
    typeof value.version === "string" &&
    typeof value.capabilities.telemetry === "boolean"
  );
}

function isTelemetryStatsResponse(
  value: unknown,
): value is TelemetryStatsResponse {
  if (
    !isRecord(value) ||
    !isRecord(value.gradeDistribution) ||
    !isRecord(value.targetDistribution) ||
    !Array.isArray(value.topRules)
  ) {
    return false;
  }

  const validTopRules = value.topRules.every(
    (entry: unknown) =>
      isRecord(entry) &&
      typeof entry.ruleId === "string" &&
      isKnownRuleId(entry.ruleId) &&
      typeof entry.count === "number",
  );
  if (!validTopRules) {
    return false;
  }

  return (
    typeof value.enabled === "boolean" &&
    typeof value.totalEvents === "number" &&
    typeof value.totalAudits === "number" &&
    typeof value.totalBuilds === "number" &&
    (value.averageAuditScore === null ||
      typeof value.averageAuditScore === "number") &&
    typeof value.gradeDistribution["A+"] === "number" &&
    typeof value.gradeDistribution.A === "number" &&
    typeof value.gradeDistribution.B === "number" &&
    typeof value.gradeDistribution.C === "number" &&
    typeof value.gradeDistribution.D === "number" &&
    typeof value.gradeDistribution.F === "number" &&
    typeof value.targetDistribution["github-actions"] === "number" &&
    typeof value.targetDistribution["azure-pipelines"] === "number" &&
    typeof value.targetDistribution.dockerfile === "number"
  );
}

function extractTopRuleId(report: AuditReport): KnownRuleId | null {
  const counts = new Map<KnownRuleId, number>();
  for (const finding of report.findings) {
    if (isKnownRuleId(finding.ruleId)) {
      counts.set(finding.ruleId, (counts.get(finding.ruleId) ?? 0) + 1);
    }
  }
  let bestRule: KnownRuleId | null = null;
  let bestCount = 0;
  for (const [ruleId, count] of counts.entries()) {
    if (count > bestCount) {
      bestRule = ruleId;
      bestCount = count;
    }
  }
  return bestRule;
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) {
    return `${bytes} B`;
  }
  return `${(bytes / 1024).toFixed(1)} KB`;
}

function getUsageTone(current: number, max: number): string {
  if (current > max) {
    return "text-rose-400";
  }
  if (current >= max * 0.8) {
    return "text-amber-400";
  }
  return "text-[var(--text-secondary)]";
}

export function App() {
  const { locale, setLocale, messages } = useI18n();
  const [activeTab, setActiveTab] = useState<StudioTab>("auditor");
  const [healthState, setHealthState] = useState<HealthState>({
    kind: "loading",
  });
  const [telemetryStats, setTelemetryStats] =
    useState<TelemetryStatsResponse | null>(null);

  // In-memory session deduplication for silent telemetry events (Zero-Code-Retention)
  const sentTelemetryKeysRef = useRef<Set<string>>(new Set<string>());

  // Auditor state (in-memory only — Zero-Code-Retention)
  const [codeInput, setCodeInput] = useState<string>("");
  const [targetOverride, setTargetOverride] = useState<TargetOverride>("auto");
  const [selectedSampleId, setSelectedSampleId] = useState<string | null>(null);
  // Store audited snapshot so changing language re-renders findings instantaneously
  // in the active locale without wiping editor input or mutating state in effects.
  const [auditedSnapshot, setAuditedSnapshot] =
    useState<AuditedSnapshot | null>(null);

  // Builder state
  const [builderTarget, setBuilderTarget] =
    useState<BuilderPlatform>("github-actions");
  const [builderStack, setBuilderStack] = useState<BuilderStack>("node");
  const [securityGates, setSecurityGates] = useState<SecurityGates>(
    DEFAULT_BUILDER_GATES,
  );

  const fetchCommunityStats = useCallback(async (signal?: AbortSignal) => {
    try {
      const response = await fetch("/api/stats", {
        method: "GET",
        headers: { Accept: "application/json" },
        ...(signal !== undefined ? { signal } : {}),
      });
      if (!response.ok) {
        return;
      }
      const payload: unknown = await response.json();
      if (isTelemetryStatsResponse(payload)) {
        setTelemetryStats(payload);
      }
    } catch {
      // Telemetry stats failures are silently ignored to preserve offline/local UX.
    }
  }, []);

  useEffect(() => {
    const controller = new AbortController();

    async function checkHealth(): Promise<void> {
      try {
        const response = await fetch("/api/health", {
          method: "GET",
          headers: { Accept: "application/json" },
          signal: controller.signal,
        });
        if (!response.ok) {
          setHealthState({ kind: "offline" });
          return;
        }
        const payload: unknown = await response.json();
        if (isHealthResponse(payload)) {
          setHealthState({ kind: "online", health: payload });
          if (payload.capabilities.telemetry) {
            void fetchCommunityStats(controller.signal);
          }
          return;
        }
        setHealthState({ kind: "offline" });
      } catch {
        if (!controller.signal.aborted) {
          setHealthState({ kind: "offline" });
        }
      }
    }

    void checkHealth();
    return () => {
      controller.abort();
    };
  }, [fetchCommunityStats]);

  const telemetryEnabled =
    healthState.kind === "online" && healthState.health.capabilities.telemetry;

  const sendTelemetrySilently = useCallback(
    (payload: TelemetryEventPayload, dedupeKey: string): void => {
      if (!telemetryEnabled) {
        return;
      }
      const sent = sentTelemetryKeysRef.current;
      if (sent.has(dedupeKey)) {
        return;
      }
      if (sent.size >= 200) {
        sent.clear();
      }
      sent.add(dedupeKey);

      void (async () => {
        try {
          const response = await fetch("/api/telemetry", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify(payload),
          });
          if (response.status === 201) {
            void fetchCommunityStats();
          }
        } catch {
          // Non-blocking fire-and-forget: never disrupt local auditing or building.
        }
      })();
    },
    [telemetryEnabled, fetchCommunityStats],
  );

  const localizedSamples = useMemo(
    () => getLocalizedSamples(locale, messages),
    [locale, messages],
  );

  const liveMetrics = useMemo(() => {
    const normalized = normalizeNewlines(codeInput);
    const bytes = getUtf8ByteLength(normalized);
    const lines = codeInput.length === 0 ? 0 : countLines(normalized);
    return { bytes, lines };
  }, [codeInput]);

  const liveGuard = useMemo(() => {
    if (codeInput.length === 0) {
      return null;
    }
    return targetOverride === "auto"
      ? guardPipelineInput({ content: codeInput }, locale)
      : guardPipelineInput(
          { content: codeInput, target: targetOverride },
          locale,
        );
  }, [codeInput, targetOverride, locale]);

  const auditResult: AuditPipelineResult | null = useMemo(() => {
    if (auditedSnapshot === null) {
      return null;
    }
    return auditedSnapshot.override === "auto"
      ? auditPipeline({ content: auditedSnapshot.content, locale })
      : auditPipeline({
          content: auditedSnapshot.content,
          target: auditedSnapshot.override,
          locale,
        });
  }, [auditedSnapshot, locale]);

  function executeAudit(
    content: string,
    override: TargetOverride,
    source: AuditTriggerSource,
  ): void {
    if (content.length === 0) {
      setAuditedSnapshot(null);
      return;
    }
    setAuditedSnapshot({ content, override });

    if (source === "manual") {
      const result =
        override === "auto"
          ? auditPipeline({ content, locale })
          : auditPipeline({ content, target: override, locale });
      if (result.ok) {
        const report = result.report;
        const topRuleId = extractTopRuleId(report);
        const dedupeKey = [
          "audit",
          report.target,
          report.score,
          report.grade,
          report.lineCount,
          report.byteSize,
          report.summary.critical,
          report.summary.high,
          report.summary.medium,
          report.summary.low,
          topRuleId ?? "none",
        ].join(":");

        sendTelemetrySilently(
          {
            eventType: "audit",
            target: report.target,
            stack: null,
            score: report.score,
            grade: report.grade,
            criticalCount: report.summary.critical,
            highCount: report.summary.high,
            mediumCount: report.summary.medium,
            lowCount: report.summary.low,
            topRuleId,
          },
          dedupeKey,
        );
      }
    }
  }

  function handleLoadSample(sample: PipelineSample): void {
    setCodeInput(sample.content);
    setSelectedSampleId(sample.id);
    setTargetOverride("auto");
    setActiveTab("auditor");
    executeAudit(sample.content, "auto", "sample");
  }

  function handleCodeChange(nextValue: string): void {
    setCodeInput(nextValue);
    setSelectedSampleId(null);
    if (nextValue.length === 0) {
      setAuditedSnapshot(null);
    }
  }

  function handleTargetOverrideChange(nextOverride: TargetOverride): void {
    setTargetOverride(nextOverride);
    if (auditedSnapshot !== null && codeInput.length > 0) {
      executeAudit(codeInput, nextOverride, "sample");
    }
  }

  function handleClearCode(): void {
    setCodeInput("");
    setSelectedSampleId(null);
    setAuditedSnapshot(null);
  }

  function handleToggleGate(gate: SecurityGateKey): void {
    setSecurityGates((prev) => ({
      ...prev,
      [gate]: !prev[gate],
    }));
  }

  function handleOpenInAuditor(yaml: string, platform: BuilderPlatform): void {
    setCodeInput(yaml);
    setSelectedSampleId(null);
    setTargetOverride(platform);
    setActiveTab("auditor");
    executeAudit(yaml, platform, "builder");
  }

  function handleBuilderPipelineAction(
    _action: "copy" | "download",
    target: BuilderPlatform,
    stack: BuilderStack,
    liveReport: AuditReport | null,
  ): void {
    const score = liveReport?.score ?? 100;
    const grade = liveReport?.grade ?? "A+";
    const criticalCount = liveReport?.summary.critical ?? 0;
    const highCount = liveReport?.summary.high ?? 0;
    const mediumCount = liveReport?.summary.medium ?? 0;
    const lowCount = liveReport?.summary.low ?? 0;
    const topRuleId = liveReport !== null ? extractTopRuleId(liveReport) : null;

    const dedupeKey = [
      "builder",
      target,
      stack,
      score,
      grade,
      topRuleId ?? "none",
    ].join(":");

    sendTelemetrySilently(
      {
        eventType: "builder",
        target,
        stack,
        score,
        grade,
        criticalCount,
        highCount,
        mediumCount,
        lowCount,
        topRuleId,
      },
      dedupeKey,
    );
  }

  const displayVersion =
    healthState.kind === "online"
      ? healthState.health.version
      : SERVICE_VERSION;

  const h = messages.header;
  const hero = messages.hero;
  const nav = messages.nav;
  const aud = messages.auditor;
  const ft = messages.footer;

  return (
    <div className="flex min-h-screen flex-col bg-[var(--bg-canvas)] text-[var(--text-primary)] print:bg-white print:text-gray-900">
      <header className="print-surface border-b border-[var(--border-subtle)] bg-[var(--bg-surface)]/95 backdrop-blur-sm">
        <div className="mx-auto flex w-full max-w-5xl items-center justify-between gap-2 px-3 py-3 sm:gap-3 sm:px-6 sm:py-3.5">
          <div className="flex min-w-0 items-center gap-2 sm:gap-2.5">
            <div className="print-surface flex h-7 w-7 shrink-0 items-center justify-center rounded-md border border-[var(--border-subtle)] bg-[var(--bg-elevated)] sm:h-8 sm:w-8">
              <Shield
                className="h-3.5 w-3.5 text-emerald-400 sm:h-4 sm:w-4 print:text-emerald-700"
                aria-hidden="true"
              />
            </div>
            <div className="flex min-w-0 items-baseline gap-1.5 sm:gap-2">
              <span className="print-text-primary truncate font-mono text-xs font-semibold tracking-tight text-[var(--text-primary)] sm:text-sm">
                {SERVICE_NAME}
              </span>
              <span className="print-text-muted shrink-0 font-mono text-[11px] text-[var(--text-muted)] sm:text-xs">
                v{displayVersion}
              </span>
            </div>
          </div>

          <div className="print-show hidden font-mono text-xs text-gray-600">
            {messages.printExecutiveHeader}
          </div>

          <div className="no-print flex shrink-0 items-center gap-1.5 sm:gap-2.5">
            <div
              role="group"
              aria-label={h.languageGroupLabel}
              className="inline-flex items-center rounded-md border border-[var(--border-subtle)] bg-[var(--bg-elevated)] p-0.5 font-mono text-[11px]"
            >
              {LOCALES.map((lang: Locale, index: number) => {
                const isActive = locale === lang;
                const buttonLabel =
                  lang === "es" ? h.switchToEs : h.switchToEn;
                return (
                  <div key={lang} className="inline-flex items-center">
                    {index > 0 && (
                      <span
                        className="px-0.5 text-[10px] text-[var(--text-muted)]/60 select-none"
                        aria-hidden="true"
                      >
                        |
                      </span>
                    )}
                    <button
                      type="button"
                      onClick={() => setLocale(lang)}
                      aria-pressed={isActive}
                      aria-label={buttonLabel}
                      title={buttonLabel}
                      className={`rounded px-1.5 py-0.5 font-semibold uppercase transition-colors sm:px-2 ${
                        isActive
                          ? "bg-emerald-500/20 text-emerald-300"
                          : "text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
                      }`}
                    >
                      {lang}
                    </button>
                  </div>
                );
              })}
            </div>

            <div
              role="status"
              aria-live="polite"
              className="inline-flex items-center gap-1.5 rounded-full border border-[var(--border-subtle)] bg-[var(--bg-elevated)] px-2 py-1 font-mono text-[11px] sm:gap-2 sm:px-3 sm:text-xs"
            >
              {healthState.kind === "online" && (
                <>
                  <span
                    className="h-2 w-2 shrink-0 rounded-full bg-emerald-400 shadow-[0_0_8px_rgba(16,185,129,0.65)]"
                    aria-hidden="true"
                  />
                  <span className="text-emerald-300 sm:hidden">
                    {h.healthOnlineShort}
                  </span>
                  <span className="hidden text-emerald-300 sm:inline">
                    {h.healthOnline}
                  </span>
                </>
              )}
              {healthState.kind === "loading" && (
                <>
                  <span
                    className="h-2 w-2 shrink-0 animate-pulse rounded-full bg-amber-400"
                    aria-hidden="true"
                  />
                  <span className="text-amber-300 sm:hidden">
                    {h.healthCheckingShort}
                  </span>
                  <span className="hidden text-amber-300 sm:inline">
                    {h.healthChecking}
                  </span>
                </>
              )}
              {healthState.kind === "offline" && (
                <>
                  <WifiOff
                    className="h-3.5 w-3.5 shrink-0 text-rose-400"
                    aria-hidden="true"
                  />
                  <span className="text-rose-300 sm:hidden">
                    {h.healthOfflineShort}
                  </span>
                  <span className="hidden text-rose-300 sm:inline">
                    {h.healthOffline}
                  </span>
                </>
              )}
            </div>
          </div>
        </div>
      </header>

      <main className="mx-auto flex w-full max-w-5xl flex-1 flex-col gap-6 px-4 py-6 sm:px-6 sm:py-8">
        <section className="no-print flex flex-col gap-3">
          <div className="flex flex-wrap items-center gap-2 font-mono text-[11px] text-[var(--text-secondary)]">
            <span className="inline-flex items-center gap-1.5 rounded-md border border-emerald-500/25 bg-emerald-500/10 px-2 py-0.5 text-emerald-300">
              <Lock className="h-3 w-3" aria-hidden="true" />
              {hero.zeroPiiBadge}
            </span>
            <span className="rounded-md border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-2 py-0.5">
              {hero.rulesBadge}
            </span>
            <span className="rounded-md border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-2 py-0.5">
              {hero.limitsBadge}
            </span>
          </div>

          <h1 className="text-xl font-semibold tracking-tight text-[var(--text-primary)] sm:text-2xl">
            {hero.title}
          </h1>
          <p className="max-w-3xl text-sm leading-relaxed text-[var(--text-secondary)]">
            {hero.subtitlePrefix}
            <span className="font-mono text-[var(--text-primary)]">
              GitHub Actions
            </span>
            ,{" "}
            <span className="font-mono text-[var(--text-primary)]">
              Azure Pipelines
            </span>
            {hero.subtitleConjunction}
            <span className="font-mono text-[var(--text-primary)]">
              Dockerfiles
            </span>
            {hero.subtitleSuffix}
          </p>
        </section>

        <nav
          aria-label={nav.modesAriaLabel}
          className="no-print flex items-center gap-2 border-b border-[var(--border-subtle)] pb-3"
        >
          <div
            role="tablist"
            aria-label={nav.sectionsAriaLabel}
            className="inline-flex w-full rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-1 sm:w-auto"
          >
            <button
              type="button"
              role="tab"
              id="tab-auditor"
              aria-selected={activeTab === "auditor"}
              aria-controls="panel-auditor"
              onClick={() => setActiveTab("auditor")}
              className={`flex flex-1 items-center justify-center gap-2 rounded-md px-4 py-2 text-sm font-medium transition-colors sm:flex-initial ${
                activeTab === "auditor"
                  ? "bg-emerald-500/15 text-emerald-300 ring-1 ring-inset ring-emerald-500/35"
                  : "text-[var(--text-secondary)] hover:bg-white/[0.04] hover:text-[var(--text-primary)]"
              }`}
            >
              <ScanSearch className="h-4 w-4" aria-hidden="true" />
              <span>{nav.auditorTab}</span>
            </button>

            <button
              type="button"
              role="tab"
              id="tab-builder"
              aria-selected={activeTab === "builder"}
              aria-controls="panel-builder"
              onClick={() => setActiveTab("builder")}
              className={`flex flex-1 items-center justify-center gap-2 rounded-md px-4 py-2 text-sm font-medium transition-colors sm:flex-initial ${
                activeTab === "builder"
                  ? "bg-emerald-500/15 text-emerald-300 ring-1 ring-inset ring-emerald-500/35"
                  : "text-[var(--text-secondary)] hover:bg-white/[0.04] hover:text-[var(--text-primary)]"
              }`}
            >
              <Hammer className="h-4 w-4" aria-hidden="true" />
              <span>{nav.builderTab}</span>
            </button>
          </div>
        </nav>

        {activeTab === "auditor" ? (
          <section
            id="panel-auditor"
            role="tabpanel"
            aria-labelledby="tab-auditor"
            className="flex flex-col gap-5"
          >
            <div className="no-print flex flex-col gap-2.5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="font-mono text-xs font-medium uppercase tracking-wider text-[var(--text-muted)]">
                  {messages.samples.sectionTitle}
                </span>
                {codeInput.length > 0 && (
                  <button
                    type="button"
                    onClick={handleClearCode}
                    className="inline-flex items-center gap-1.5 rounded-md border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-2.5 py-1 font-mono text-xs text-[var(--text-secondary)] transition-colors hover:border-rose-500/40 hover:text-rose-300"
                  >
                    <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                    {messages.samples.clearEditor}
                  </button>
                )}
              </div>

              <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-3">
                {localizedSamples.map((sample) => {
                  const isSelected = selectedSampleId === sample.id;
                  return (
                    <button
                      key={sample.id}
                      type="button"
                      onClick={() => handleLoadSample(sample)}
                      className={`group flex flex-col items-start gap-1 rounded-lg border p-3 text-left transition-colors ${
                        isSelected
                          ? "border-amber-500/45 bg-amber-500/10"
                          : "border-[var(--border-subtle)] bg-[var(--bg-surface)] hover:border-[var(--border-hover)]"
                      }`}
                    >
                      <div className="flex w-full items-center justify-between gap-2">
                        <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-[var(--text-primary)]">
                          <ShieldAlert
                            className={`h-3.5 w-3.5 ${
                              isSelected
                                ? "text-amber-300"
                                : "text-amber-400/80"
                            }`}
                            aria-hidden="true"
                          />
                          {sample.label}
                        </span>
                      </div>
                      <span className="font-mono text-[11px] text-[var(--text-muted)]">
                        {sample.filename}
                      </span>
                      <p className="line-clamp-2 text-xs leading-relaxed text-[var(--text-secondary)]">
                        {sample.description}
                      </p>
                    </button>
                  );
                })}
              </div>
            </div>

            <div className="no-print overflow-hidden rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)]">
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[var(--border-subtle)] bg-[var(--bg-elevated)] px-3.5 py-2.5">
                <div className="flex flex-wrap items-center gap-2">
                  <FileCode2
                    className="h-4 w-4 text-emerald-400"
                    aria-hidden="true"
                  />
                  <label
                    htmlFor="pipeline-editor"
                    className="font-mono text-xs font-medium text-[var(--text-primary)]"
                  >
                    {aud.editorLabel}
                  </label>

                  {liveGuard !== null && liveGuard.ok && (
                    <span
                      className={`inline-flex items-center gap-1 rounded-md border px-2 py-0.5 font-mono text-[11px] ${
                        liveGuard.target !== null
                          ? "border-emerald-500/35 bg-emerald-500/10 text-emerald-300"
                          : "border-amber-500/35 bg-amber-500/10 text-amber-300"
                      }`}
                    >
                      <Code2 className="h-3 w-3" aria-hidden="true" />
                      {liveGuard.target !== null
                        ? `${
                            targetOverride === "auto"
                              ? aud.detectedPrefix
                              : aud.targetPrefix
                          }: ${messages.targets[liveGuard.target]}`
                        : aud.unrecognizedFormat}
                    </span>
                  )}
                </div>

                <div className="flex flex-wrap items-center gap-3 font-mono text-[11px]">
                  <span
                    className={getUsageTone(
                      liveMetrics.lines,
                      MAX_PAYLOAD_LINES,
                    )}
                  >
                    {liveMetrics.lines} / {MAX_PAYLOAD_LINES} {aud.linesUnit}
                  </span>
                  <span
                    className="text-[var(--border-hover)]"
                    aria-hidden="true"
                  >
                    |
                  </span>
                  <span
                    className={getUsageTone(
                      liveMetrics.bytes,
                      MAX_PAYLOAD_BYTES,
                    )}
                  >
                    {formatBytes(liveMetrics.bytes)} / 64 KB
                  </span>
                </div>
              </div>

              <textarea
                id="pipeline-editor"
                value={codeInput}
                onChange={(event) => handleCodeChange(event.target.value)}
                spellCheck={false}
                autoCapitalize="off"
                autoCorrect="off"
                rows={14}
                placeholder={aud.placeholder}
                className="block w-full resize-y bg-[var(--bg-canvas)] p-4 font-mono text-xs leading-6 text-[var(--text-primary)] placeholder-[var(--text-muted)] focus:outline-none sm:text-[13px]"
              />

              <div className="flex flex-wrap items-center justify-between gap-3 border-t border-[var(--border-subtle)] bg-[var(--bg-elevated)] px-3.5 py-2.5">
                <div className="flex flex-wrap items-center gap-2">
                  <label
                    htmlFor="target-selector"
                    className="font-mono text-[11px] text-[var(--text-secondary)]"
                  >
                    {aud.platformLabel}
                  </label>
                  <select
                    id="target-selector"
                    value={targetOverride}
                    onChange={(event) => {
                      const next = event.target.value;
                      if (
                        next === "auto" ||
                        PIPELINE_TARGETS.includes(next as PipelineTarget)
                      ) {
                        handleTargetOverrideChange(next as TargetOverride);
                      }
                    }}
                    className="rounded-md border border-[var(--border-subtle)] bg-[var(--bg-canvas)] px-2.5 py-1 font-mono text-xs text-[var(--text-primary)] focus:border-emerald-500/50 focus:outline-none"
                  >
                    <option value="auto">{aud.autoDetectOption}</option>
                    <option value="github-actions">
                      {messages.targets["github-actions"]}
                    </option>
                    <option value="azure-pipelines">
                      {messages.targets["azure-pipelines"]}
                    </option>
                    <option value="dockerfile">
                      {messages.targets.dockerfile}
                    </option>
                  </select>
                </div>

                <button
                  type="button"
                  onClick={() =>
                    executeAudit(codeInput, targetOverride, "manual")
                  }
                  disabled={codeInput.trim().length === 0}
                  className="inline-flex items-center gap-2 rounded-md border border-emerald-500/45 bg-emerald-500/20 px-4 py-1.5 font-mono text-xs font-semibold text-emerald-200 transition-colors hover:bg-emerald-500/30 disabled:cursor-not-allowed disabled:opacity-45"
                >
                  <Play className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>{aud.auditButton}</span>
                </button>
              </div>
            </div>

            {liveGuard !== null && !liveGuard.ok && (
              <div
                role="alert"
                className="rounded-xl border border-rose-500/35 bg-rose-500/10 p-4"
              >
                <div className="flex items-start gap-3">
                  <AlertTriangle
                    className="mt-0.5 h-4 w-4 shrink-0 text-rose-400"
                    aria-hidden="true"
                  />
                  <div className="flex flex-col gap-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <h2 className="text-sm font-semibold text-rose-200">
                        {aud.blockedByGuardTitle}
                      </h2>
                      <span className="rounded bg-rose-500/20 px-1.5 py-0.5 font-mono text-[11px] text-rose-300">
                        {liveGuard.code}
                      </span>
                    </div>
                    <p className="text-xs leading-relaxed text-rose-200/90">
                      {liveGuard.message}
                    </p>
                  </div>
                </div>
              </div>
            )}

            {auditResult !== null &&
              !auditResult.ok &&
              (liveGuard === null || liveGuard.ok) && (
                <div
                  role="alert"
                  className="rounded-xl border border-amber-500/35 bg-amber-500/10 p-4"
                >
                  <div className="flex items-start gap-3">
                    <AlertTriangle
                      className="mt-0.5 h-4 w-4 shrink-0 text-amber-400"
                      aria-hidden="true"
                    />
                    <div className="flex flex-col gap-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <h2 className="text-sm font-semibold text-amber-200">
                          {aud.auditFailedTitle}
                        </h2>
                        <span className="rounded bg-amber-500/20 px-1.5 py-0.5 font-mono text-[11px] text-amber-300">
                          {auditResult.code}
                        </span>
                      </div>
                      <p className="text-xs leading-relaxed text-amber-100/90">
                        {auditResult.message}
                      </p>
                    </div>
                  </div>
                </div>
              )}

            {auditResult !== null && auditResult.ok && (
              <div className="flex flex-col gap-5">
                <ScoreCard report={auditResult.report} />
                <FindingsList report={auditResult.report} />
              </div>
            )}

            {auditResult === null && (liveGuard === null || liveGuard.ok) && (
              <div className="no-print rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-4">
                <div className="flex items-start gap-3">
                  <Sparkles
                    className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400"
                    aria-hidden="true"
                  />
                  <div className="flex flex-col gap-1">
                    <h2 className="text-sm font-medium text-[var(--text-primary)]">
                      {aud.idleTitle}
                    </h2>
                    <p className="text-xs leading-relaxed text-[var(--text-secondary)]">
                      {aud.idleDescriptionBefore}
                      <span className="font-mono text-emerald-300">
                        {aud.auditButton}
                      </span>
                      {aud.idleDescriptionAfter}
                    </p>
                  </div>
                </div>
              </div>
            )}
          </section>
        ) : (
          <section
            id="panel-builder"
            role="tabpanel"
            aria-labelledby="tab-builder"
          >
            <BuilderPanel
              target={builderTarget}
              stack={builderStack}
              gates={securityGates}
              onTargetChange={setBuilderTarget}
              onStackChange={setBuilderStack}
              onToggleGate={handleToggleGate}
              onOpenInAuditor={handleOpenInAuditor}
              onPipelineAction={handleBuilderPipelineAction}
            />
          </section>
        )}

        <TelemetryCard stats={telemetryStats} />
      </main>

      <footer className="print-surface border-t border-[var(--border-subtle)] bg-[var(--bg-surface)]/85">
        <div className="print-text-muted mx-auto flex w-full max-w-5xl flex-col gap-2 px-4 py-4 font-mono text-[11px] text-[var(--text-muted)] sm:px-6">
          <div className="flex flex-col gap-1.5 sm:flex-row sm:items-center sm:justify-between">
            <div className="flex flex-wrap items-center gap-2">
              <span className="text-[var(--text-primary)] print:text-gray-900">
                {SERVICE_NAME} v{displayVersion}
              </span>
              <span aria-hidden="true">·</span>
              <span>{ft.runtimeStack}</span>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <span>{ft.privacyTagline}</span>
              <span className="no-print" aria-hidden="true">
                ·
              </span>
              <span className="no-print inline-flex items-center gap-1">
                <Database
                  className={`h-3 w-3 ${
                    telemetryEnabled
                      ? "text-emerald-400"
                      : "text-[var(--text-muted)]"
                  }`}
                  aria-hidden="true"
                />
                <span
                  className={
                    telemetryEnabled
                      ? "text-emerald-300"
                      : "text-[var(--text-muted)]"
                  }
                >
                  {telemetryEnabled
                    ? ft.telemetryActive
                    : ft.telemetryInactive}
                </span>
              </span>
            </div>
          </div>

          <div className="no-print flex flex-col gap-2 border-t border-[var(--border-subtle)]/70 pt-2 text-[11px] text-[var(--text-muted)] sm:flex-row sm:items-center sm:justify-between">
            <span>{ft.ecosystemLabel}</span>
            <nav
              aria-label={ft.ecosystemNavAriaLabel}
              className="flex flex-wrap items-center gap-x-2.5 gap-y-1.5"
            >
              <a
                href={SUITE_LINKS.hub}
                target="_blank"
                rel="noopener noreferrer"
                aria-label={ft.hubAriaLabel}
                className="inline-flex items-center gap-1 rounded-sm text-[var(--text-secondary)] transition-colors hover:text-emerald-300 focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-emerald-400"
              >
                <span>{ft.hubLabel}</span>
                <ExternalLink className="h-3 w-3" aria-hidden="true" />
              </a>
              <span aria-hidden="true">·</span>
              <a
                href={SUITE_LINKS.headerLens}
                target="_blank"
                rel="noopener noreferrer"
                aria-label={ft.headerLensAriaLabel}
                className="inline-flex items-center gap-1 rounded-sm text-[var(--text-secondary)] transition-colors hover:text-emerald-300 focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-emerald-400"
              >
                <span>header-lens</span>
                <ExternalLink className="h-3 w-3" aria-hidden="true" />
              </a>
              <span aria-hidden="true">·</span>
              <a
                href={SUITE_LINKS.certSim}
                target="_blank"
                rel="noopener noreferrer"
                aria-label={ft.certSimAriaLabel}
                className="inline-flex items-center gap-1 rounded-sm text-[var(--text-secondary)] transition-colors hover:text-emerald-300 focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-emerald-400"
              >
                <span>cert-sim</span>
                <ExternalLink className="h-3 w-3" aria-hidden="true" />
              </a>
              <span aria-hidden="true">·</span>
              <a
                href={SUITE_LINKS.githubRepo}
                target="_blank"
                rel="noopener noreferrer"
                aria-label={ft.githubAriaLabel}
                className="inline-flex items-center gap-1 rounded-sm text-[var(--text-secondary)] transition-colors hover:text-emerald-300 focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-emerald-400"
              >
                <span>{ft.githubRepoLabel}</span>
                <ExternalLink className="h-3 w-3" aria-hidden="true" />
              </a>
            </nav>
          </div>
        </div>
      </footer>
    </div>
  );
}
