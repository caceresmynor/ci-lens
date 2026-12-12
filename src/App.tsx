import {
  AlertTriangle,
  Code2,
  Database,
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
import { VULNERABLE_SAMPLES } from "./engine/samples";
import {
  KNOWN_RULE_IDS,
  PIPELINE_TARGETS,
  SERVICE_NAME,
  SERVICE_VERSION,
  type AuditReport,
  type BuilderPlatform,
  type BuilderStack,
  type HealthResponse,
  type KnownRuleId,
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

const TARGET_LABELS: Readonly<Record<PipelineTarget, string>> = {
  "github-actions": "GitHub Actions",
  "azure-pipelines": "Azure Pipelines",
  dockerfile: "Dockerfile",
};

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
    return "text-red-400";
  }
  if (current >= max * 0.8) {
    return "text-amber-400";
  }
  return "text-[#9aa3b2]";
}

export function App() {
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
  const [auditResult, setAuditResult] = useState<AuditPipelineResult | null>(
    null,
  );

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
      ? guardPipelineInput({ content: codeInput })
      : guardPipelineInput({ content: codeInput, target: targetOverride });
  }, [codeInput, targetOverride]);

  function executeAudit(
    content: string,
    override: TargetOverride,
    source: AuditTriggerSource,
  ): void {
    if (content.length === 0) {
      setAuditResult(null);
      return;
    }
    const result =
      override === "auto"
        ? auditPipeline({ content })
        : auditPipeline({ content, target: override });
    setAuditResult(result);

    if (source === "manual" && result.ok) {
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
      setAuditResult(null);
    }
  }

  function handleTargetOverrideChange(nextOverride: TargetOverride): void {
    setTargetOverride(nextOverride);
    if (auditResult !== null && codeInput.length > 0) {
      executeAudit(codeInput, nextOverride, "sample");
    }
  }

  function handleClearCode(): void {
    setCodeInput("");
    setSelectedSampleId(null);
    setAuditResult(null);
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

  return (
    <div className="flex min-h-screen flex-col bg-[#0c0e11] text-[#edf0f5] print:bg-white print:text-gray-900">
      <header className="print-surface border-b border-white/[0.08] bg-[#0f1216]/90 backdrop-blur-sm">
        <div className="mx-auto flex w-full max-w-5xl items-center justify-between gap-3 px-4 py-3.5 sm:px-6">
          <div className="flex items-center gap-2.5">
            <div className="print-surface flex h-8 w-8 items-center justify-center rounded-md border border-white/10 bg-[#161a21]">
              <Shield
                className="h-4 w-4 text-emerald-400 print:text-emerald-700"
                aria-hidden="true"
              />
            </div>
            <div className="flex items-baseline gap-2">
              <span className="print-text-primary font-mono text-sm font-semibold tracking-tight text-[#edf0f5]">
                {SERVICE_NAME}
              </span>
              <span className="print-text-muted font-mono text-xs text-[#7c8594]">
                v{displayVersion}
              </span>
            </div>
          </div>

          <div className="print-show hidden font-mono text-xs text-gray-600">
            Reporte ejecutivo Shift-Left CI/CD · Zero-Code-Retention
          </div>

          <div
            role="status"
            aria-live="polite"
            className="no-print inline-flex items-center gap-2 rounded-full border border-white/[0.08] bg-[#141820] px-3 py-1 font-mono text-xs"
          >
            {healthState.kind === "online" && (
              <>
                <span
                  className="h-2 w-2 rounded-full bg-emerald-400 shadow-[0_0_8px_rgba(52,211,153,0.65)]"
                  aria-hidden="true"
                />
                <span className="text-emerald-300">/api/health ok</span>
              </>
            )}
            {healthState.kind === "loading" && (
              <>
                <span
                  className="h-2 w-2 animate-pulse rounded-full bg-amber-400"
                  aria-hidden="true"
                />
                <span className="text-amber-300">Verificando API</span>
              </>
            )}
            {healthState.kind === "offline" && (
              <>
                <WifiOff
                  className="h-3.5 w-3.5 text-red-400"
                  aria-hidden="true"
                />
                <span className="text-red-300">/api/health sin conexión</span>
              </>
            )}
          </div>
        </div>
      </header>

      <main className="mx-auto flex w-full max-w-5xl flex-1 flex-col gap-6 px-4 py-6 sm:px-6 sm:py-8">
        <section className="no-print flex flex-col gap-3">
          <div className="flex flex-wrap items-center gap-2 font-mono text-[11px] text-[#9aa3b2]">
            <span className="inline-flex items-center gap-1.5 rounded-md border border-emerald-500/25 bg-emerald-500/10 px-2 py-0.5 text-emerald-300">
              <Lock className="h-3 w-3" aria-hidden="true" />
              Zero PII · Zero-Code-Retention
            </span>
            <span className="rounded-md border border-white/[0.08] bg-[#141820] px-2 py-0.5">
              22 reglas OWASP CI/CD + CWE
            </span>
            <span className="rounded-md border border-white/[0.08] bg-[#141820] px-2 py-0.5">
              0 llamadas salientes · 64 KB / 1500 líneas
            </span>
          </div>

          <h1 className="text-xl font-semibold tracking-tight text-[#edf0f5] sm:text-2xl">
            Estudio Shift-Left de pipelines CI/CD seguros por diseño
          </h1>
          <p className="max-w-3xl text-sm leading-relaxed text-[#9aa3b2]">
            Audita con reglas determinísticas y construye pipelines endurecidos
            para{" "}
            <span className="font-mono text-[#edf0f5]">GitHub Actions</span>,{" "}
            <span className="font-mono text-[#edf0f5]">Azure Pipelines</span> y{" "}
            <span className="font-mono text-[#edf0f5]">Dockerfiles</span>{" "}
            íntegramente en memoria.
          </p>
        </section>

        <nav
          aria-label="Modos de ci-lens"
          className="no-print flex items-center gap-2 border-b border-white/[0.08] pb-3"
        >
          <div
            role="tablist"
            aria-label="Secciones principales"
            className="inline-flex w-full rounded-lg border border-white/[0.08] bg-[#12161d] p-1 sm:w-auto"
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
                  : "text-[#9aa3b2] hover:bg-white/[0.04] hover:text-[#edf0f5]"
              }`}
            >
              <ScanSearch className="h-4 w-4" aria-hidden="true" />
              <span>Auditor</span>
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
                  : "text-[#9aa3b2] hover:bg-white/[0.04] hover:text-[#edf0f5]"
              }`}
            >
              <Hammer className="h-4 w-4" aria-hidden="true" />
              <span>Constructor</span>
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
                <span className="font-mono text-xs font-medium uppercase tracking-wider text-[#7c8594]">
                  Plantillas vulnerables (1 clic y audita)
                </span>
                {codeInput.length > 0 && (
                  <button
                    type="button"
                    onClick={handleClearCode}
                    className="inline-flex items-center gap-1.5 rounded-md border border-white/[0.08] bg-[#141820] px-2.5 py-1 font-mono text-xs text-[#9aa3b2] transition-colors hover:border-red-500/40 hover:text-red-300"
                  >
                    <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                    Limpiar editor
                  </button>
                )}
              </div>

              <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-3">
                {VULNERABLE_SAMPLES.map((sample) => {
                  const isSelected = selectedSampleId === sample.id;
                  return (
                    <button
                      key={sample.id}
                      type="button"
                      onClick={() => handleLoadSample(sample)}
                      className={`group flex flex-col items-start gap-1 rounded-lg border p-3 text-left transition-colors ${
                        isSelected
                          ? "border-amber-500/45 bg-amber-500/10"
                          : "border-white/[0.08] bg-[#12161d] hover:border-white/20 hover:bg-[#161b24]"
                      }`}
                    >
                      <div className="flex w-full items-center justify-between gap-2">
                        <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-[#edf0f5]">
                          <ShieldAlert
                            className={`h-3.5 w-3.5 ${
                              isSelected ? "text-amber-300" : "text-amber-400/80"
                            }`}
                            aria-hidden="true"
                          />
                          {sample.label}
                        </span>
                      </div>
                      <span className="font-mono text-[11px] text-[#7c8594]">
                        {sample.filename}
                      </span>
                      <p className="line-clamp-2 text-xs leading-relaxed text-[#9aa3b2]">
                        {sample.description}
                      </p>
                    </button>
                  );
                })}
              </div>
            </div>

            <div className="no-print overflow-hidden rounded-xl border border-white/[0.08] bg-[#11151b]">
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-white/[0.08] bg-[#151a22] px-3.5 py-2.5">
                <div className="flex flex-wrap items-center gap-2">
                  <FileCode2
                    className="h-4 w-4 text-emerald-400"
                    aria-hidden="true"
                  />
                  <label
                    htmlFor="pipeline-editor"
                    className="font-mono text-xs font-medium text-[#edf0f5]"
                  >
                    Editor de pipeline / Dockerfile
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
                              ? "Detectado"
                              : "Objetivo"
                          }: ${TARGET_LABELS[liveGuard.target]}`
                        : "Formato no reconocido"}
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
                    {liveMetrics.lines} / {MAX_PAYLOAD_LINES} líneas
                  </span>
                  <span className="text-white/15" aria-hidden="true">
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
                placeholder="Pega aquí tu workflow de GitHub Actions (.yml), tu azure-pipelines.yml o tu Dockerfile — o selecciona una plantilla vulnerable arriba..."
                className="block w-full resize-y bg-[#0a0c0f] p-4 font-mono text-xs leading-6 text-[#edf0f5] placeholder-[#5c6574] focus:outline-none sm:text-[13px]"
              />

              <div className="flex flex-wrap items-center justify-between gap-3 border-t border-white/[0.08] bg-[#141820] px-3.5 py-2.5">
                <div className="flex flex-wrap items-center gap-2">
                  <label
                    htmlFor="target-selector"
                    className="font-mono text-[11px] text-[#9aa3b2]"
                  >
                    Plataforma:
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
                    className="rounded-md border border-white/10 bg-[#0c0e11] px-2.5 py-1 font-mono text-xs text-[#edf0f5] focus:border-emerald-500/50 focus:outline-none"
                  >
                    <option value="auto">Auto-detectar</option>
                    <option value="github-actions">GitHub Actions</option>
                    <option value="azure-pipelines">Azure Pipelines</option>
                    <option value="dockerfile">Dockerfile</option>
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
                  <span>Auditar en memoria</span>
                </button>
              </div>
            </div>

            {liveGuard !== null && !liveGuard.ok && (
              <div
                role="alert"
                className="rounded-xl border border-red-500/35 bg-red-500/10 p-4"
              >
                <div className="flex items-start gap-3">
                  <AlertTriangle
                    className="mt-0.5 h-4 w-4 shrink-0 text-red-400"
                    aria-hidden="true"
                  />
                  <div className="flex flex-col gap-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <h2 className="text-sm font-semibold text-red-200">
                        Entrada bloqueada por la guardia defensiva
                      </h2>
                      <span className="rounded bg-red-500/20 px-1.5 py-0.5 font-mono text-[11px] text-red-300">
                        {liveGuard.code}
                      </span>
                    </div>
                    <p className="text-xs leading-relaxed text-red-200/90">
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
                          No se pudo ejecutar la auditoría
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
              <div className="no-print rounded-xl border border-white/[0.08] bg-[#12161d] p-4">
                <div className="flex items-start gap-3">
                  <Sparkles
                    className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400"
                    aria-hidden="true"
                  />
                  <div className="flex flex-col gap-1">
                    <h2 className="text-sm font-medium text-[#edf0f5]">
                      Listo para auditar en memoria (0 ms de red)
                    </h2>
                    <p className="text-xs leading-relaxed text-[#9aa3b2]">
                      Carga una de las 3 plantillas vulnerables o pega tu propio
                      pipeline y presiona{" "}
                      <span className="font-mono text-emerald-300">
                        Auditar en memoria
                      </span>{" "}
                      para evaluar 22 reglas OWASP Top 10 CI/CD + CWE.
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

      <footer className="print-surface border-t border-white/[0.08] bg-[#0f1216]/70">
        <div className="print-text-muted mx-auto flex w-full max-w-5xl flex-col gap-1.5 px-4 py-4 font-mono text-[11px] text-[#7c8594] sm:flex-row sm:items-center sm:justify-between sm:px-6">
          <div className="flex flex-wrap items-center gap-2">
            <span className="text-[#c6cdd8] print:text-gray-900">
              {SERVICE_NAME} v{displayVersion}
            </span>
            <span aria-hidden="true">·</span>
            <span>Cloudflare Workers + Hono + Vite</span>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <span>Zero PII · Zero-Code-Retention</span>
            <span className="no-print" aria-hidden="true">
              ·
            </span>
            <span className="no-print inline-flex items-center gap-1">
              <Database
                className={`h-3 w-3 ${
                  telemetryEnabled ? "text-emerald-400" : "text-[#5c6574]"
                }`}
                aria-hidden="true"
              />
              <span
                className={
                  telemetryEnabled ? "text-emerald-300" : "text-[#7c8594]"
                }
              >
                {telemetryEnabled
                  ? "Telemetría D1 activa"
                  : "Telemetría D1 inactiva"}
              </span>
            </span>
          </div>
        </div>
      </footer>
    </div>
  );
}
