import {
  AlertTriangle,
  CheckCircle2,
  Code2,
  FileCode2,
  Hammer,
  Lock,
  ScanSearch,
  Shield,
  ShieldAlert,
  Sparkles,
  Trash2,
  WifiOff,
} from "lucide-react";
import { useEffect, useMemo, useState } from "react";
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
  BUILDER_STACKS,
  PIPELINE_TARGETS,
  SECURITY_GATE_KEYS,
  SERVICE_NAME,
  SERVICE_VERSION,
  type BuilderStack,
  type HealthResponse,
  type PipelineSample,
  type PipelineTarget,
  type SecurityGateKey,
  type SecurityGates,
} from "./shared/pipelineTypes";

type StudioTab = "auditor" | "builder";

type HealthState =
  | { readonly kind: "loading" }
  | { readonly kind: "online"; readonly health: HealthResponse }
  | { readonly kind: "offline" };

const TARGET_LABELS: Readonly<Record<PipelineTarget, string>> = {
  "github-actions": "GitHub Actions",
  "azure-pipelines": "Azure Pipelines",
  dockerfile: "Dockerfile",
};

const STACK_LABELS: Readonly<
  Record<BuilderStack, { readonly name: string; readonly detail: string }>
> = {
  node: {
    name: "Node.js",
    detail: "npm ci, typecheck, pruebas y auditoría de dependencias",
  },
  python: {
    name: "Python",
    detail: "pip/uv bloqueado, ruff, pytest y escaneo de paquetes",
  },
  dotnet: {
    name: ".NET",
    detail: "dotnet restore --locked-mode, build y análisis estático",
  },
  "docker-terraform": {
    name: "Docker + Terraform",
    detail: "Build multi-stage non-root, IaC lint y validación de plan",
  },
};

const GATE_METADATA: Readonly<
  Record<SecurityGateKey, { readonly label: string; readonly detail: string }>
> = {
  leastPrivilege: {
    label: "Least Privilege",
    detail: "Permisos mínimos por defecto (contents: read)",
  },
  pinActions: {
    label: "Pin por SHA",
    detail: "Acciones y base images fijadas por hash inmutable",
  },
  gitleaks: {
    label: "Gitleaks",
    detail: "Detección temprana de secretos antes de compilar",
  },
  trivy: {
    label: "Trivy",
    detail: "Escaneo SCA de dependencias, contenedores e IaC",
  },
  opengrep: {
    label: "Opengrep",
    detail: "Análisis SAST determinista sobre código fuente",
  },
  sarifUpload: {
    label: "SARIF Upload",
    detail: "Publicación estructurada de hallazgos en Security tab",
  },
  sbom: {
    label: "SBOM",
    detail: "Generación CycloneDX/SPDX para trazabilidad de cadena",
  },
};

const INITIAL_SECURITY_GATES: SecurityGates = {
  leastPrivilege: true,
  pinActions: true,
  gitleaks: true,
  trivy: true,
  opengrep: true,
  sarifUpload: false,
  sbom: false,
};

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null;
}

function isHealthResponse(value: unknown): value is HealthResponse {
  if (!isRecord(value)) {
    return false;
  }
  return (
    value.status === "ok" &&
    value.service === SERVICE_NAME &&
    typeof value.version === "string"
  );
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

  // Auditor state (in-memory only — Zero-Code-Retention)
  const [codeInput, setCodeInput] = useState<string>("");
  const [selectedSampleId, setSelectedSampleId] = useState<string | null>(null);

  // Builder preview state (interactive configuration ready for Phase 2 generator)
  const [builderTarget, setBuilderTarget] =
    useState<PipelineTarget>("github-actions");
  const [builderStack, setBuilderStack] = useState<BuilderStack>("node");
  const [securityGates, setSecurityGates] = useState<SecurityGates>(
    INITIAL_SECURITY_GATES,
  );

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
  }, []);

  const liveMetrics = useMemo(() => {
    const normalized = normalizeNewlines(codeInput);
    const bytes = getUtf8ByteLength(normalized);
    const lines = codeInput.length === 0 ? 0 : countLines(normalized);
    return { bytes, lines };
  }, [codeInput]);

  const guardResult = useMemo(() => {
    if (codeInput.length === 0) {
      return null;
    }
    return guardPipelineInput({ content: codeInput });
  }, [codeInput]);

  const activeSample: PipelineSample | undefined = useMemo(() => {
    if (selectedSampleId === null) {
      return undefined;
    }
    return VULNERABLE_SAMPLES.find((sample) => sample.id === selectedSampleId);
  }, [selectedSampleId]);

  const enabledGateCount = useMemo(
    () => SECURITY_GATE_KEYS.filter((key) => securityGates[key]).length,
    [securityGates],
  );

  function handleLoadSample(sample: PipelineSample): void {
    setCodeInput(sample.content);
    setSelectedSampleId(sample.id);
    setActiveTab("auditor");
  }

  function handleCodeChange(nextValue: string): void {
    setCodeInput(nextValue);
    setSelectedSampleId(null);
  }

  function handleClearCode(): void {
    setCodeInput("");
    setSelectedSampleId(null);
  }

  function handleToggleGate(gate: SecurityGateKey): void {
    setSecurityGates((prev) => ({
      ...prev,
      [gate]: !prev[gate],
    }));
  }

  const displayVersion =
    healthState.kind === "online"
      ? healthState.health.version
      : SERVICE_VERSION;

  return (
    <div className="flex min-h-screen flex-col bg-[#0c0e11] text-[#edf0f5]">
      <header className="border-b border-white/[0.08] bg-[#0f1216]/90 backdrop-blur-sm">
        <div className="mx-auto flex w-full max-w-5xl items-center justify-between gap-3 px-4 py-3.5 sm:px-6">
          <div className="flex items-center gap-2.5">
            <div className="flex h-8 w-8 items-center justify-center rounded-md border border-white/10 bg-[#161a21]">
              <Shield
                className="h-4 w-4 text-emerald-400"
                aria-hidden="true"
              />
            </div>
            <div className="flex items-baseline gap-2">
              <span className="font-mono text-sm font-semibold tracking-tight text-[#edf0f5]">
                {SERVICE_NAME}
              </span>
              <span className="font-mono text-xs text-[#7c8594]">
                v{displayVersion}
              </span>
            </div>
          </div>

          <div
            role="status"
            aria-live="polite"
            className="inline-flex items-center gap-2 rounded-full border border-white/[0.08] bg-[#141820] px-3 py-1 font-mono text-xs"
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
        <section className="flex flex-col gap-3">
          <div className="flex flex-wrap items-center gap-2 font-mono text-[11px] text-[#9aa3b2]">
            <span className="inline-flex items-center gap-1.5 rounded-md border border-emerald-500/25 bg-emerald-500/10 px-2 py-0.5 text-emerald-300">
              <Lock className="h-3 w-3" aria-hidden="true" />
              Zero PII · Zero-Code-Retention
            </span>
            <span className="rounded-md border border-white/[0.08] bg-[#141820] px-2 py-0.5">
              0 llamadas salientes
            </span>
            <span className="rounded-md border border-white/[0.08] bg-[#141820] px-2 py-0.5">
              Límite: 64 KB · 1500 líneas
            </span>
          </div>

          <h1 className="text-xl font-semibold tracking-tight text-[#edf0f5] sm:text-2xl">
            Estudio Shift-Left de pipelines CI/CD seguros por diseño
          </h1>
          <p className="max-w-3xl text-sm leading-relaxed text-[#9aa3b2]">
            Audita y diseña pipelines endurecidos para{" "}
            <span className="font-mono text-[#edf0f5]">GitHub Actions</span>,{" "}
            <span className="font-mono text-[#edf0f5]">Azure Pipelines</span> y{" "}
            <span className="font-mono text-[#edf0f5]">Dockerfiles</span> sin
            enviar ni almacenar tu código fuera del navegador.
          </p>
        </section>

        <nav
          aria-label="Modos de ci-lens"
          className="flex items-center gap-2 border-b border-white/[0.08] pb-3"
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
            <div className="flex flex-col gap-2.5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="font-mono text-xs font-medium uppercase tracking-wider text-[#7c8594]">
                  Plantillas vulnerables (1 clic)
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

            <div className="overflow-hidden rounded-xl border border-white/[0.08] bg-[#11151b]">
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

                  {guardResult !== null && guardResult.ok && (
                    <span
                      className={`inline-flex items-center gap-1 rounded-md border px-2 py-0.5 font-mono text-[11px] ${
                        guardResult.detectedTarget !== null
                          ? "border-emerald-500/35 bg-emerald-500/10 text-emerald-300"
                          : "border-amber-500/35 bg-amber-500/10 text-amber-300"
                      }`}
                    >
                      <Code2 className="h-3 w-3" aria-hidden="true" />
                      {guardResult.detectedTarget !== null
                        ? `Detectado: ${TARGET_LABELS[guardResult.detectedTarget]} (${
                            guardResult.detectionConfidence === "high"
                              ? "alta"
                              : "media"
                          })`
                        : "Formato no reconocido"}
                    </span>
                  )}
                </div>

                <div className="flex items-center gap-3 font-mono text-[11px]">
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
                rows={16}
                placeholder="Pega aquí tu workflow de GitHub Actions (.yml), tu azure-pipelines.yml o tu Dockerfile — o selecciona una plantilla vulnerable arriba..."
                className="block w-full resize-y bg-[#0a0c0f] p-4 font-mono text-xs leading-6 text-[#edf0f5] placeholder-[#5c6574] focus:outline-none sm:text-[13px]"
              />
            </div>

            {guardResult === null && (
              <div className="rounded-xl border border-white/[0.08] bg-[#12161d] p-4">
                <div className="flex items-start gap-3">
                  <Sparkles
                    className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400"
                    aria-hidden="true"
                  />
                  <div className="flex flex-col gap-1">
                    <h2 className="text-sm font-medium text-[#edf0f5]">
                      Listo para validar tu pipeline en memoria
                    </h2>
                    <p className="text-xs leading-relaxed text-[#9aa3b2]">
                      En <span className="font-mono text-[#edf0f5]">Fase 1</span>{" "}
                      la guardia defensiva (<span className="font-mono text-[#edf0f5]">inputGuard</span>)
                      valida límites de tamaño (64 KB / 1500 líneas), normaliza
                      saltos de línea y detecta automáticamente el formato. El
                      motor de reglas estáticas OWASP CI/CD y el constructor en
                      vivo llegan en{" "}
                      <span className="font-mono text-emerald-300">Fase 2</span>.
                    </p>
                  </div>
                </div>
              </div>
            )}

            {guardResult !== null && !guardResult.ok && (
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
                        {guardResult.code}
                      </span>
                    </div>
                    <p className="text-xs leading-relaxed text-red-200/90">
                      {guardResult.message}
                    </p>
                  </div>
                </div>
              </div>
            )}

            {guardResult !== null && guardResult.ok && (
              <div className="flex flex-col gap-3 rounded-xl border border-emerald-500/25 bg-[#111717] p-4">
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div className="flex items-start gap-2.5">
                    <CheckCircle2
                      className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400"
                      aria-hidden="true"
                    />
                    <div className="flex flex-col gap-1">
                      <h2 className="text-sm font-semibold text-emerald-200">
                        Entrada validada · Guardia defensiva aprobada
                      </h2>
                      <p className="text-xs leading-relaxed text-[#9aa3b2]">
                        El motor de reglas estáticas (OWASP Top 10 CI/CD + CWE,
                        puntuación <span className="font-mono text-[#edf0f5]">0–100</span>{" "}
                        y calificación <span className="font-mono text-[#edf0f5]">A+–F</span>)
                        y el constructor en vivo llegan en{" "}
                        <span className="font-mono text-emerald-300">Fase 2</span>.
                      </p>
                    </div>
                  </div>

                  {guardResult.detectionSignals.length > 0 && (
                    <div className="flex flex-wrap items-center gap-1.5">
                      {guardResult.detectionSignals.slice(0, 5).map((signal) => (
                        <span
                          key={signal}
                          className="rounded border border-white/10 bg-[#0c0e11] px-2 py-0.5 font-mono text-[11px] text-[#9aa3b2]"
                        >
                          {signal}
                        </span>
                      ))}
                    </div>
                  )}
                </div>

                {activeSample !== undefined && (
                  <div className="border-t border-white/[0.08] pt-3">
                    <p className="mb-2 font-mono text-[11px] uppercase tracking-wider text-amber-300/90">
                      Riesgos sembrados en esta plantilla (auditoría completa en Fase 2)
                    </p>
                    <ul className="flex flex-wrap gap-1.5">
                      {activeSample.highlightedRisks.map((risk) => (
                        <li
                          key={risk}
                          className="rounded-md border border-amber-500/25 bg-amber-500/10 px-2 py-0.5 font-mono text-[11px] text-amber-200"
                        >
                          {risk}
                        </li>
                      ))}
                    </ul>
                  </div>
                )}
              </div>
            )}
          </section>
        ) : (
          <section
            id="panel-builder"
            role="tabpanel"
            aria-labelledby="tab-builder"
            className="flex flex-col gap-5"
          >
            <div className="rounded-xl border border-amber-500/30 bg-amber-500/[0.07] p-4">
              <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
                <div className="flex items-start gap-2.5">
                  <Sparkles
                    className="mt-0.5 h-4 w-4 shrink-0 text-amber-300"
                    aria-hidden="true"
                  />
                  <div className="flex flex-col gap-1">
                    <h2 className="text-sm font-semibold text-amber-200">
                      Constructor seguro en vivo — Disponible en Fase 2
                    </h2>
                    <p className="text-xs leading-relaxed text-[#c6cdd8]">
                      Aquí podrás generar YAML y Dockerfiles endurecidos desde
                      cero con permisos mínimos, acciones fijadas por SHA y
                      gates de seguridad. En Fase 1 ya están definidos los
                      contratos tipados y puedes explorar la configuración base.
                    </p>
                  </div>
                </div>
                <button
                  type="button"
                  onClick={() => setActiveTab("auditor")}
                  className="shrink-0 rounded-md border border-emerald-500/35 bg-emerald-500/15 px-3 py-1.5 font-mono text-xs font-medium text-emerald-200 transition-colors hover:bg-emerald-500/25"
                >
                  Ir al Auditor
                </button>
              </div>
            </div>

            <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
              <div className="flex flex-col gap-4 rounded-xl border border-white/[0.08] bg-[#12161d] p-4">
                <div className="flex flex-col gap-2">
                  <span className="font-mono text-xs uppercase tracking-wider text-[#7c8594]">
                    1. Plataforma destino
                  </span>
                  <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
                    {PIPELINE_TARGETS.map((target) => {
                      const active = builderTarget === target;
                      return (
                        <button
                          key={target}
                          type="button"
                          onClick={() => setBuilderTarget(target)}
                          className={`rounded-lg border px-3 py-2 text-left font-mono text-xs transition-colors ${
                            active
                              ? "border-emerald-500/45 bg-emerald-500/15 text-emerald-200"
                              : "border-white/[0.08] bg-[#0d1015] text-[#9aa3b2] hover:border-white/20 hover:text-[#edf0f5]"
                          }`}
                        >
                          {TARGET_LABELS[target]}
                        </button>
                      );
                    })}
                  </div>
                </div>

                <div className="flex flex-col gap-2">
                  <span className="font-mono text-xs uppercase tracking-wider text-[#7c8594]">
                    2. Stack del proyecto
                  </span>
                  <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                    {BUILDER_STACKS.map((stack) => {
                      const active = builderStack === stack;
                      const meta = STACK_LABELS[stack];
                      return (
                        <button
                          key={stack}
                          type="button"
                          onClick={() => setBuilderStack(stack)}
                          className={`flex flex-col gap-1 rounded-lg border p-3 text-left transition-colors ${
                            active
                              ? "border-emerald-500/45 bg-emerald-500/15"
                              : "border-white/[0.08] bg-[#0d1015] hover:border-white/20"
                          }`}
                        >
                          <span className="font-mono text-xs font-semibold text-[#edf0f5]">
                            {meta.name}
                          </span>
                          <span className="text-[11px] leading-snug text-[#9aa3b2]">
                            {meta.detail}
                          </span>
                        </button>
                      );
                    })}
                  </div>
                </div>
              </div>

              <div className="flex flex-col gap-3 rounded-xl border border-white/[0.08] bg-[#12161d] p-4">
                <div className="flex items-center justify-between">
                  <span className="font-mono text-xs uppercase tracking-wider text-[#7c8594]">
                    3. Security Gates ({enabledGateCount}/
                    {SECURITY_GATE_KEYS.length})
                  </span>
                  <span className="font-mono text-[11px] text-emerald-300">
                    {TARGET_LABELS[builderTarget]} ·{" "}
                    {STACK_LABELS[builderStack].name}
                  </span>
                </div>

                <div className="grid grid-cols-1 gap-2">
                  {SECURITY_GATE_KEYS.map((gateKey) => {
                    const checked = securityGates[gateKey];
                    const meta = GATE_METADATA[gateKey];
                    return (
                      <label
                        key={gateKey}
                        className={`flex cursor-pointer items-start gap-3 rounded-lg border p-2.5 transition-colors ${
                          checked
                            ? "border-emerald-500/35 bg-emerald-500/[0.07]"
                            : "border-white/[0.06] bg-[#0d1015] hover:border-white/15"
                        }`}
                      >
                        <input
                          type="checkbox"
                          checked={checked}
                          onChange={() => handleToggleGate(gateKey)}
                          className="mt-0.5 h-4 w-4 rounded border-white/20 bg-[#0c0e11] accent-emerald-400"
                        />
                        <div className="flex flex-col">
                          <span className="font-mono text-xs font-medium text-[#edf0f5]">
                            {meta.label}
                          </span>
                          <span className="text-[11px] text-[#9aa3b2]">
                            {meta.detail}
                          </span>
                        </div>
                      </label>
                    );
                  })}
                </div>
              </div>
            </div>
          </section>
        )}
      </main>

      <footer className="border-t border-white/[0.08] bg-[#0f1216]/70">
        <div className="mx-auto flex w-full max-w-5xl flex-col gap-1 px-4 py-4 font-mono text-[11px] text-[#7c8594] sm:flex-row sm:items-center sm:justify-between sm:px-6">
          <span>
            ci-lens v{displayVersion} · Cloudflare Workers + Hono + Vite
          </span>
          <span>
            Zero PII · Ningún YAML o Dockerfile sale de tu navegador
          </span>
        </div>
      </footer>
    </div>
  );
}
