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
import {
  downloadTextFile,
  getBuilderDownloadFilename,
} from "../utils/exporters";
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

const PLATFORM_LABELS: Readonly<Record<BuilderPlatform, string>> = {
  "github-actions": "GitHub Actions",
  "azure-pipelines": "Azure Pipelines",
};

const STACK_METADATA: Readonly<
  Record<BuilderStack, { readonly name: string; readonly detail: string }>
> = {
  node: {
    name: "Node.js / TS",
    detail: "npm ci, typecheck, pruebas, build y npm audit",
  },
  python: {
    name: "Python",
    detail: "pip bloqueado por hashes y pruebas con pytest",
  },
  dotnet: {
    name: ".NET",
    detail: "dotnet restore --locked-mode, build Release y test",
  },
  "docker-terraform": {
    name: "Docker / Terraform",
    detail: "terraform fmt/validate y build de imagen aislada",
  },
};

const GATE_METADATA: Readonly<
  Record<
    SecurityGateKey,
    {
      readonly label: string;
      readonly detail: string;
      readonly coreHardening?: boolean;
    }
  >
> = {
  leastPrivilege: {
    label: "Least Privilege",
    detail: "Permisos mínimos (contents: read / persistCredentials: false)",
    coreHardening: true,
  },
  pinActions: {
    label: "Pin por SHA / versión",
    detail: "Acciones fijadas a SHA-40, runners estables y timeouts",
    coreHardening: true,
  },
  gitleaks: {
    label: "Gitleaks",
    detail: "Detección temprana de secretos en el historial del repo",
  },
  trivy: {
    label: "Trivy",
    detail: "Escaneo SCA de dependencias, contenedores e IaC",
  },
  opengrep: {
    label: "Opengrep",
    detail: "Análisis SAST determinista sobre el código fuente",
  },
  sarifUpload: {
    label: "SARIF Upload",
    detail: "Publicación de hallazgos en Code Scanning / artefactos",
  },
  sbom: {
    label: "SBOM",
    detail: "Generación de inventario CycloneDX JSON",
  },
};

function getGradeBadgeClass(grade: AuditGrade): string {
  if (grade === "A+" || grade === "A") {
    return "border-emerald-500/45 bg-emerald-500/15 text-emerald-300";
  }
  if (grade === "B" || grade === "C") {
    return "border-amber-500/45 bg-amber-500/15 text-amber-300";
  }
  return "border-red-500/45 bg-red-500/15 text-red-300";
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
  const [copied, setCopied] = useState(false);

  const generated = useMemo(
    () => generatePipeline({ target, stack, gates }),
    [target, stack, gates],
  );

  const liveAudit = useMemo(
    () => auditPipeline({ content: generated.yaml, target: generated.target }),
    [generated.yaml, generated.target],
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
    onPipelineAction?.("download", generated.target, generated.stack, liveReport);
  }

  return (
    <div className="flex flex-col gap-5">
      <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
        <div className="flex flex-col gap-4 rounded-xl border border-white/[0.08] bg-[#12161d] p-4">
          <div className="flex flex-col gap-2">
            <span className="font-mono text-xs uppercase tracking-wider text-[#7c8594]">
              1. Plataforma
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
                        : "border-white/[0.08] bg-[#0d1015] text-[#9aa3b2] hover:border-white/20 hover:text-[#edf0f5]"
                    }`}
                  >
                    {PLATFORM_LABELS[platform]}
                  </button>
                );
              })}
            </div>
          </div>

          <div className="flex flex-col gap-2">
            <span className="font-mono text-xs uppercase tracking-wider text-[#7c8594]">
              2. Stack
            </span>
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
              {BUILDER_STACKS.map((stackKey) => {
                const active = stack === stackKey;
                const meta = STACK_METADATA[stackKey];
                return (
                  <button
                    key={stackKey}
                    type="button"
                    onClick={() => onStackChange(stackKey)}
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
          <div className="flex items-center justify-between gap-2">
            <span className="font-mono text-xs uppercase tracking-wider text-[#7c8594]">
              3. Security Gates ({enabledGateCount}/{SECURITY_GATE_KEYS.length})
            </span>
            <span className="font-mono text-[11px] text-emerald-300">
              {PLATFORM_LABELS[target]} · {STACK_METADATA[stack].name}
            </span>
          </div>

          <div className="grid grid-cols-1 gap-2">
            {SECURITY_GATE_KEYS.map((gateKey) => {
              const checked = gates[gateKey];
              const meta = GATE_METADATA[gateKey];
              const isWeakenedCore =
                meta.coreHardening === true && !checked;

              return (
                <label
                  key={gateKey}
                  className={`flex cursor-pointer items-start gap-3 rounded-lg border p-2.5 transition-colors ${
                    isWeakenedCore
                      ? "border-red-500/40 bg-red-500/[0.08]"
                      : checked
                        ? "border-emerald-500/35 bg-emerald-500/[0.07]"
                        : "border-white/[0.06] bg-[#0d1015] hover:border-white/15"
                  }`}
                >
                  <input
                    type="checkbox"
                    checked={checked}
                    onChange={() => onToggleGate(gateKey)}
                    className="mt-0.5 h-4 w-4 rounded border-white/20 bg-[#0c0e11] accent-emerald-400"
                  />
                  <div className="flex flex-1 flex-col gap-0.5">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-mono text-xs font-medium text-[#edf0f5]">
                        {meta.label}
                      </span>
                      {isWeakenedCore && (
                        <span className="rounded bg-red-500/20 px-1.5 py-0.5 font-mono text-[10px] text-red-300">
                          Riesgo abierto
                        </span>
                      )}
                    </div>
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
                <span className="font-mono text-xs font-semibold text-[#edf0f5]">
                  Auditoría en vivo del YAML generado
                </span>
                <span className="text-xs text-[#9aa3b2]">
                  {liveReport.findings.length === 0
                    ? "Pipeline endurecido — 0 hallazgos de seguridad."
                    : `${liveReport.findings.length} ${
                        liveReport.findings.length === 1
                          ? "riesgo abierto"
                          : "riesgos abiertos"
                      } al desactivar controles base.`}
                </span>
              </div>
            </div>

            <div className="flex items-center gap-2">
              <span className="font-mono text-lg font-bold text-[#edf0f5]">
                {liveReport.score}
                <span className="text-xs font-normal text-[#7c8594]">/100</span>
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
            <div className="flex flex-wrap gap-1.5 border-t border-white/[0.08] pt-2.5">
              {liveReport.findings.slice(0, 6).map((finding) => (
                <span
                  key={finding.id}
                  className="inline-flex items-center gap-1.5 rounded-md border border-red-500/30 bg-red-500/10 px-2 py-0.5 font-mono text-[11px] text-red-200"
                >
                  <span className="font-semibold">{finding.ruleId}</span>
                  <span>·</span>
                  <span>{finding.owaspCicd}</span>
                  <span className="hidden text-red-200/75 sm:inline">
                    (L{finding.line})
                  </span>
                </span>
              ))}
              {liveReport.findings.length > 6 && (
                <span className="rounded-md border border-white/10 bg-[#0d1015] px-2 py-0.5 font-mono text-[11px] text-[#9aa3b2]">
                  +{liveReport.findings.length - 6} más
                </span>
              )}
            </div>
          )}
        </div>
      )}

      <div className="overflow-hidden rounded-xl border border-white/[0.08] bg-[#11151b]">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-white/[0.08] bg-[#151a22] px-3.5 py-2.5">
          <div className="flex items-center gap-2">
            <FileCode2
              className="h-4 w-4 text-emerald-400"
              aria-hidden="true"
            />
            <span className="font-mono text-xs font-medium text-[#edf0f5]">
              {generated.filename}
            </span>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={() => void handleCopyYaml()}
              className="inline-flex items-center gap-1.5 rounded-md border border-white/[0.1] bg-[#0d1015] px-3 py-1.5 font-mono text-xs text-[#edf0f5] transition-colors hover:border-emerald-500/40 hover:text-emerald-200"
            >
              {copied ? (
                <>
                  <Check
                    className="h-3.5 w-3.5 text-emerald-400"
                    aria-hidden="true"
                  />
                  <span className="text-emerald-300">Copiado</span>
                </>
              ) : (
                <>
                  <Copy className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>Copiar YAML</span>
                </>
              )}
            </button>

            <button
              type="button"
              onClick={handleDownloadYaml}
              title={`Descargar ${getBuilderDownloadFilename(generated.target, generated.stack)}`}
              className="inline-flex items-center gap-1.5 rounded-md border border-white/[0.1] bg-[#0d1015] px-3 py-1.5 font-mono text-xs text-[#edf0f5] transition-colors hover:border-emerald-500/40 hover:text-emerald-200"
            >
              <Download className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Descargar archivo</span>
            </button>

            <button
              type="button"
              onClick={() => onOpenInAuditor(generated.yaml, generated.target)}
              className="inline-flex items-center gap-1.5 rounded-md border border-emerald-500/45 bg-emerald-500/15 px-3 py-1.5 font-mono text-xs font-medium text-emerald-200 transition-colors hover:bg-emerald-500/25"
            >
              <span>Abrir en Auditor</span>
              <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
            </button>
          </div>
        </div>

        <pre className="max-h-[520px] overflow-auto bg-[#0a0c0f] p-4 font-mono text-xs leading-6 text-[#dce3ee] sm:text-[13px]">
          <code>{generated.yaml}</code>
        </pre>
      </div>
    </div>
  );
}
