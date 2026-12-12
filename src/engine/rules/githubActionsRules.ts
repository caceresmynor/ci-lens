import type { Finding } from "../../shared/pipelineTypes";
import {
  createFinding,
  findWordIndex,
  getIndentation,
  hasHighConfidenceSecretLiteral,
  hasRemotePipeExecution,
  isDynamicSecretReference,
  isHexSha40,
  isHexSha64,
  isSensitiveKeyName,
  isYamlBlockScalar,
  redactAssignmentSnippet,
  stripInlineComment,
  unquote,
} from "./ruleHelpers";

const UNTRUSTED_GHA_EXPRESSIONS: readonly string[] = [
  "github.event.issue.title",
  "github.event.issue.body",
  "github.event.pull_request.title",
  "github.event.pull_request.body",
  "github.event.comment.body",
  "github.event.review.body",
  "github.event.review_comment.body",
  "github.event.discussion.title",
  "github.event.discussion.body",
  "github.event.head_commit.message",
  "github.event.commits",
  "github.head_ref",
];

const UNSAFE_GHA_RUNNER_LABELS: readonly string[] = [
  "ubuntu-latest",
  "windows-latest",
  "macos-latest",
  "ubuntu-18.04",
  "ubuntu-20.04",
  "windows-2019",
  "macos-11",
  "macos-12",
];

interface JobTracker {
  readonly name: string;
  readonly line: number;
  readonly snippet: string;
  hasTimeoutMinutes: boolean;
}

function findUntrustedExpression(line: string): string | null {
  let cursor = 0;
  while (cursor < line.length) {
    const openIdx = line.indexOf("${{", cursor);
    if (openIdx === -1) {
      return null;
    }
    const closeIdx = line.indexOf("}}", openIdx + 3);
    const expr = (
      closeIdx === -1 ? line.slice(openIdx + 3) : line.slice(openIdx + 3, closeIdx)
    ).toLowerCase();

    for (const untrusted of UNTRUSTED_GHA_EXPRESSIONS) {
      if (expr.includes(untrusted)) {
        return untrusted;
      }
    }
    if (closeIdx === -1) {
      return null;
    }
    cursor = closeIdx + 2;
  }
  return null;
}

function isEchoingGitHubSecret(line: string): boolean {
  const lower = line.toLowerCase();
  if (!lower.includes("${{") || !lower.includes("secrets.")) {
    return false;
  }
  return (
    findWordIndex(lower, "echo") !== -1 ||
    findWordIndex(lower, "printf") !== -1 ||
    findWordIndex(lower, "printenv") !== -1 ||
    findWordIndex(lower, "write-host") !== -1
  );
}

function parseKeyValue(trimmedLine: string): { key: string; value: string } | null {
  let candidate = trimmedLine;
  if (candidate.startsWith("- ")) {
    candidate = candidate.slice(2).trimStart();
  }
  const colonIdx = candidate.indexOf(":");
  if (colonIdx <= 0 || colonIdx > 60) {
    return null;
  }
  const nextChar = candidate.charCodeAt(colonIdx + 1);
  if (colonIdx + 1 < candidate.length && nextChar !== 32 && nextChar !== 9) {
    return null;
  }
  const rawKey = unquote(candidate.slice(0, colonIdx).trim());
  if (rawKey.length === 0) {
    return null;
  }
  const value = candidate.slice(colonIdx + 1).trim();
  return { key: rawKey, value };
}

export function runGitHubActionsRules(
  normalizedContent: string,
): readonly Finding[] {
  const lines = normalizedContent.split("\n");
  const findings: Finding[] = [];

  let hasTopLevelPermissions = false;
  let firstContentLine = 1;
  let firstContentSnippet = "";

  let inOnBlock = false;
  let inJobsBlock = false;
  let jobNameIndent: number | null = null;
  const jobs: JobTracker[] = [];
  let currentJob: JobTracker | null = null;

  let inRunBlock = false;
  let runBlockBaseIndent = -1;

  let inEnvBlock = false;
  let envBlockBaseIndent = -1;

  let pullRequestTargetLine: number | null = null;
  let pullRequestTargetSnippet = "";
  let hasPrHeadCheckout = false;

  for (let i = 0; i < lines.length; i += 1) {
    const lineNumber = i + 1;
    const rawLine = lines[i] ?? "";
    const cleaned = stripInlineComment(rawLine);
    const trimmed = cleaned.trim();

    if (trimmed.length === 0) {
      continue;
    }

    if (firstContentSnippet.length === 0) {
      firstContentLine = lineNumber;
      firstContentSnippet = rawLine;
    }

    const indent = getIndentation(rawLine);

    // Track exit from multi-line run: block
    if (inRunBlock && indent <= runBlockBaseIndent) {
      inRunBlock = false;
      runBlockBaseIndent = -1;
    }

    // Track exit from env: block
    if (inEnvBlock && indent <= envBlockBaseIndent) {
      inEnvBlock = false;
      envBlockBaseIndent = -1;
    }

    // Check lines inside a multi-line run: block
    if (inRunBlock) {
      const untrustedExpr = findUntrustedExpression(rawLine);
      if (untrustedExpr !== null) {
        findings.push(
          createFinding({
            ruleId: "GHA-004",
            severity: "critical",
            title: "Inyección de script mediante expresión no confiable en run",
            line: lineNumber,
            snippet: rawLine,
            owaspCicd: "CICD-SEC-4",
            cwe: "CWE-78",
            message: `La expresión controlada por atacantes \`${untrustedExpr}\` se interpola directamente dentro de un bloque \`run:\`, permitiendo ejecución arbitraria de comandos.`,
            remediation:
              "Pasa el valor mediante una variable de entorno en `env:` (por ejemplo, `PR_TITLE: ${{ github.event.pull_request.title }}`) y cítala entre comillas dobles (`\"$PR_TITLE\"`) en el shell.",
          }),
        );
      }

      if (isEchoingGitHubSecret(rawLine)) {
        findings.push(
          createFinding({
            ruleId: "GHA-005",
            severity: "critical",
            title: "Exposición de secreto de GitHub en salida estándar",
            line: lineNumber,
            snippet: rawLine,
            owaspCicd: "CICD-SEC-6",
            cwe: "CWE-798",
            message:
              "Se imprime una referencia `${{ secrets.* }}` mediante `echo`/`printf`, exponiendo potencialmente credenciales en logs o artefactos.",
            remediation:
              "Elimina cualquier impresión de secretos en stdout/stderr y pásalos exclusivamente como variables de entorno a las herramientas que los necesiten.",
          }),
        );
      }

      if (hasRemotePipeExecution(cleaned)) {
        findings.push(
          createFinding({
            ruleId: "GHA-006",
            severity: "high",
            title: "Ejecución remota sin verificación (curl/wget | sh)",
            line: lineNumber,
            snippet: rawLine,
            owaspCicd: "CICD-SEC-3",
            cwe: "CWE-829",
            message:
              "Descargar y ejecutar un script remoto directamente en un shell (`curl | bash` / `wget | sh`) permite compromiso instantáneo de la cadena de suministro.",
            remediation:
              "Instala herramientas desde registros oficiales con checksum SHA-256 verificado o utiliza una acción/imagen fijada por digest inmutable.",
          }),
        );
      }

      continue;
    }

    // Track top-level YAML sections
    if (indent === 0) {
      inOnBlock = false;
      inJobsBlock = false;
      currentJob = null;
      jobNameIndent = null;
    }

    const kv = parseKeyValue(trimmed);

    // Check for pull_request_target under `on:`
    if (indent === 0 && kv?.key === "on") {
      inOnBlock = true;
      if (kv.value.includes("pull_request_target")) {
        pullRequestTargetLine = lineNumber;
        pullRequestTargetSnippet = rawLine;
      }
      continue;
    }

    if (inOnBlock && indent > 0) {
      if (
        kv?.key === "pull_request_target" ||
        trimmed === "- pull_request_target" ||
        trimmed.includes("pull_request_target")
      ) {
        if (pullRequestTargetLine === null) {
          pullRequestTargetLine = lineNumber;
          pullRequestTargetSnippet = rawLine;
        }
      }
    }

    // Top-level permissions & write-all detection (GHA-002)
    if (kv?.key === "permissions") {
      if (indent === 0) {
        hasTopLevelPermissions = true;
      }
      if (unquote(kv.value).toLowerCase() === "write-all") {
        findings.push(
          createFinding({
            ruleId: "GHA-002",
            severity: "high",
            title: "Permisos excesivos de GITHUB_TOKEN (write-all)",
            line: lineNumber,
            snippet: rawLine,
            owaspCicd: "CICD-SEC-2",
            cwe: "CWE-250",
            message:
              "`permissions: write-all` otorga escritura total sobre código, paquetes, issues y releases al token del workflow.",
            remediation:
              "Aplica mínimo privilegio declarando `permissions: { contents: read }` a nivel superior y agrega permisos de escritura únicamente en el job que los requiera.",
          }),
        );
      }
      continue;
    }

    // Track top-level jobs:
    if (indent === 0 && kv?.key === "jobs") {
      inJobsBlock = true;
      continue;
    }

    if (inJobsBlock && indent > 0) {
      if (jobNameIndent === null && kv !== null && !trimmed.startsWith("- ")) {
        jobNameIndent = indent;
      }
      if (
        jobNameIndent !== null &&
        indent === jobNameIndent &&
        kv !== null &&
        !trimmed.startsWith("- ")
      ) {
        const tracker: JobTracker = {
          name: kv.key,
          line: lineNumber,
          snippet: rawLine,
          hasTimeoutMinutes: false,
        };
        jobs.push(tracker);
        currentJob = tracker;
        continue;
      }
    }

    if (currentJob !== null && kv?.key === "timeout-minutes") {
      currentJob.hasTimeoutMinutes = true;
    }

    // Detect PR head checkout (enriching GHA-001)
    if (
      kv?.key === "ref" &&
      (kv.value.includes("github.event.pull_request.head.sha") ||
        kv.value.includes("github.event.pull_request.head.ref") ||
        kv.value.includes("github.head_ref"))
    ) {
      hasPrHeadCheckout = true;
    }

    // GHA-003: Unpinned third-party actions in `uses:`
    if (kv?.key === "uses" && kv.value.length > 0) {
      const actionRef = unquote(kv.value);
      const isLocal = actionRef.startsWith("./") || actionRef.startsWith("../");
      if (!isLocal) {
        if (actionRef.startsWith("docker://")) {
          const shaIdx = actionRef.indexOf("@sha256:");
          const digest = shaIdx !== -1 ? actionRef.slice(shaIdx + 8) : "";
          if (shaIdx === -1 || !isHexSha64(digest)) {
            findings.push(
              createFinding({
                ruleId: "GHA-003",
                severity: "high",
                title: "Acción Docker sin digest SHA-256 inmutable",
                line: lineNumber,
                snippet: rawLine,
                owaspCicd: "CICD-SEC-3",
                cwe: "CWE-829",
                message: `La referencia \`${actionRef}\` usa una etiqueta mutable en lugar de un digest \`@sha256:...\`.`,
                remediation:
                  "Fija la imagen Docker mediante su digest inmutable `@sha256:<64-hex>`.",
              }),
            );
          }
        } else {
          const atIdx = actionRef.lastIndexOf("@");
          const refPart = atIdx !== -1 ? actionRef.slice(atIdx + 1).trim() : "";
          if (atIdx === -1 || !isHexSha40(refPart)) {
            findings.push(
              createFinding({
                ruleId: "GHA-003",
                severity: "high",
                title: "Acción de terceros sin fijar a commit SHA de 40 caracteres",
                line: lineNumber,
                snippet: rawLine,
                owaspCicd: "CICD-SEC-3",
                cwe: "CWE-829",
                message: `La acción \`${actionRef}\` apunta a una referencia mutable (\`${refPart || "sin versión"}\`), lo que permite ataques de cadena de suministro si se mueve el tag o rama.`,
                remediation:
                  "Fija la acción al SHA completo de commit de 40 caracteres hexadecimales (por ejemplo, `actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4`).",
              }),
            );
          }
        }
      }
      continue;
    }

    // GHA-008: self-hosted runners or floating/deprecated runner labels
    if (kv?.key === "runs-on" && kv.value.length > 0) {
      const lowerVal = kv.value.toLowerCase();
      if (lowerVal.includes("self-hosted")) {
        findings.push(
          createFinding({
            ruleId: "GHA-008",
            severity: "medium",
            title: "Uso de runner self-hosted sin garantía de aislamiento efímero",
            line: lineNumber,
            snippet: rawLine,
            owaspCicd: "CICD-SEC-7",
            cwe: "CWE-250",
            message:
              "Los runners `self-hosted` pueden conservar estado, credenciales y acceso a red interna entre ejecuciones, especialmente ante PRs externos.",
            remediation:
              "Prefiere runners gestionados efímeros con versión fija (`ubuntu-24.04`) o asegura runners self-hosted efímeros y aislados por red exclusivamente para ramas protegidas.",
          }),
        );
      } else {
        const matchedFloating = UNSAFE_GHA_RUNNER_LABELS.find((label) =>
          lowerVal.includes(label),
        );
        if (matchedFloating !== undefined) {
          findings.push(
            createFinding({
              ruleId: "GHA-008",
              severity: "medium",
              title: "Etiqueta de runner flotante u obsoleta en runs-on",
              line: lineNumber,
              snippet: rawLine,
              owaspCicd: "CICD-SEC-7",
              cwe: "CWE-250",
              message: `La etiqueta \`${matchedFloating}\` es flotante u obsoleta, reduciendo la reproducibilidad y el control del entorno de ejecución.`,
              remediation:
                "Fija explícitamente una imagen de runner soportada y estable, como `ubuntu-24.04`.",
            }),
          );
        }
      }
      continue;
    }

    // Track `env:` blocks for GHA-005
    if (kv?.key === "env" && kv.value.length === 0) {
      inEnvBlock = true;
      envBlockBaseIndent = indent;
      continue;
    }

    if (inEnvBlock && kv !== null) {
      const value = kv.value;
      if (
        (isSensitiveKeyName(kv.key) && !isDynamicSecretReference(value)) ||
        hasHighConfidenceSecretLiteral(value)
      ) {
        findings.push(
          createFinding({
            ruleId: "GHA-005",
            severity: "critical",
            title: "Secreto o token hardcodeado en bloque env",
            line: lineNumber,
            snippet: redactAssignmentSnippet(rawLine, ":"),
            owaspCicd: "CICD-SEC-6",
            cwe: "CWE-798",
            message: `La variable \`${kv.key}\` contiene una credencial literal en el workflow en lugar de provenir de GitHub Secrets o de OIDC.`,
            remediation:
              "Revoca el secreto expuesto, almacénalo en GitHub Actions Secrets y referéncialo mediante `${{ secrets.NOMBRE_SECRETO }}` o federación OIDC.",
          }),
        );
      }
    }

    // Handle `run:` single-line and multi-line blocks
    if (kv?.key === "run") {
      if (isYamlBlockScalar(kv.value) || kv.value.length === 0) {
        inRunBlock = true;
        runBlockBaseIndent = indent;
      } else {
        const untrustedExpr = findUntrustedExpression(kv.value);
        if (untrustedExpr !== null) {
          findings.push(
            createFinding({
              ruleId: "GHA-004",
              severity: "critical",
              title: "Inyección de script mediante expresión no confiable en run",
              line: lineNumber,
              snippet: rawLine,
              owaspCicd: "CICD-SEC-4",
              cwe: "CWE-78",
              message: `La expresión controlada por atacantes \`${untrustedExpr}\` se interpola directamente en \`run:\`, permitiendo ejecución arbitraria de comandos.`,
              remediation:
                "Asigna la expresión en un bloque `env:` intermedio y referencia la variable entre comillas en el comando shell.",
            }),
          );
        }

        if (isEchoingGitHubSecret(kv.value)) {
          findings.push(
            createFinding({
              ruleId: "GHA-005",
              severity: "critical",
              title: "Exposición de secreto de GitHub en salida estándar",
              line: lineNumber,
              snippet: rawLine,
              owaspCicd: "CICD-SEC-6",
              cwe: "CWE-798",
              message:
                "Se imprime una referencia `${{ secrets.* }}` en salida estándar, exponiendo potencialmente credenciales en logs.",
              remediation:
                "Nunca imprimas secretos en consola; pásalos solo por variables de entorno a comandos confiables.",
            }),
          );
        }

        if (hasRemotePipeExecution(kv.value)) {
          findings.push(
            createFinding({
              ruleId: "GHA-006",
              severity: "high",
              title: "Ejecución remota sin verificación (curl/wget | sh)",
              line: lineNumber,
              snippet: rawLine,
              owaspCicd: "CICD-SEC-3",
              cwe: "CWE-829",
              message:
                "Ejecutar scripts descargados directamente desde internet (`curl | sh` / `wget | bash`) compromete la integridad del pipeline.",
              remediation:
                "Descarga artefactos versionados, verifica su hash SHA-256 o usa acciones fijadas por commit SHA.",
            }),
          );
        }
      }
    }
  }

  // Emit GHA-001 if pull_request_target was found
  if (pullRequestTargetLine !== null) {
    findings.push(
      createFinding({
        ruleId: "GHA-001",
        severity: "critical",
        title: hasPrHeadCheckout
          ? "Uso crítico de pull_request_target con checkout de código del PR"
          : "Uso riesgoso del disparador pull_request_target",
        line: pullRequestTargetLine,
        snippet: pullRequestTargetSnippet,
        owaspCicd: "CICD-SEC-4",
        cwe: "CWE-829",
        message: hasPrHeadCheckout
          ? "El workflow usa `pull_request_target` (que corre con secretos y permisos de escritura de la rama base) y además hace checkout del código no confiable del PR, habilitando Poisoned Pipeline Execution (PPE)."
          : "`pull_request_target` se ejecuta en el contexto privilegiado de la rama base con acceso a secretos; cualquier ejecución de código del PR compromete el repositorio.",
        remediation:
          "Reemplaza `pull_request_target` por `pull_request` para compilar/probar código de PRs, o separa la publicación privilegiada en un workflow `workflow_run` sin ejecutar código no confiable.",
      }),
    );
  }

  // Emit GHA-002 if top-level permissions are missing
  if (!hasTopLevelPermissions) {
    findings.push(
      createFinding({
        ruleId: "GHA-002",
        severity: "high",
        title: "Bloque top-level permissions faltante en el workflow",
        line: firstContentLine,
        snippet: firstContentSnippet,
        owaspCicd: "CICD-SEC-2",
        cwe: "CWE-250",
        message:
          "No se definió un bloque `permissions:` a nivel superior; el `GITHUB_TOKEN` heredará permisos amplios predeterminados de la organización/repositorio.",
        remediation:
          "Declara explícitamente `permissions: { contents: read }` en la raíz del workflow y otorga permisos adicionales solo a nivel de job si son indispensables.",
      }),
    );
  }

  // Emit GHA-007 for jobs without timeout-minutes
  for (const job of jobs) {
    if (!job.hasTimeoutMinutes) {
      findings.push(
        createFinding({
          ruleId: "GHA-007",
          severity: "medium",
          title: `Ausencia de timeout-minutes en el job '${job.name}'`,
          line: job.line,
          snippet: job.snippet,
          owaspCicd: "CICD-SEC-7",
          cwe: "CWE-400",
          message: `El job \`${job.name}\` no define \`timeout-minutes\`, heredando el máximo de 360 minutos de GitHub Actions ante bloqueos o abuso de cómputo.`,
          remediation:
            "Agrega `timeout-minutes: 15` (o el tiempo máximo esperado del job) para acotar consumo y evitar runners colgados.",
        }),
      );
    }
  }

  return findings;
}
