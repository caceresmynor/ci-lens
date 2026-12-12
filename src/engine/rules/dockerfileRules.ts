import type { Finding } from "../../shared/pipelineTypes";
import {
  createFinding,
  findWordIndex,
  hasHighConfidenceSecretLiteral,
  hasRemotePipeExecution,
  isDynamicSecretReference,
  isSensitiveKeyName,
  redactAssignmentSnippet,
} from "./ruleHelpers";

interface ParsedInstruction {
  readonly keyword: string;
  readonly args: string;
}

function parseDockerfileInstruction(trimmedLine: string): ParsedInstruction | null {
  let end = 0;
  while (end < trimmedLine.length) {
    const code = trimmedLine.charCodeAt(end);
    const isAlpha = (code >= 65 && code <= 90) || (code >= 97 && code <= 122);
    if (!isAlpha) {
      break;
    }
    end += 1;
  }
  if (end === 0 || end >= trimmedLine.length) {
    return null;
  }
  const sep = trimmedLine.charCodeAt(end);
  if (sep !== 32 && sep !== 9) {
    return null;
  }
  return {
    keyword: trimmedLine.slice(0, end).toUpperCase(),
    args: trimmedLine.slice(end).trim(),
  };
}

function parseFromImage(args: string): { image: string; stageAlias: string | null } {
  const tokens = args.split(/\s+/).filter((token) => token.length > 0);
  let idx = 0;
  while (idx < tokens.length && (tokens[idx]?.startsWith("--") ?? false)) {
    idx += 1;
  }
  const image = tokens[idx] ?? "";
  let stageAlias: string | null = null;
  if (
    idx + 2 < tokens.length &&
    (tokens[idx + 1]?.toUpperCase() ?? "") === "AS"
  ) {
    stageAlias = (tokens[idx + 2] ?? "").toLowerCase();
  }
  return { image, stageAlias };
}

function hasPinnedTagOrDigest(image: string): boolean {
  const lower = image.toLowerCase();
  if (lower.includes("@sha256:")) {
    return true;
  }
  const lastSlash = lower.lastIndexOf("/");
  const lastColon = lower.lastIndexOf(":");
  if (lastColon === -1 || lastColon < lastSlash) {
    return false;
  }
  const tag = lower.slice(lastColon + 1).trim();
  if (tag.length === 0 || tag === "latest") {
    return false;
  }
  return true;
}

function parseEnvOrArgEntries(
  args: string,
): readonly { readonly key: string; readonly value: string; readonly hasExplicitValue: boolean }[] {
  const entries: { key: string; value: string; hasExplicitValue: boolean }[] = [];
  if (args.includes("=")) {
    const parts = args.split(/\s+/).filter((p) => p.length > 0);
    for (const part of parts) {
      const eqIdx = part.indexOf("=");
      if (eqIdx > 0) {
        entries.push({
          key: part.slice(0, eqIdx),
          value: part.slice(eqIdx + 1),
          hasExplicitValue: true,
        });
      }
    }
    return entries;
  }

  const firstSpace = args.search(/\s/);
  if (firstSpace === -1) {
    if (args.length > 0) {
      entries.push({ key: args, value: "", hasExplicitValue: false });
    }
  } else {
    entries.push({
      key: args.slice(0, firstSpace),
      value: args.slice(firstSpace).trim(),
      hasExplicitValue: true,
    });
  }
  return entries;
}

function hasChmod777(line: string): boolean {
  const lower = line.toLowerCase();
  const chmodIdx = findWordIndex(lower, "chmod");
  if (chmodIdx === -1) {
    return false;
  }
  const tail = lower.slice(chmodIdx + 5);
  return (
    findWordIndex(tail, "777") !== -1 ||
    findWordIndex(tail, "0777") !== -1 ||
    tail.includes("a+rwx")
  );
}

function hasSudoUsage(line: string): boolean {
  const lower = line.toLowerCase();
  return findWordIndex(lower, "sudo") !== -1;
}

export function runDockerfileRules(
  normalizedContent: string,
): readonly Finding[] {
  const lines = normalizedContent.split("\n");
  const findings: Finding[] = [];

  const declaredStages = new Set<string>();

  // Track final stage state for DOC-002 (non-root USER) and DOC-007 (HEALTHCHECK)
  let lastFromLine = 1;
  let lastFromSnippet = "";
  let finalStageUser: {
    readonly value: string;
    readonly line: number;
    readonly snippet: string;
  } | null = null;
  let finalStageHasHealthcheck = false;
  let finalStageCmdOrEntrypointLine: number | null = null;
  let finalStageCmdOrEntrypointSnippet = "";

  let inRunContinuation = false;

  for (let i = 0; i < lines.length; i += 1) {
    const lineNumber = i + 1;
    const rawLine = lines[i] ?? "";
    const trimmed = rawLine.trim();

    if (trimmed.length === 0 || trimmed.startsWith("#")) {
      continue;
    }

    const continuesNextLine = trimmed.endsWith("\\");

    if (inRunContinuation) {
      if (hasRemotePipeExecution(trimmed) || hasSudoUsage(trimmed)) {
        findings.push(
          createFinding({
            ruleId: "DOC-005",
            severity: "high",
            title: hasSudoUsage(trimmed)
              ? "Uso o instalación de sudo dentro de RUN"
              : "Ejecución remota sin verificación (curl/wget | sh) en RUN",
            line: lineNumber,
            snippet: rawLine,
            owaspCicd: "CICD-SEC-3",
            cwe: "CWE-829",
            message: hasSudoUsage(trimmed)
              ? "Instalar o invocar `sudo` dentro de un contenedor amplía innecesariamente la superficie de escalada de privilegios."
              : "Ejecutar scripts descargados directamente (`curl | sh` / `wget | bash`) durante el build permite inyección maliciosa en la imagen.",
            remediation:
              "Evita `sudo` y la ejecución directa de scripts remotos; instala paquetes versionados con checksum verificado y cambia a un usuario sin privilegios mediante `USER`.",
          }),
        );
      }

      if (hasChmod777(trimmed)) {
        findings.push(
          createFinding({
            ruleId: "DOC-006",
            severity: "medium",
            title: "Permisos excesivos (chmod 777) en RUN",
            line: lineNumber,
            snippet: rawLine,
            owaspCicd: "CICD-SEC-7",
            cwe: "CWE-732",
            message:
              "`chmod 777` otorga lectura, escritura y ejecución a todos los usuarios del contenedor.",
            remediation:
              "Usa permisos mínimos específicos (`chmod 0755` para ejecutables o `0644` para archivos) y `chown` hacia el usuario no privilegiado.",
          }),
        );
      }

      inRunContinuation = continuesNextLine;
      continue;
    }

    const instruction = parseDockerfileInstruction(trimmed);
    if (instruction === null) {
      continue;
    }

    switch (instruction.keyword) {
      case "FROM": {
        const { image, stageAlias } = parseFromImage(instruction.args);
        const lowerImage = image.toLowerCase();

        // Reset final stage trackers on each new FROM
        lastFromLine = lineNumber;
        lastFromSnippet = rawLine;
        finalStageUser = null;
        finalStageHasHealthcheck = false;
        finalStageCmdOrEntrypointLine = null;
        finalStageCmdOrEntrypointSnippet = "";

        if (
          image.length > 0 &&
          lowerImage !== "scratch" &&
          !declaredStages.has(lowerImage) &&
          !hasPinnedTagOrDigest(image)
        ) {
          findings.push(
            createFinding({
              ruleId: "DOC-001",
              severity: "high",
              title: "Imagen base FROM con :latest o sin versión/digest fijado",
              line: lineNumber,
              snippet: rawLine,
              owaspCicd: "CICD-SEC-3",
              cwe: "CWE-1104",
              message: `La imagen base \`${image}\` usa una etiqueta flotante o carece de versión/digest, impidiendo builds reproducibles y facilitando vulnerabilidades inesperadas.`,
              remediation:
                "Fija una versión específica mínima y, idealmente, su digest inmutable (por ejemplo, `FROM node:22.14-alpine3.21@sha256:...`).",
            }),
          );
        }

        if (stageAlias !== null && stageAlias.length > 0) {
          declaredStages.add(stageAlias);
        }
        break;
      }

      case "USER": {
        const userSpec = instruction.args.split(/\s+/, 1)[0] ?? "";
        finalStageUser = {
          value: userSpec,
          line: lineNumber,
          snippet: rawLine,
        };
        break;
      }

      case "ENV":
      case "ARG": {
        const entries = parseEnvOrArgEntries(instruction.args);
        for (const entry of entries) {
          const sensitiveWithValue =
            isSensitiveKeyName(entry.key) &&
            entry.hasExplicitValue &&
            !isDynamicSecretReference(entry.value);
          const sensitiveArgDeclaration =
            instruction.keyword === "ARG" && isSensitiveKeyName(entry.key);
          const literalToken = hasHighConfidenceSecretLiteral(entry.value);

          if (sensitiveWithValue || sensitiveArgDeclaration || literalToken) {
            const sep: "=" | ":" = rawLine.includes("=") ? "=" : ":";
            const maskedSnippet =
              sep === "="
                ? redactAssignmentSnippet(rawLine, "=")
                : `${instruction.keyword} ${entry.key} [REDACTED]`;
            findings.push(
              createFinding({
                ruleId: "DOC-003",
                severity: "critical",
                title: `Secreto o credencial embebido en ${instruction.keyword}`,
                line: lineNumber,
                snippet: maskedSnippet,
                owaspCicd: "CICD-SEC-6",
                cwe: "CWE-798",
                message: `La variable sensible \`${entry.key}\` declarada en \`${instruction.keyword}\` queda expuesta en las capas o historial de la imagen Docker (\`docker history\`).`,
                remediation:
                  "Elimina secretos de `ENV`/`ARG`; utiliza `--mount=type=secret` en BuildKit durante la construcción e inyecta credenciales solo en tiempo de ejecución.",
              }),
            );
            break;
          }
        }
        break;
      }

      case "ADD": {
        const tokens = instruction.args
          .split(/\s+/)
          .filter((t) => t.length > 0 && !t.startsWith("--"));
        const remoteSource = tokens.find((token) => {
          const lower = token.toLowerCase();
          return (
            lower.startsWith("http://") ||
            lower.startsWith("https://") ||
            lower.startsWith("ftp://")
          );
        });
        if (remoteSource !== undefined) {
          findings.push(
            createFinding({
              ruleId: "DOC-004",
              severity: "high",
              title: "Uso de ADD con URL remota sin verificación de integridad",
              line: lineNumber,
              snippet: rawLine,
              owaspCicd: "CICD-SEC-3",
              cwe: "CWE-829",
              message:
                "`ADD` descarga archivos remotos sin validar checksum ni firma y puede descomprimir archivos automáticamente sobre la imagen.",
              remediation:
                "Usa `COPY` para archivos locales o descarga sobre HTTPS verificando el hash SHA-256 explícitamente en un paso `RUN`.",
            }),
          );
        }
        break;
      }

      case "RUN": {
        if (
          hasRemotePipeExecution(instruction.args) ||
          hasSudoUsage(instruction.args)
        ) {
          findings.push(
            createFinding({
              ruleId: "DOC-005",
              severity: "high",
              title: hasSudoUsage(instruction.args)
                ? "Uso o instalación de sudo dentro de RUN"
                : "Ejecución remota sin verificación (curl/wget | sh) en RUN",
              line: lineNumber,
              snippet: rawLine,
              owaspCicd: "CICD-SEC-3",
              cwe: "CWE-829",
              message: hasSudoUsage(instruction.args)
                ? "Instalar o invocar `sudo` dentro de un contenedor incrementa el riesgo de escalada de privilegios."
                : "Ejecutar scripts remotos directamente (`curl | sh` / `wget | bash`) compromete la cadena de suministro de la imagen.",
              remediation:
                "Elimina `sudo` y los pipes remotos; instala dependencias fijadas con verificación de integridad.",
            }),
          );
        }

        if (hasChmod777(instruction.args)) {
          findings.push(
            createFinding({
              ruleId: "DOC-006",
              severity: "medium",
              title: "Permisos excesivos (chmod 777) en RUN",
              line: lineNumber,
              snippet: rawLine,
              owaspCicd: "CICD-SEC-7",
              cwe: "CWE-732",
              message:
                "`chmod 777` concede escritura y ejecución global a cualquier proceso o usuario dentro del contenedor.",
              remediation:
                "Aplica permisos restrictivos (`0755`/`0644`) y propiedad específica para el usuario de ejecución.",
            }),
          );
        }

        inRunContinuation = continuesNextLine;
        break;
      }

      case "EXPOSE": {
        const ports = instruction.args.split(/\s+/).filter((p) => p.length > 0);
        const sensitivePort = ports.find((port) => {
          const basePort = port.split("/", 1)[0] ?? "";
          return basePort === "22" || basePort === "23";
        });
        if (sensitivePort !== undefined) {
          findings.push(
            createFinding({
              ruleId: "DOC-006",
              severity: "medium",
              title: `Exposición de puerto administrativo sensible (EXPOSE ${sensitivePort})`,
              line: lineNumber,
              snippet: rawLine,
              owaspCicd: "CICD-SEC-7",
              cwe: "CWE-732",
              message: `Exponer el puerto \`${sensitivePort}\` (SSH/Telnet) en un contenedor contradice la inmutabilidad y amplía la superficie de ataque.`,
              remediation:
                "Elimina `EXPOSE 22` y el demonio SSH del contenedor; utiliza `docker exec` o mecanismos controlados del orquestador para depuración.",
            }),
          );
        }
        break;
      }

      case "HEALTHCHECK": {
        const upperArgs = instruction.args.toUpperCase();
        if (!upperArgs.startsWith("NONE")) {
          finalStageHasHealthcheck = true;
        }
        break;
      }

      case "CMD":
      case "ENTRYPOINT": {
        finalStageCmdOrEntrypointLine = lineNumber;
        finalStageCmdOrEntrypointSnippet = rawLine;
        break;
      }

      default:
        break;
    }
  }

  // DOC-002: Final stage running as root
  if (finalStageUser === null) {
    findings.push(
      createFinding({
        ruleId: "DOC-002",
        severity: "high",
        title: "Contenedor ejecutándose como root (sin instrucción USER no privilegiada)",
        line: lastFromLine,
        snippet: lastFromSnippet,
        owaspCicd: "CICD-SEC-7",
        cwe: "CWE-250",
        message:
          "La etapa final del Dockerfile no declara un usuario `USER` sin privilegios, por lo que el proceso correrá como `root` (UID 0).",
        remediation:
          "Crea un usuario de sistema sin privilegios o usa uno existente (por ejemplo, `USER node` o `USER 10001:10001`) antes de `CMD`/`ENTRYPOINT`.",
      }),
    );
  } else {
    const normalizedUser = finalStageUser.value.toLowerCase();
    const primaryUser = normalizedUser.split(":", 1)[0] ?? "";
    if (primaryUser === "root" || primaryUser === "0") {
      findings.push(
        createFinding({
          ruleId: "DOC-002",
          severity: "high",
          title: "Instrucción USER explícita como root (UID 0)",
          line: finalStageUser.line,
          snippet: finalStageUser.snippet,
          owaspCicd: "CICD-SEC-7",
          cwe: "CWE-250",
          message:
            "El Dockerfile configura explícitamente `USER root` / `USER 0` en la etapa final, elevando el impacto de cualquier vulnerabilidad en el contenedor.",
          remediation:
            "Cambia a un usuario sin privilegios (`USER nonroot` o `USER 10001:10001`) en la etapa final.",
        }),
      );
    }
  }

  // DOC-007: Missing HEALTHCHECK
  if (!finalStageHasHealthcheck) {
    findings.push(
      createFinding({
        ruleId: "DOC-007",
        severity: "low",
        title: "Ausencia de instrucción HEALTHCHECK en la etapa final",
        line: finalStageCmdOrEntrypointLine ?? lastFromLine,
        snippet:
          finalStageCmdOrEntrypointSnippet.length > 0
            ? finalStageCmdOrEntrypointSnippet
            : lastFromSnippet,
        owaspCicd: "CICD-SEC-7",
        cwe: "CWE-693",
        message:
          "Sin `HEALTHCHECK`, el runtime de contenedores no puede detectar de forma nativa si el servicio está degradado o bloqueado.",
        remediation:
          "Añade una instrucción `HEALTHCHECK --interval=30s --timeout=3s CMD ...` verificando un endpoint local de salud.",
      }),
    );
  }

  return findings;
}
