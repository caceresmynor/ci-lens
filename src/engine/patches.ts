import type { Finding } from "../shared/pipelineTypes";

export const ALL_RULE_IDS = [
  "GHA-001",
  "GHA-002",
  "GHA-003",
  "GHA-004",
  "GHA-005",
  "GHA-006",
  "GHA-007",
  "GHA-008",
  "AZP-001",
  "AZP-002",
  "AZP-003",
  "AZP-004",
  "AZP-005",
  "AZP-006",
  "AZP-007",
  "DOC-001",
  "DOC-002",
  "DOC-003",
  "DOC-004",
  "DOC-005",
  "DOC-006",
  "DOC-007",
] as const;

export type KnownRuleId = (typeof ALL_RULE_IDS)[number];

export type PatchLineKind = "remove" | "add" | "context";

export interface PatchLine {
  readonly kind: PatchLineKind;
  readonly text: string;
}

export interface SuggestedPatch {
  readonly ruleId: string;
  readonly summary: string;
  readonly lines: readonly PatchLine[];
  readonly unifiedDiff: string;
}

const PINNED_ACTION_EXAMPLES: Readonly<Record<string, string>> = {
  "actions/checkout":
    "actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4",
  "actions/setup-node":
    "actions/setup-node@49933ea5288caeca8642d1e84afbd3f7d6820020 # v4",
  "actions/setup-python":
    "actions/setup-python@a26af69be951a213d495a4c3e4e4022e16d87065 # v5",
  "actions/setup-dotnet":
    "actions/setup-dotnet@67a3573c9a986a3f9c594539f4ab511d57bb3ece # v4",
  "actions/upload-artifact":
    "actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02 # v4",
};

function sanitizePatchSnippet(snippet: string, fallback: string): string {
  const cleaned = snippet.replace(/\r?\n/g, " ").trim();
  if (cleaned.length === 0) {
    return fallback;
  }
  return cleaned.length > 140 ? `${cleaned.slice(0, 139)}…` : cleaned;
}

function buildUnifiedDiff(
  lineNumber: number,
  lines: readonly PatchLine[],
): string {
  let removed = 0;
  let added = 0;
  for (const line of lines) {
    if (line.kind === "remove") {
      removed += 1;
    } else if (line.kind === "add") {
      added += 1;
    } else {
      removed += 1;
      added += 1;
    }
  }
  const safeLine = Math.max(1, lineNumber);
  const header = `@@ -${safeLine},${Math.max(1, removed)} +${safeLine},${Math.max(1, added)} @@`;
  const body = lines.map((line) => {
    if (line.kind === "remove") {
      return `- ${line.text}`;
    }
    if (line.kind === "add") {
      return `+ ${line.text}`;
    }
    return `  ${line.text}`;
  });
  return [header, ...body].join("\n");
}

function makePatch(
  finding: Finding,
  summary: string,
  lines: readonly PatchLine[],
): SuggestedPatch {
  return {
    ruleId: finding.ruleId,
    summary,
    lines,
    unifiedDiff: buildUnifiedDiff(finding.line, lines),
  };
}

function suggestPinnedGhaUses(snippet: string): string {
  const usesIdx = snippet.indexOf("uses:");
  if (usesIdx === -1) {
    return "- uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4";
  }
  const prefix = snippet.slice(0, usesIdx + 5).trim();
  const rawRef = snippet
    .slice(usesIdx + 5)
    .trim()
    .replace(/^['"]|['"]$/g, "");

  if (rawRef.startsWith("docker://")) {
    const baseImage = rawRef.split("@", 1)[0]?.split(":", 2).join(":") ?? rawRef;
    return `${prefix} ${baseImage}@sha256:<digest-sha256-de-64-caracteres>`;
  }

  const repoOnly = rawRef.split("@", 1)[0]?.trim() ?? "";
  const knownPin = PINNED_ACTION_EXAMPLES[repoOnly];
  if (knownPin !== undefined) {
    return `${prefix} ${knownPin}`;
  }
  if (repoOnly.length > 0) {
    return `${prefix} ${repoOnly}@<commit-sha-completo-40-hex> # versión fijada`;
  }
  return `${prefix} owner/action@<commit-sha-completo-40-hex> # versión fijada`;
}

function suggestPinnedDockerfileFrom(snippet: string): string {
  const tokens = snippet.trim().split(/\s+/);
  const imageToken = tokens.find(
    (token, idx) => idx > 0 && !token.startsWith("--"),
  );
  if (imageToken === undefined || imageToken.length === 0) {
    return "FROM node:22.14-alpine3.21@sha256:<digest-inmutable>";
  }
  const baseName = imageToken.split("@", 1)[0]?.split(":", 1)[0] ?? imageToken;
  const lower = baseName.toLowerCase();
  if (lower === "node") {
    return "FROM node:22.14-alpine3.21@sha256:<digest-inmutable>";
  }
  if (lower === "python") {
    return "FROM python:3.12.9-slim@sha256:<digest-inmutable>";
  }
  if (lower === "alpine") {
    return "FROM alpine:3.21.3@sha256:<digest-inmutable>";
  }
  return `FROM ${baseName}:<version-fija>@sha256:<digest-inmutable>`;
}

export function getSuggestedPatch(finding: Finding): SuggestedPatch {
  const realLine = sanitizePatchSnippet(finding.snippet, "");

  switch (finding.ruleId) {
    case "GHA-001":
      return makePatch(
        finding,
        "Sustituye `pull_request_target` por `pull_request` y evita hacer checkout de código no confiable en contexto privilegiado.",
        [
          {
            kind: "remove",
            text: realLine || "pull_request_target:",
          },
          { kind: "add", text: "pull_request:" },
          { kind: "add", text: "  branches: [main]" },
        ],
      );

    case "GHA-002":
      if (realLine.toLowerCase().includes("write-all")) {
        return makePatch(
          finding,
          "Reemplaza `permissions: write-all` por mínimo privilegio (`contents: read`).",
          [
            { kind: "remove", text: realLine },
            { kind: "add", text: "permissions:" },
            { kind: "add", text: "  contents: read" },
          ],
        );
      }
      return makePatch(
        finding,
        "Declara explícitamente `permissions: { contents: read }` en la raíz del workflow.",
        [
          { kind: "context", text: realLine || "on: [push, pull_request]" },
          { kind: "add", text: "permissions:" },
          { kind: "add", text: "  contents: read" },
        ],
      );

    case "GHA-003":
      return makePatch(
        finding,
        "Fija la acción externa a un commit SHA inmutable de 40 caracteres hexadecimales.",
        [
          { kind: "remove", text: realLine || "- uses: actions/checkout@v4" },
          { kind: "add", text: suggestPinnedGhaUses(realLine) },
        ],
      );

    case "GHA-004":
      return makePatch(
        finding,
        "Mueve la expresión no confiable a `env:` y cítala entre comillas dobles en el shell para neutralizar la inyección.",
        [
          {
            kind: "remove",
            text:
              realLine ||
              'echo "${{ github.event.pull_request.title }}"',
          },
          { kind: "add", text: "env:" },
          {
            kind: "add",
            text: "  UNTRUSTED_INPUT: ${{ github.event.pull_request.title }}",
          },
          { kind: "add", text: 'run: printf "%s\\n" "$UNTRUSTED_INPUT"' },
        ],
      );

    case "GHA-005":
      if (realLine.toLowerCase().includes("secrets.")) {
        return makePatch(
          finding,
          "Elimina la impresión de `${{ secrets.* }}` en stdout y pásalo únicamente por entorno al comando destino.",
          [
            { kind: "remove", text: realLine },
            {
              kind: "add",
              text: "# Usa el secreto vía env: sin imprimirlo en stdout",
            },
            {
              kind: "add",
              text: 'run: ./scripts/deploy.sh # consume "$DEPLOY_TOKEN" internamente',
            },
          ],
        );
      }
      return makePatch(
        finding,
        "Reemplaza la credencial literal por una referencia a GitHub Actions Secrets o federación OIDC.",
        [
          { kind: "remove", text: realLine || "DEPLOY_TOKEN: [REDACTED]" },
          { kind: "add", text: "DEPLOY_TOKEN: ${{ secrets.DEPLOY_TOKEN }}" },
        ],
      );

    case "GHA-006":
      return makePatch(
        finding,
        "Evita ejecutar scripts remotos directamente en un shell; descarga, verifica el hash SHA-256 y luego ejecuta.",
        [
          {
            kind: "remove",
            text: realLine || "curl -fsSL https://example.invalid/install.sh | bash",
          },
          {
            kind: "add",
            text: "curl -fsSL https://downloads.example.org/tool-v1.2.3.tar.gz -o tool.tar.gz",
          },
          {
            kind: "add",
            text: 'echo "<sha256-esperado>  tool.tar.gz" | sha256sum -c -',
          },
        ],
      );

    case "GHA-007":
      return makePatch(
        finding,
        "Añade un límite explícito `timeout-minutes` al job para prevenir bloqueos o abuso de cómputo.",
        [
          { kind: "context", text: realLine || "build:" },
          { kind: "add", text: "  timeout-minutes: 15" },
        ],
      );

    case "GHA-008":
      return makePatch(
        finding,
        "Fija una imagen de runner efímero y estable (`ubuntu-24.04`) en lugar de `self-hosted` o etiquetas flotantes.",
        [
          { kind: "remove", text: realLine || "runs-on: ubuntu-latest" },
          { kind: "add", text: "runs-on: ubuntu-24.04" },
        ],
      );

    case "AZP-001":
      if (realLine.toLowerCase().includes("persistcredentials")) {
        return makePatch(
          finding,
          "Deshabilita la persistencia del token OAuth en `.git/config` con `persistCredentials: false`.",
          [
            { kind: "remove", text: realLine },
            { kind: "add", text: "persistCredentials: false" },
          ],
        );
      }
      return makePatch(
        finding,
        "Agrega explícitamente `persistCredentials: false` debajo de `- checkout: self`.",
        [
          { kind: "context", text: realLine || "- checkout: self" },
          { kind: "add", text: "  persistCredentials: false" },
        ],
      );

    case "AZP-002":
      return makePatch(
        finding,
        "Mapea la variable de build/PR mediante `env:` y consúmela citada (`\"$VAR\"`) en el script.",
        [
          {
            kind: "remove",
            text: realLine || 'echo "$(Build.SourceVersionMessage)"',
          },
          { kind: "add", text: 'printf "%s\\n" "$COMMIT_MSG"' },
          { kind: "add", text: "env:" },
          { kind: "add", text: "  COMMIT_MSG: $(Build.SourceVersionMessage)" },
        ],
      );

    case "AZP-003":
      if (realLine.toLowerCase().includes("echo") || realLine.toLowerCase().includes("write-")) {
        return makePatch(
          finding,
          "Elimina la impresión de variables secretas en consola para evitar fugas en logs de Azure DevOps.",
          [
            { kind: "remove", text: realLine },
            {
              kind: "add",
              text: "# Secreto consumido internamente vía env: sin impresión en stdout",
            },
          ],
        );
      }
      return makePatch(
        finding,
        "Sustituye la credencial en texto plano por un Variable Group protegido o Azure Key Vault.",
        [
          { kind: "remove", text: realLine || "API_KEY: [REDACTED]" },
          { kind: "add", text: "- group: prod-secrets-keyvault" },
        ],
      );

    case "AZP-004":
      return makePatch(
        finding,
        "Reemplaza la descarga y ejecución remota (`curl | sh` / `iex`) por un contenedor o binario versionado con checksum verificado.",
        [
          {
            kind: "remove",
            text: realLine || "curl -sSL https://example.invalid/script.sh | sh",
          },
          {
            kind: "add",
            text: 'docker run --rm -v "$(Build.SourcesDirectory):/src:ro" ghcr.io/org/tool:1.2.3',
          },
        ],
      );

    case "AZP-005":
      if (realLine.toLowerCase().includes("template:")) {
        return makePatch(
          finding,
          "Referencia el template desde un repositorio fijado por tag inmutable o commit SHA en `resources.repositories`.",
          [
            { kind: "remove", text: realLine },
            { kind: "add", text: "- template: steps/scan.yml@securityTemplates" },
          ],
        );
      }
      return makePatch(
        finding,
        "Fija la referencia del repositorio de recursos a un tag inmutable en lugar de una rama mutable.",
        [
          { kind: "remove", text: realLine || "ref: refs/heads/main" },
          { kind: "add", text: "ref: refs/tags/v1.4.0" },
        ],
      );

    case "AZP-006":
      if (realLine.toLowerCase().includes("continueonerror")) {
        return makePatch(
          finding,
          "Impide que el pipeline ignore fallos en controles de seguridad estableciendo `continueOnError: false`.",
          [
            { kind: "remove", text: realLine },
            { kind: "add", text: "continueOnError: false" },
          ],
        );
      }
      return makePatch(
        finding,
        "Define un límite explícito `timeoutInMinutes` en el job para acotar el tiempo de ejecución.",
        [
          { kind: "context", text: realLine || "- job: BuildJob" },
          { kind: "add", text: "  timeoutInMinutes: 15" },
        ],
      );

    case "AZP-007":
      if (realLine.toLowerCase().includes("vmimage")) {
        return makePatch(
          finding,
          "Fija una imagen estable y soportada (`ubuntu-24.04`) en `pool.vmImage`.",
          [
            { kind: "remove", text: realLine },
            { kind: "add", text: "vmImage: 'ubuntu-24.04'" },
          ],
        );
      }
      return makePatch(
        finding,
        "Declara explícitamente un bloque `pool:` con una imagen estable.",
        [
          { kind: "context", text: realLine || "trigger: [main]" },
          { kind: "add", text: "pool:" },
          { kind: "add", text: "  vmImage: 'ubuntu-24.04'" },
        ],
      );

    case "DOC-001":
      return makePatch(
        finding,
        "Fija una versión explícita y digest `@sha256:` inmutable en la instrucción `FROM`.",
        [
          { kind: "remove", text: realLine || "FROM node:latest" },
          { kind: "add", text: suggestPinnedDockerfileFrom(realLine) },
        ],
      );

    case "DOC-002":
      if (realLine.toUpperCase().startsWith("USER")) {
        return makePatch(
          finding,
          "Cambia `USER root` por un usuario sin privilegios en la etapa final.",
          [
            { kind: "remove", text: realLine },
            { kind: "add", text: "USER 10001:10001" },
          ],
        );
      }
      return makePatch(
        finding,
        "Añade un usuario no privilegiado antes de `CMD`/`ENTRYPOINT` para evitar ejecución como `root`.",
        [
          { kind: "context", text: realLine || "FROM node:22.14-alpine3.21" },
          { kind: "add", text: "RUN adduser -D -u 10001 appuser" },
          { kind: "add", text: "USER 10001:10001" },
        ],
      );

    case "DOC-003":
      return makePatch(
        finding,
        "Elimina credenciales de `ENV`/`ARG` e inyéctalas en build con `--mount=type=secret` o solo en tiempo de ejecución.",
        [
          { kind: "remove", text: realLine || "ENV API_SECRET=[REDACTED]" },
          {
            kind: "add",
            text: "# Inyecta el secreto solo en runtime o vía BuildKit:",
          },
          {
            kind: "add",
            text: "RUN --mount=type=secret,id=app_secret ./scripts/configure.sh",
          },
        ],
      );

    case "DOC-004":
      return makePatch(
        finding,
        "Sustituye `ADD` remoto por `COPY` local o descarga HTTPS con verificación explícita de hash SHA-256.",
        [
          {
            kind: "remove",
            text: realLine || "ADD http://example.invalid/assets.tar.gz /tmp/",
          },
          {
            kind: "add",
            text: 'RUN curl -fsSL https://downloads.example.org/assets.tar.gz -o /tmp/assets.tar.gz \\',
          },
          {
            kind: "add",
            text: ' && echo "<sha256-esperado>  /tmp/assets.tar.gz" | sha256sum -c -',
          },
        ],
      );

    case "DOC-005":
      return makePatch(
        finding,
        "Elimina `sudo` y pipes remotos (`curl | sh`); instala únicamente paquetes necesarios y limpia la caché en la misma capa.",
        [
          {
            kind: "remove",
            text: realLine || "RUN apt-get update && apt-get install -y sudo",
          },
          {
            kind: "add",
            text: "RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates \\",
          },
          { kind: "add", text: " && rm -rf /var/lib/apt/lists/*" },
        ],
      );

    case "DOC-006":
      if (realLine.toUpperCase().startsWith("EXPOSE")) {
        return makePatch(
          finding,
          "Elimina la exposición de puertos administrativos (`22`/`23`) y expón solo el puerto de aplicación.",
          [
            { kind: "remove", text: realLine },
            { kind: "add", text: "EXPOSE 8080" },
          ],
        );
      }
      return makePatch(
        finding,
        "Sustituye `chmod 777` por permisos mínimos restrictivos (`0755` / `0644`).",
        [
          { kind: "remove", text: realLine || "RUN chmod 777 /app" },
          { kind: "add", text: "RUN chmod 0755 /app" },
        ],
      );

    case "DOC-007":
      return makePatch(
        finding,
        "Añade una instrucción `HEALTHCHECK` en la etapa final para monitorear la salud del proceso.",
        [
          {
            kind: "add",
            text: "HEALTHCHECK --interval=30s --timeout=3s --retries=3 \\",
          },
          {
            kind: "add",
            text: "  CMD wget -q --spider http://127.0.0.1:3000/health || exit 1",
          },
          { kind: "context", text: realLine || 'CMD ["node", "server.js"]' },
        ],
      );

    default:
      return makePatch(
        finding,
        finding.remediation,
        [
          { kind: "remove", text: realLine || "# Configuración insegura" },
          { kind: "add", text: `# ${finding.remediation}` },
        ],
      );
  }
}
