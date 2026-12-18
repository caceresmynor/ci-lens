import { PATCH_COPY } from "../i18n";
import {
  KNOWN_RULE_IDS,
  type Finding,
  type KnownRuleId,
  type Locale,
} from "../shared/pipelineTypes";

export const ALL_RULE_IDS = KNOWN_RULE_IDS;
export type { KnownRuleId };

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

function suggestPinnedGhaUses(snippet: string, locale: Locale): string {
  const ph = PATCH_COPY[locale].placeholders;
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
    const baseImage =
      rawRef.split("@", 1)[0]?.split(":", 2).join(":") ?? rawRef;
    return `${prefix} ${baseImage}@sha256:${ph.dockerDigest64}`;
  }

  const repoOnly = rawRef.split("@", 1)[0]?.trim() ?? "";
  const knownPin = PINNED_ACTION_EXAMPLES[repoOnly];
  if (knownPin !== undefined) {
    return `${prefix} ${knownPin}`;
  }
  if (repoOnly.length > 0) {
    return `${prefix} ${repoOnly}@${ph.fullCommitSha40} # ${ph.pinnedVersionComment}`;
  }
  return `${prefix} owner/action@${ph.fullCommitSha40} # ${ph.pinnedVersionComment}`;
}

function suggestPinnedDockerfileFrom(snippet: string, locale: Locale): string {
  const ph = PATCH_COPY[locale].placeholders;
  const tokens = snippet.trim().split(/\s+/);
  const imageToken = tokens.find(
    (token, idx) => idx > 0 && !token.startsWith("--"),
  );
  if (imageToken === undefined || imageToken.length === 0) {
    return `FROM node:22.14-alpine3.21@sha256:${ph.immutableDigest}`;
  }
  const baseName = imageToken.split("@", 1)[0]?.split(":", 1)[0] ?? imageToken;
  const lower = baseName.toLowerCase();
  if (lower === "node") {
    return `FROM node:22.14-alpine3.21@sha256:${ph.immutableDigest}`;
  }
  if (lower === "python") {
    return `FROM python:3.12.9-slim@sha256:${ph.immutableDigest}`;
  }
  if (lower === "alpine") {
    return `FROM alpine:3.21.3@sha256:${ph.immutableDigest}`;
  }
  return `FROM ${baseName}:${ph.fixedVersion}@sha256:${ph.immutableDigest}`;
}

export function getSuggestedPatch(
  finding: Finding,
  locale: Locale = "es",
): SuggestedPatch {
  const copy = PATCH_COPY[locale];
  const ph = copy.placeholders;
  const sum = copy.summaries;
  const realLine = sanitizePatchSnippet(finding.snippet, "");

  switch (finding.ruleId) {
    case "GHA-001":
      return makePatch(finding, sum["GHA-001"], [
        {
          kind: "remove",
          text: realLine || "pull_request_target:",
        },
        { kind: "add", text: "pull_request:" },
        { kind: "add", text: "  branches: [main]" },
      ]);

    case "GHA-002":
      if (realLine.toLowerCase().includes("write-all")) {
        return makePatch(finding, sum["GHA-002"].writeAll, [
          { kind: "remove", text: realLine },
          { kind: "add", text: "permissions:" },
          { kind: "add", text: "  contents: read" },
        ]);
      }
      return makePatch(finding, sum["GHA-002"].missing, [
        { kind: "context", text: realLine || "on: [push, pull_request]" },
        { kind: "add", text: "permissions:" },
        { kind: "add", text: "  contents: read" },
      ]);

    case "GHA-003":
      return makePatch(finding, sum["GHA-003"], [
        { kind: "remove", text: realLine || "- uses: actions/checkout@v4" },
        { kind: "add", text: suggestPinnedGhaUses(realLine, locale) },
      ]);

    case "GHA-004":
      return makePatch(finding, sum["GHA-004"], [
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
      ]);

    case "GHA-005":
      if (realLine.toLowerCase().includes("secrets.")) {
        return makePatch(finding, sum["GHA-005"].echoSecret, [
          { kind: "remove", text: realLine },
          {
            kind: "add",
            text: ph.ghaSecretComment,
          },
          {
            kind: "add",
            text: ph.ghaSecretRunComment,
          },
        ]);
      }
      return makePatch(finding, sum["GHA-005"].hardcoded, [
        { kind: "remove", text: realLine || "DEPLOY_TOKEN: [REDACTED]" },
        { kind: "add", text: "DEPLOY_TOKEN: ${{ secrets.DEPLOY_TOKEN }}" },
      ]);

    case "GHA-006":
      return makePatch(finding, sum["GHA-006"], [
        {
          kind: "remove",
          text:
            realLine || "curl -fsSL https://example.invalid/install.sh | bash",
        },
        {
          kind: "add",
          text: "curl -fsSL https://downloads.example.org/tool-v1.2.3.tar.gz -o tool.tar.gz",
        },
        {
          kind: "add",
          text: `echo "${ph.expectedSha256}  tool.tar.gz" | sha256sum -c -`,
        },
      ]);

    case "GHA-007":
      return makePatch(finding, sum["GHA-007"], [
        { kind: "context", text: realLine || "build:" },
        { kind: "add", text: "  timeout-minutes: 15" },
      ]);

    case "GHA-008":
      return makePatch(finding, sum["GHA-008"], [
        { kind: "remove", text: realLine || "runs-on: ubuntu-latest" },
        { kind: "add", text: "runs-on: ubuntu-24.04" },
      ]);

    case "AZP-001":
      if (realLine.toLowerCase().includes("persistcredentials")) {
        return makePatch(finding, sum["AZP-001"].explicitTrue, [
          { kind: "remove", text: realLine },
          { kind: "add", text: "persistCredentials: false" },
        ]);
      }
      return makePatch(finding, sum["AZP-001"].missingFalse, [
        { kind: "context", text: realLine || "- checkout: self" },
        { kind: "add", text: "  persistCredentials: false" },
      ]);

    case "AZP-002":
      return makePatch(finding, sum["AZP-002"], [
        {
          kind: "remove",
          text: realLine || 'echo "$(Build.SourceVersionMessage)"',
        },
        { kind: "add", text: 'printf "%s\\n" "$COMMIT_MSG"' },
        { kind: "add", text: "env:" },
        { kind: "add", text: "  COMMIT_MSG: $(Build.SourceVersionMessage)" },
      ]);

    case "AZP-003":
      if (
        realLine.toLowerCase().includes("echo") ||
        realLine.toLowerCase().includes("write-")
      ) {
        return makePatch(finding, sum["AZP-003"].echoSecret, [
          { kind: "remove", text: realLine },
          {
            kind: "add",
            text: ph.azpSecretComment,
          },
        ]);
      }
      return makePatch(finding, sum["AZP-003"].plaintextVar, [
        { kind: "remove", text: realLine || "API_KEY: [REDACTED]" },
        { kind: "add", text: "- group: prod-secrets-keyvault" },
      ]);

    case "AZP-004":
      return makePatch(finding, sum["AZP-004"], [
        {
          kind: "remove",
          text:
            realLine || "curl -sSL https://example.invalid/script.sh | sh",
        },
        {
          kind: "add",
          text: 'docker run --rm -v "$(Build.SourcesDirectory):/src:ro" ghcr.io/org/tool:1.2.3',
        },
      ]);

    case "AZP-005":
      if (realLine.toLowerCase().includes("template:")) {
        return makePatch(finding, sum["AZP-005"].template, [
          { kind: "remove", text: realLine },
          { kind: "add", text: "- template: steps/scan.yml@securityTemplates" },
        ]);
      }
      return makePatch(finding, sum["AZP-005"].repoRef, [
        { kind: "remove", text: realLine || "ref: refs/heads/main" },
        { kind: "add", text: "ref: refs/tags/v1.4.0" },
      ]);

    case "AZP-006":
      if (realLine.toLowerCase().includes("continueonerror")) {
        return makePatch(finding, sum["AZP-006"].continueOnError, [
          { kind: "remove", text: realLine },
          { kind: "add", text: "continueOnError: false" },
        ]);
      }
      return makePatch(finding, sum["AZP-006"].missingTimeout, [
        { kind: "context", text: realLine || "- job: BuildJob" },
        { kind: "add", text: "  timeoutInMinutes: 15" },
      ]);

    case "AZP-007":
      if (realLine.toLowerCase().includes("vmimage")) {
        return makePatch(finding, sum["AZP-007"].vmImage, [
          { kind: "remove", text: realLine },
          { kind: "add", text: "vmImage: 'ubuntu-24.04'" },
        ]);
      }
      return makePatch(finding, sum["AZP-007"].missingPool, [
        { kind: "context", text: realLine || "trigger: [main]" },
        { kind: "add", text: "pool:" },
        { kind: "add", text: "  vmImage: 'ubuntu-24.04'" },
      ]);

    case "DOC-001":
      return makePatch(finding, sum["DOC-001"], [
        { kind: "remove", text: realLine || "FROM node:latest" },
        { kind: "add", text: suggestPinnedDockerfileFrom(realLine, locale) },
      ]);

    case "DOC-002":
      if (realLine.toUpperCase().startsWith("USER")) {
        return makePatch(finding, sum["DOC-002"].explicitRoot, [
          { kind: "remove", text: realLine },
          { kind: "add", text: "USER 10001:10001" },
        ]);
      }
      return makePatch(finding, sum["DOC-002"].missingUser, [
        { kind: "context", text: realLine || "FROM node:22.14-alpine3.21" },
        { kind: "add", text: "RUN adduser -D -u 10001 appuser" },
        { kind: "add", text: "USER 10001:10001" },
      ]);

    case "DOC-003":
      return makePatch(finding, sum["DOC-003"], [
        { kind: "remove", text: realLine || "ENV API_SECRET=[REDACTED]" },
        {
          kind: "add",
          text: ph.docSecretComment,
        },
        {
          kind: "add",
          text: "RUN --mount=type=secret,id=app_secret ./scripts/configure.sh",
        },
      ]);

    case "DOC-004":
      return makePatch(finding, sum["DOC-004"], [
        {
          kind: "remove",
          text: realLine || "ADD http://example.invalid/assets.tar.gz /tmp/",
        },
        {
          kind: "add",
          text: "RUN curl -fsSL https://downloads.example.org/assets.tar.gz -o /tmp/assets.tar.gz \\",
        },
        {
          kind: "add",
          text: ` && echo "${ph.expectedSha256}  /tmp/assets.tar.gz" | sha256sum -c -`,
        },
      ]);

    case "DOC-005":
      return makePatch(finding, sum["DOC-005"], [
        {
          kind: "remove",
          text: realLine || "RUN apt-get update && apt-get install -y sudo",
        },
        {
          kind: "add",
          text: "RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates \\",
        },
        { kind: "add", text: " && rm -rf /var/lib/apt/lists/*" },
      ]);

    case "DOC-006":
      if (realLine.toUpperCase().startsWith("EXPOSE")) {
        return makePatch(finding, sum["DOC-006"].expose, [
          { kind: "remove", text: realLine },
          { kind: "add", text: "EXPOSE 8080" },
        ]);
      }
      return makePatch(finding, sum["DOC-006"].chmod, [
        { kind: "remove", text: realLine || "RUN chmod 777 /app" },
        { kind: "add", text: "RUN chmod 0755 /app" },
      ]);

    case "DOC-007":
      return makePatch(finding, sum["DOC-007"], [
        {
          kind: "add",
          text: "HEALTHCHECK --interval=30s --timeout=3s --retries=3 \\",
        },
        {
          kind: "add",
          text: "  CMD wget -q --spider http://127.0.0.1:3000/health || exit 1",
        },
        { kind: "context", text: realLine || 'CMD ["node", "server.js"]' },
      ]);

    default:
      return makePatch(finding, finding.remediation, [
        { kind: "remove", text: realLine || ph.insecureConfigFallback },
        { kind: "add", text: `# ${finding.remediation}` },
      ]);
  }
}
