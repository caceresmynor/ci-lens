import { RULE_COPY } from "../../i18n";
import type { Finding, Locale } from "../../shared/pipelineTypes";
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

function parseDockerfileInstruction(
  trimmedLine: string,
): ParsedInstruction | null {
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

function parseFromImage(args: string): {
  image: string;
  stageAlias: string | null;
} {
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
): readonly {
  readonly key: string;
  readonly value: string;
  readonly hasExplicitValue: boolean;
}[] {
  const entries: { key: string; value: string; hasExplicitValue: boolean }[] =
    [];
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
  locale: Locale = "es",
): readonly Finding[] {
  const copy = RULE_COPY[locale];
  const lines = normalizedContent.split("\n");
  const findings: Finding[] = [];

  const declaredStages = new Set<string>();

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
        const text = hasSudoUsage(trimmed)
          ? copy["DOC-005"].sudoContinuation
          : copy["DOC-005"].pipeContinuation;
        findings.push(
          createFinding({
            ruleId: "DOC-005",
            severity: "high",
            line: lineNumber,
            snippet: rawLine,
            owaspCicd: "CICD-SEC-3",
            cwe: "CWE-829",
            ...text,
          }),
        );
      }

      if (hasChmod777(trimmed)) {
        findings.push(
          createFinding({
            ruleId: "DOC-006",
            severity: "medium",
            line: lineNumber,
            snippet: rawLine,
            owaspCicd: "CICD-SEC-7",
            cwe: "CWE-732",
            ...copy["DOC-006"].chmodContinuation,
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
              line: lineNumber,
              snippet: rawLine,
              owaspCicd: "CICD-SEC-3",
              cwe: "CWE-1104",
              ...copy["DOC-001"].unpinnedFrom(image),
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
                line: lineNumber,
                snippet: maskedSnippet,
                owaspCicd: "CICD-SEC-6",
                cwe: "CWE-798",
                ...copy["DOC-003"].secretInEnvOrArg(
                  instruction.keyword,
                  entry.key,
                ),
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
              line: lineNumber,
              snippet: rawLine,
              owaspCicd: "CICD-SEC-3",
              cwe: "CWE-829",
              ...copy["DOC-004"].remoteAdd,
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
          const text = hasSudoUsage(instruction.args)
            ? copy["DOC-005"].sudoInstruction
            : copy["DOC-005"].pipeInstruction;
          findings.push(
            createFinding({
              ruleId: "DOC-005",
              severity: "high",
              line: lineNumber,
              snippet: rawLine,
              owaspCicd: "CICD-SEC-3",
              cwe: "CWE-829",
              ...text,
            }),
          );
        }

        if (hasChmod777(instruction.args)) {
          findings.push(
            createFinding({
              ruleId: "DOC-006",
              severity: "medium",
              line: lineNumber,
              snippet: rawLine,
              owaspCicd: "CICD-SEC-7",
              cwe: "CWE-732",
              ...copy["DOC-006"].chmodInstruction,
            }),
          );
        }

        inRunContinuation = continuesNextLine;
        break;
      }

      case "EXPOSE": {
        const ports = instruction.args
          .split(/\s+/)
          .filter((p) => p.length > 0);
        const sensitivePort = ports.find((port) => {
          const basePort = port.split("/", 1)[0] ?? "";
          return basePort === "22" || basePort === "23";
        });
        if (sensitivePort !== undefined) {
          findings.push(
            createFinding({
              ruleId: "DOC-006",
              severity: "medium",
              line: lineNumber,
              snippet: rawLine,
              owaspCicd: "CICD-SEC-7",
              cwe: "CWE-732",
              ...copy["DOC-006"].sensitivePort(sensitivePort),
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

  if (finalStageUser === null) {
    findings.push(
      createFinding({
        ruleId: "DOC-002",
        severity: "high",
        line: lastFromLine,
        snippet: lastFromSnippet,
        owaspCicd: "CICD-SEC-7",
        cwe: "CWE-250",
        ...copy["DOC-002"].missingUser,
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
          line: finalStageUser.line,
          snippet: finalStageUser.snippet,
          owaspCicd: "CICD-SEC-7",
          cwe: "CWE-250",
          ...copy["DOC-002"].explicitRootUser,
        }),
      );
    }
  }

  if (!finalStageHasHealthcheck) {
    findings.push(
      createFinding({
        ruleId: "DOC-007",
        severity: "low",
        line: finalStageCmdOrEntrypointLine ?? lastFromLine,
        snippet:
          finalStageCmdOrEntrypointSnippet.length > 0
            ? finalStageCmdOrEntrypointSnippet
            : lastFromSnippet,
        owaspCicd: "CICD-SEC-7",
        cwe: "CWE-693",
        ...copy["DOC-007"].missingHealthcheck,
      }),
    );
  }

  return findings;
}
