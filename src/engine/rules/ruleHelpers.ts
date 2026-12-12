import type {
  Finding,
  FindingSeverity,
  OwaspCicdRisk,
} from "../../shared/pipelineTypes";

const MAX_SNIPPET_LENGTH = 480;

const SENSITIVE_KEY_TOKENS: readonly string[] = [
  "PASSWORD",
  "PASSWD",
  "SECRET",
  "API_KEY",
  "APIKEY",
  "AUTH_TOKEN",
  "ACCESS_TOKEN",
  "DEPLOY_TOKEN",
  "PRIVATE_KEY",
  "CLIENT_SECRET",
  "ACCESS_KEY",
  "DB_PASS",
  "TOKEN",
  "PAT",
];

const HIGH_CONFIDENCE_SECRET_PREFIXES: readonly string[] = [
  "ghp_",
  "gho_",
  "ghu_",
  "ghs_",
  "github_pat_",
  "akia",
  "glpat-",
  "xoxb-",
  "xoxp-",
  "sk_live_",
  "-----begin ",
];

const SHELL_PIPE_TARGETS: readonly string[] = [
  "sh",
  "bash",
  "dash",
  "zsh",
  "/bin/sh",
  "/bin/bash",
  "/usr/bin/bash",
  "pwsh",
];

export interface CreateFindingInput {
  readonly ruleId: string;
  readonly severity: FindingSeverity;
  readonly title: string;
  readonly line: number;
  readonly snippet: string;
  readonly owaspCicd: OwaspCicdRisk;
  readonly cwe: string;
  readonly message: string;
  readonly remediation: string;
  readonly occurrenceIndex?: number;
}

export function createFinding(input: CreateFindingInput): Finding {
  const suffix =
    input.occurrenceIndex !== undefined && input.occurrenceIndex > 0
      ? `-${input.occurrenceIndex}`
      : "";
  return {
    id: `${input.ruleId}-L${input.line}${suffix}`,
    ruleId: input.ruleId,
    severity: input.severity,
    title: input.title,
    line: input.line,
    snippet: extractSnippet(input.snippet),
    owaspCicd: input.owaspCicd,
    cwe: input.cwe,
    message: input.message,
    remediation: input.remediation,
  };
}

export function extractSnippet(rawLine: string): string {
  const trimmed = rawLine.trim();
  if (trimmed.length <= MAX_SNIPPET_LENGTH) {
    return trimmed;
  }
  return `${trimmed.slice(0, MAX_SNIPPET_LENGTH - 1)}…`;
}

export function getIndentation(line: string): number {
  let indent = 0;
  for (let i = 0; i < line.length; i += 1) {
    const code = line.charCodeAt(i);
    if (code === 32) {
      indent += 1;
    } else if (code === 9) {
      indent += 2;
    } else {
      break;
    }
  }
  return indent;
}

export function stripInlineComment(line: string): string {
  let inSingle = false;
  let inDouble = false;

  for (let i = 0; i < line.length; i += 1) {
    const ch = line.charAt(i);
    if (ch === "'" && !inDouble) {
      inSingle = !inSingle;
    } else if (ch === '"' && !inSingle) {
      inDouble = !inDouble;
    } else if (ch === "#" && !inSingle && !inDouble) {
      if (i === 0 || line.charCodeAt(i - 1) === 32 || line.charCodeAt(i - 1) === 9) {
        return line.slice(0, i).trimEnd();
      }
    }
  }
  return line;
}

export function unquote(value: string): string {
  const trimmed = value.trim();
  if (
    trimmed.length >= 2 &&
    ((trimmed.startsWith('"') && trimmed.endsWith('"')) ||
      (trimmed.startsWith("'") && trimmed.endsWith("'")))
  ) {
    return trimmed.slice(1, -1);
  }
  return trimmed;
}

export function isHexSha40(value: string): boolean {
  if (value.length !== 40) {
    return false;
  }
  for (let i = 0; i < 40; i += 1) {
    const code = value.charCodeAt(i);
    const isDigit = code >= 48 && code <= 57;
    const isLowerHex = code >= 97 && code <= 102;
    const isUpperHex = code >= 65 && code <= 70;
    if (!isDigit && !isLowerHex && !isUpperHex) {
      return false;
    }
  }
  return true;
}

export function isHexSha64(value: string): boolean {
  if (value.length !== 64) {
    return false;
  }
  for (let i = 0; i < 64; i += 1) {
    const code = value.charCodeAt(i);
    const isDigit = code >= 48 && code <= 57;
    const isLowerHex = code >= 97 && code <= 102;
    const isUpperHex = code >= 65 && code <= 70;
    if (!isDigit && !isLowerHex && !isUpperHex) {
      return false;
    }
  }
  return true;
}

export function isSensitiveKeyName(keyName: string): boolean {
  const upper = keyName.trim().toUpperCase();
  if (upper.length === 0) {
    return false;
  }
  if (upper === "PAT") {
    return true;
  }
  for (const token of SENSITIVE_KEY_TOKENS) {
    if (token === "PAT") {
      if (upper.endsWith("_PAT") || upper.startsWith("PAT_")) {
        return true;
      }
      continue;
    }
    if (upper.includes(token)) {
      return true;
    }
  }
  return false;
}

export function isDynamicSecretReference(rawValue: string): boolean {
  const value = unquote(rawValue).trim();
  if (value.length === 0) {
    return true;
  }
  if (
    value.startsWith("${{") ||
    value.startsWith("$(") ||
    value.startsWith("${") ||
    value.startsWith("$")
  ) {
    return true;
  }
  const lower = value.toLowerCase();
  if (
    lower === "true" ||
    lower === "false" ||
    lower === "null" ||
    lower === "none"
  ) {
    return true;
  }
  return false;
}

export function hasHighConfidenceSecretLiteral(text: string): boolean {
  const lower = text.toLowerCase();
  for (const prefix of HIGH_CONFIDENCE_SECRET_PREFIXES) {
    if (lower.includes(prefix)) {
      return true;
    }
  }
  return false;
}

export function redactAssignmentSnippet(
  rawLine: string,
  separator: ":" | "=",
): string {
  const idx = rawLine.indexOf(separator);
  if (idx === -1) {
    return "[REDACTED]";
  }
  const left = rawLine.slice(0, idx + 1).trim();
  return `${left} [REDACTED]`;
}

/**
 * Linear-time detection of remote script pipe execution such as
 * `curl ... | sh`, `curl ... | bash`, `wget ... | sh`, `wget ... | bash`.
 */
export function hasRemotePipeExecution(line: string): boolean {
  const lower = line.toLowerCase();
  const curlIdx = findWordIndex(lower, "curl");
  const wgetIdx = findWordIndex(lower, "wget");
  const downloaderIdx =
    curlIdx !== -1 && wgetIdx !== -1
      ? Math.min(curlIdx, wgetIdx)
      : curlIdx !== -1
        ? curlIdx
        : wgetIdx;

  if (downloaderIdx === -1) {
    return false;
  }

  let pipeIdx = lower.indexOf("|", downloaderIdx);
  while (pipeIdx !== -1) {
    // Skip logical OR `||`
    if (lower.charAt(pipeIdx + 1) === "|") {
      pipeIdx = lower.indexOf("|", pipeIdx + 2);
      continue;
    }
    const afterPipe = lower.slice(pipeIdx + 1).trimStart();
    const firstToken = afterPipe.split(/[\s;|&]/, 1)[0] ?? "";
    const secondToken =
      firstToken === "sudo" || firstToken === "env"
        ? (afterPipe.slice(firstToken.length).trimStart().split(/[\s;|&]/, 1)[0] ?? "")
        : "";

    if (
      SHELL_PIPE_TARGETS.includes(firstToken) ||
      SHELL_PIPE_TARGETS.includes(secondToken)
    ) {
      return true;
    }
    pipeIdx = lower.indexOf("|", pipeIdx + 1);
  }

  return false;
}

export function findWordIndex(haystack: string, word: string): number {
  let start = 0;
  while (start <= haystack.length - word.length) {
    const idx = haystack.indexOf(word, start);
    if (idx === -1) {
      return -1;
    }
    const beforeOk =
      idx === 0 || !isIdentifierChar(haystack.charCodeAt(idx - 1));
    const afterPos = idx + word.length;
    const afterOk =
      afterPos >= haystack.length ||
      !isIdentifierChar(haystack.charCodeAt(afterPos));
    if (beforeOk && afterOk) {
      return idx;
    }
    start = idx + 1;
  }
  return -1;
}

function isIdentifierChar(code: number): boolean {
  return (
    (code >= 48 && code <= 57) ||
    (code >= 65 && code <= 90) ||
    (code >= 97 && code <= 122) ||
    code === 95 ||
    code === 45
  );
}

export function isYamlBlockScalar(valueAfterColon: string): boolean {
  const trimmed = valueAfterColon.trim();
  return (
    trimmed === "|" ||
    trimmed === "|-" ||
    trimmed === "|+" ||
    trimmed === ">" ||
    trimmed === ">-" ||
    trimmed === ">+"
  );
}
