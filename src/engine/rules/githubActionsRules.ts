import { RULE_COPY } from "../../i18n";
import type { Finding, Locale } from "../../shared/pipelineTypes";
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
      closeIdx === -1
        ? line.slice(openIdx + 3)
        : line.slice(openIdx + 3, closeIdx)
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

function parseKeyValue(
  trimmedLine: string,
): { key: string; value: string } | null {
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
  locale: Locale = "es",
): readonly Finding[] {
  const copy = RULE_COPY[locale];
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

    if (inRunBlock && indent <= runBlockBaseIndent) {
      inRunBlock = false;
      runBlockBaseIndent = -1;
    }

    if (inEnvBlock && indent <= envBlockBaseIndent) {
      inEnvBlock = false;
      envBlockBaseIndent = -1;
    }

    if (inRunBlock) {
      const untrustedExpr = findUntrustedExpression(rawLine);
      if (untrustedExpr !== null) {
        const text = copy["GHA-004"].blockRun(untrustedExpr);
        findings.push(
          createFinding({
            ruleId: "GHA-004",
            severity: "critical",
            line: lineNumber,
            snippet: rawLine,
            owaspCicd: "CICD-SEC-4",
            cwe: "CWE-78",
            ...text,
          }),
        );
      }

      if (isEchoingGitHubSecret(rawLine)) {
        findings.push(
          createFinding({
            ruleId: "GHA-005",
            severity: "critical",
            line: lineNumber,
            snippet: rawLine,
            owaspCicd: "CICD-SEC-6",
            cwe: "CWE-798",
            ...copy["GHA-005"].echoSecretBlock,
          }),
        );
      }

      if (hasRemotePipeExecution(cleaned)) {
        findings.push(
          createFinding({
            ruleId: "GHA-006",
            severity: "high",
            line: lineNumber,
            snippet: rawLine,
            owaspCicd: "CICD-SEC-3",
            cwe: "CWE-829",
            ...copy["GHA-006"].blockPipe,
          }),
        );
      }

      continue;
    }

    if (indent === 0) {
      inOnBlock = false;
      inJobsBlock = false;
      currentJob = null;
      jobNameIndent = null;
    }

    const kv = parseKeyValue(trimmed);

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

    if (kv?.key === "permissions") {
      if (indent === 0) {
        hasTopLevelPermissions = true;
      }
      if (unquote(kv.value).toLowerCase() === "write-all") {
        findings.push(
          createFinding({
            ruleId: "GHA-002",
            severity: "high",
            line: lineNumber,
            snippet: rawLine,
            owaspCicd: "CICD-SEC-2",
            cwe: "CWE-250",
            ...copy["GHA-002"].writeAll,
          }),
        );
      }
      continue;
    }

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

    if (
      kv?.key === "ref" &&
      (kv.value.includes("github.event.pull_request.head.sha") ||
        kv.value.includes("github.event.pull_request.head.ref") ||
        kv.value.includes("github.head_ref"))
    ) {
      hasPrHeadCheckout = true;
    }

    if (kv?.key === "uses" && kv.value.length > 0) {
      const actionRef = unquote(kv.value);
      const isLocal =
        actionRef.startsWith("./") || actionRef.startsWith("../");
      if (!isLocal) {
        if (actionRef.startsWith("docker://")) {
          const shaIdx = actionRef.indexOf("@sha256:");
          const digest = shaIdx !== -1 ? actionRef.slice(shaIdx + 8) : "";
          if (shaIdx === -1 || !isHexSha64(digest)) {
            findings.push(
              createFinding({
                ruleId: "GHA-003",
                severity: "high",
                line: lineNumber,
                snippet: rawLine,
                owaspCicd: "CICD-SEC-3",
                cwe: "CWE-829",
                ...copy["GHA-003"].dockerDigest(actionRef),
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
                line: lineNumber,
                snippet: rawLine,
                owaspCicd: "CICD-SEC-3",
                cwe: "CWE-829",
                ...copy["GHA-003"].commitSha(actionRef, refPart),
              }),
            );
          }
        }
      }
      continue;
    }

    if (kv?.key === "runs-on" && kv.value.length > 0) {
      const lowerVal = kv.value.toLowerCase();
      if (lowerVal.includes("self-hosted")) {
        findings.push(
          createFinding({
            ruleId: "GHA-008",
            severity: "medium",
            line: lineNumber,
            snippet: rawLine,
            owaspCicd: "CICD-SEC-7",
            cwe: "CWE-250",
            ...copy["GHA-008"].selfHosted,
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
              line: lineNumber,
              snippet: rawLine,
              owaspCicd: "CICD-SEC-7",
              cwe: "CWE-250",
              ...copy["GHA-008"].floatingRunner(matchedFloating),
            }),
          );
        }
      }
      continue;
    }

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
            line: lineNumber,
            snippet: redactAssignmentSnippet(rawLine, ":"),
            owaspCicd: "CICD-SEC-6",
            cwe: "CWE-798",
            ...copy["GHA-005"].hardcodedEnv(kv.key),
          }),
        );
      }
    }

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
              line: lineNumber,
              snippet: rawLine,
              owaspCicd: "CICD-SEC-4",
              cwe: "CWE-78",
              ...copy["GHA-004"].inlineRun(untrustedExpr),
            }),
          );
        }

        if (isEchoingGitHubSecret(kv.value)) {
          findings.push(
            createFinding({
              ruleId: "GHA-005",
              severity: "critical",
              line: lineNumber,
              snippet: rawLine,
              owaspCicd: "CICD-SEC-6",
              cwe: "CWE-798",
              ...copy["GHA-005"].echoSecretInline,
            }),
          );
        }

        if (hasRemotePipeExecution(kv.value)) {
          findings.push(
            createFinding({
              ruleId: "GHA-006",
              severity: "high",
              line: lineNumber,
              snippet: rawLine,
              owaspCicd: "CICD-SEC-3",
              cwe: "CWE-829",
              ...copy["GHA-006"].inlinePipe,
            }),
          );
        }
      }
    }
  }

  if (pullRequestTargetLine !== null) {
    const text = hasPrHeadCheckout
      ? copy["GHA-001"].withCheckout
      : copy["GHA-001"].triggerOnly;
    findings.push(
      createFinding({
        ruleId: "GHA-001",
        severity: "critical",
        line: pullRequestTargetLine,
        snippet: pullRequestTargetSnippet,
        owaspCicd: "CICD-SEC-4",
        cwe: "CWE-829",
        ...text,
      }),
    );
  }

  if (!hasTopLevelPermissions) {
    findings.push(
      createFinding({
        ruleId: "GHA-002",
        severity: "high",
        line: firstContentLine,
        snippet: firstContentSnippet,
        owaspCicd: "CICD-SEC-2",
        cwe: "CWE-250",
        ...copy["GHA-002"].missingTopLevel,
      }),
    );
  }

  for (const job of jobs) {
    if (!job.hasTimeoutMinutes) {
      findings.push(
        createFinding({
          ruleId: "GHA-007",
          severity: "medium",
          line: job.line,
          snippet: job.snippet,
          owaspCicd: "CICD-SEC-7",
          cwe: "CWE-400",
          ...copy["GHA-007"].missingTimeout(job.name),
        }),
      );
    }
  }

  return findings;
}
