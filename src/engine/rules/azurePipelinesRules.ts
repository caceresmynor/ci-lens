import { RULE_COPY } from "../../i18n";
import type { Finding, Locale } from "../../shared/pipelineTypes";
import {
  createFinding,
  findWordIndex,
  getIndentation,
  hasHighConfidenceSecretLiteral,
  hasRemotePipeExecution,
  isDynamicSecretReference,
  isSensitiveKeyName,
  isYamlBlockScalar,
  redactAssignmentSnippet,
  stripInlineComment,
  unquote,
} from "./ruleHelpers";

const UNTRUSTED_AZP_VARIABLES: readonly string[] = [
  "$(build.sourceversionmessage)",
  "$(system.pullrequest.sourcebranch)",
  "$(build.requestedfor)",
  "$(build.requestedforemail)",
  "$(build.sourcebranchname)",
  "$(system.pullrequest.sourcerepositoryuri)",
];

const UNSAFE_AZP_VM_IMAGES: readonly string[] = [
  "ubuntu-latest",
  "windows-latest",
  "macos-latest",
  "ubuntu-18.04",
  "ubuntu-20.04",
  "vs2017-win2016",
  "windows-2019",
  "macos-11",
  "macos-12",
];

const MUTABLE_BRANCH_SUFFIXES: readonly string[] = [
  "@main",
  "@master",
  "@develop",
  "@dev",
];

function findUntrustedAzpVariable(line: string): string | null {
  const lower = line.toLowerCase();
  for (const variable of UNTRUSTED_AZP_VARIABLES) {
    if (lower.includes(variable)) {
      return variable;
    }
  }
  return null;
}

function hasPowerShellIex(line: string): boolean {
  const lower = line.toLowerCase();
  if (lower.includes("invoke-expression")) {
    return true;
  }
  if (findWordIndex(lower, "iex") !== -1) {
    return true;
  }
  return false;
}

function isEchoingSensitiveAzpVariable(line: string): boolean {
  const lower = line.toLowerCase();
  const printsOutput =
    findWordIndex(lower, "echo") !== -1 ||
    findWordIndex(lower, "write-host") !== -1 ||
    findWordIndex(lower, "write-output") !== -1 ||
    findWordIndex(lower, "printf") !== -1;

  if (!printsOutput) {
    return false;
  }

  let cursor = 0;
  while (cursor < line.length) {
    const start = line.indexOf("$(", cursor);
    if (start === -1) {
      return false;
    }
    const end = line.indexOf(")", start + 2);
    if (end === -1) {
      return false;
    }
    const varName = line.slice(start + 2, end).trim();
    if (isSensitiveKeyName(varName)) {
      return true;
    }
    cursor = end + 1;
  }

  return false;
}

function parseKeyValue(
  trimmedLine: string,
): { key: string; value: string; isListItem: boolean } | null {
  let candidate = trimmedLine;
  let isListItem = false;
  if (candidate.startsWith("- ")) {
    isListItem = true;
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
  return {
    key: rawKey,
    value: candidate.slice(colonIdx + 1).trim(),
    isListItem,
  };
}

export function runAzurePipelinesRules(
  normalizedContent: string,
  locale: Locale = "es",
): readonly Finding[] {
  const copy = RULE_COPY[locale];
  const lines = normalizedContent.split("\n");
  const findings: Finding[] = [];

  let firstContentLine = 1;
  let firstContentSnippet = "";

  let hasPool = false;
  let hasTimeoutInMinutes = false;
  let firstJobLine: number | null = null;
  let firstJobSnippet = "";

  let inScriptBlock = false;
  let scriptBlockBaseIndent = -1;

  let inVariablesBlock = false;
  let variablesBaseIndent = -1;
  let pendingVarListName: string | null = null;

  let inResourcesBlock = false;
  let resourcesBaseIndent = -1;

  let checkoutSelfLine: number | null = null;
  let checkoutSelfSnippet = "";
  let checkoutSelfIndent = -1;
  let checkoutSelfHasPersistFalse = false;
  let checkoutSelfFlaggedExplicitTrue = false;

  const finalizeCheckoutCheck = (): void => {
    if (
      checkoutSelfLine !== null &&
      !checkoutSelfHasPersistFalse &&
      !checkoutSelfFlaggedExplicitTrue
    ) {
      findings.push(
        createFinding({
          ruleId: "AZP-001",
          severity: "high",
          line: checkoutSelfLine,
          snippet: checkoutSelfSnippet,
          owaspCicd: "CICD-SEC-2",
          cwe: "CWE-522",
          ...copy["AZP-001"].missingPersistFalse,
        }),
      );
    }
    checkoutSelfLine = null;
    checkoutSelfSnippet = "";
    checkoutSelfIndent = -1;
    checkoutSelfHasPersistFalse = false;
    checkoutSelfFlaggedExplicitTrue = false;
  };

  const inspectScriptLine = (
    rawLine: string,
    cleaned: string,
    lineNumber: number,
  ): void => {
    const untrustedVar = findUntrustedAzpVariable(rawLine);
    if (untrustedVar !== null) {
      findings.push(
        createFinding({
          ruleId: "AZP-002",
          severity: "critical",
          line: lineNumber,
          snippet: rawLine,
          owaspCicd: "CICD-SEC-4",
          cwe: "CWE-78",
          ...copy["AZP-002"].untrustedVar(untrustedVar),
        }),
      );
    }

    if (isEchoingSensitiveAzpVariable(rawLine)) {
      findings.push(
        createFinding({
          ruleId: "AZP-003",
          severity: "critical",
          line: lineNumber,
          snippet: rawLine,
          owaspCicd: "CICD-SEC-6",
          cwe: "CWE-798",
          ...copy["AZP-003"].echoSecret,
        }),
      );
    }

    if (hasRemotePipeExecution(cleaned) || hasPowerShellIex(cleaned)) {
      findings.push(
        createFinding({
          ruleId: "AZP-004",
          severity: "high",
          line: lineNumber,
          snippet: rawLine,
          owaspCicd: "CICD-SEC-3",
          cwe: "CWE-829",
          ...copy["AZP-004"].remoteExec,
        }),
      );
    }
  };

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

    if (inScriptBlock && indent <= scriptBlockBaseIndent) {
      inScriptBlock = false;
      scriptBlockBaseIndent = -1;
    }

    if (inScriptBlock) {
      inspectScriptLine(rawLine, cleaned, lineNumber);
      continue;
    }

    if (inVariablesBlock && indent <= variablesBaseIndent) {
      inVariablesBlock = false;
      variablesBaseIndent = -1;
      pendingVarListName = null;
    }

    if (inResourcesBlock && indent <= resourcesBaseIndent) {
      inResourcesBlock = false;
      resourcesBaseIndent = -1;
    }

    if (checkoutSelfLine !== null && indent <= checkoutSelfIndent) {
      finalizeCheckoutCheck();
    }

    const kv = parseKeyValue(trimmed);
    if (kv === null) {
      continue;
    }

    if (kv.key === "pool") {
      hasPool = true;
    }

    if (kv.key === "timeoutInMinutes") {
      hasTimeoutInMinutes = true;
    }

    if (
      firstJobLine === null &&
      (kv.key === "job" || kv.key === "deployment")
    ) {
      firstJobLine = lineNumber;
      firstJobSnippet = rawLine;
    }

    if (kv.key === "checkout" && unquote(kv.value).toLowerCase() === "self") {
      finalizeCheckoutCheck();
      checkoutSelfLine = lineNumber;
      checkoutSelfSnippet = rawLine;
      checkoutSelfIndent = indent;
      continue;
    }

    if (kv.key === "persistCredentials") {
      const normalizedBool = unquote(kv.value).toLowerCase();
      if (normalizedBool === "true") {
        if (checkoutSelfLine !== null) {
          checkoutSelfFlaggedExplicitTrue = true;
        }
        findings.push(
          createFinding({
            ruleId: "AZP-001",
            severity: "high",
            line: lineNumber,
            snippet: rawLine,
            owaspCicd: "CICD-SEC-2",
            cwe: "CWE-522",
            ...copy["AZP-001"].explicitPersistTrue,
          }),
        );
      } else if (normalizedBool === "false" && checkoutSelfLine !== null) {
        checkoutSelfHasPersistFalse = true;
      }
      continue;
    }

    if (kv.key === "vmImage" && kv.value.length > 0) {
      hasPool = true;
      const unquotedImage = unquote(kv.value);
      const imageValue = unquotedImage.toLowerCase();
      const unsafeImage = UNSAFE_AZP_VM_IMAGES.find(
        (candidate) => imageValue === candidate,
      );
      if (unsafeImage !== undefined) {
        findings.push(
          createFinding({
            ruleId: "AZP-007",
            severity: "medium",
            line: lineNumber,
            snippet: rawLine,
            owaspCicd: "CICD-SEC-1",
            cwe: "CWE-269",
            ...copy["AZP-007"].floatingVmImage(unquotedImage),
          }),
        );
      }
      continue;
    }

    if (
      kv.key === "continueOnError" &&
      unquote(kv.value).toLowerCase() === "true"
    ) {
      findings.push(
        createFinding({
          ruleId: "AZP-006",
          severity: "medium",
          line: lineNumber,
          snippet: rawLine,
          owaspCicd: "CICD-SEC-4",
          cwe: "CWE-754",
          ...copy["AZP-006"].continueOnError,
        }),
      );
      continue;
    }

    if (kv.key === "variables" && kv.value.length === 0) {
      inVariablesBlock = true;
      variablesBaseIndent = indent;
      pendingVarListName = null;
      continue;
    }

    if (inVariablesBlock) {
      if (kv.key === "name" && kv.isListItem) {
        pendingVarListName = unquote(kv.value);
      } else if (kv.key === "value" && pendingVarListName !== null) {
        if (
          (isSensitiveKeyName(pendingVarListName) &&
            !isDynamicSecretReference(kv.value)) ||
          hasHighConfidenceSecretLiteral(kv.value)
        ) {
          findings.push(
            createFinding({
              ruleId: "AZP-003",
              severity: "critical",
              line: lineNumber,
              snippet: redactAssignmentSnippet(rawLine, ":"),
              owaspCicd: "CICD-SEC-6",
              cwe: "CWE-798",
              ...copy["AZP-003"].plaintextListVar(pendingVarListName),
            }),
          );
        }
        pendingVarListName = null;
      } else if (
        kv.key !== "group" &&
        kv.key !== "template" &&
        kv.key !== "readonly"
      ) {
        if (
          (isSensitiveKeyName(kv.key) && !isDynamicSecretReference(kv.value)) ||
          hasHighConfidenceSecretLiteral(kv.value)
        ) {
          findings.push(
            createFinding({
              ruleId: "AZP-003",
              severity: "critical",
              line: lineNumber,
              snippet: redactAssignmentSnippet(rawLine, ":"),
              owaspCicd: "CICD-SEC-6",
              cwe: "CWE-798",
              ...copy["AZP-003"].plaintextMapVar(kv.key),
            }),
          );
        }
      }
      continue;
    }

    if (kv.key === "resources" && kv.value.length === 0) {
      inResourcesBlock = true;
      resourcesBaseIndent = indent;
      continue;
    }

    if (kv.key === "template" && kv.value.length > 0) {
      const unquotedTemplate = unquote(kv.value);
      const templateVal = unquotedTemplate.toLowerCase();
      const matchedSuffix = MUTABLE_BRANCH_SUFFIXES.find((suffix) =>
        templateVal.endsWith(suffix),
      );
      if (matchedSuffix !== undefined || templateVal.includes("@refs/heads/")) {
        findings.push(
          createFinding({
            ruleId: "AZP-005",
            severity: "high",
            line: lineNumber,
            snippet: rawLine,
            owaspCicd: "CICD-SEC-3",
            cwe: "CWE-829",
            ...copy["AZP-005"].mutableTemplate(unquotedTemplate),
          }),
        );
      }
      continue;
    }

    if (inResourcesBlock && kv.key === "ref" && kv.value.length > 0) {
      const unquotedRef = unquote(kv.value);
      const refVal = unquotedRef.toLowerCase();
      const isMutableBranch =
        refVal === "main" ||
        refVal === "master" ||
        refVal === "develop" ||
        refVal === "dev" ||
        refVal.startsWith("refs/heads/");
      if (isMutableBranch) {
        findings.push(
          createFinding({
            ruleId: "AZP-005",
            severity: "high",
            line: lineNumber,
            snippet: rawLine,
            owaspCicd: "CICD-SEC-3",
            cwe: "CWE-829",
            ...copy["AZP-005"].mutableRepoRef(unquotedRef),
          }),
        );
      }
      continue;
    }

    if (kv.key === "script" || kv.key === "bash" || kv.key === "pwsh") {
      if (isYamlBlockScalar(kv.value) || kv.value.length === 0) {
        inScriptBlock = true;
        scriptBlockBaseIndent = indent;
      } else {
        inspectScriptLine(rawLine, cleaned, lineNumber);
      }
    }
  }

  finalizeCheckoutCheck();

  if (!hasTimeoutInMinutes) {
    findings.push(
      createFinding({
        ruleId: "AZP-006",
        severity: "medium",
        line: firstJobLine ?? firstContentLine,
        snippet:
          firstJobSnippet.length > 0 ? firstJobSnippet : firstContentSnippet,
        owaspCicd: "CICD-SEC-4",
        cwe: "CWE-754",
        ...copy["AZP-006"].missingTimeout,
      }),
    );
  }

  if (!hasPool) {
    findings.push(
      createFinding({
        ruleId: "AZP-007",
        severity: "medium",
        line: firstContentLine,
        snippet: firstContentSnippet,
        owaspCicd: "CICD-SEC-1",
        cwe: "CWE-269",
        ...copy["AZP-007"].missingPool,
      }),
    );
  }

  return findings;
}
