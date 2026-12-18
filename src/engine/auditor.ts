import { getMessages } from "../i18n";
import {
  SERVICE_VERSION,
  type AuditReport,
  type Finding,
  type Locale,
  type PipelineTarget,
} from "../shared/pipelineTypes";
import {
  guardPipelineInput,
  type DetectionConfidence,
  type InputGuardErrorCode,
} from "./inputGuard";
import { runAzurePipelinesRules } from "./rules/azurePipelinesRules";
import { runDockerfileRules } from "./rules/dockerfileRules";
import { runGitHubActionsRules } from "./rules/githubActionsRules";
import {
  calculateScore,
  mapScoreToGrade,
  sortFindingsDeterministically,
  summarizeSeverities,
} from "./scoring";

export type AuditFailureCode = InputGuardErrorCode | "UNRECOGNIZED_FORMAT";

export type AuditPipelineResult =
  | {
      readonly ok: true;
      readonly report: AuditReport;
      readonly detectedTarget: PipelineTarget | null;
      readonly detectionConfidence: DetectionConfidence;
      readonly detectionSignals: readonly string[];
    }
  | {
      readonly ok: false;
      readonly code: AuditFailureCode;
      readonly message: string;
      readonly byteSize: number;
      readonly lineCount: number;
    };

function runRulesForTarget(
  target: PipelineTarget,
  normalizedContent: string,
  locale: Locale,
): readonly Finding[] {
  switch (target) {
    case "github-actions":
      return runGitHubActionsRules(normalizedContent, locale);
    case "azure-pipelines":
      return runAzurePipelinesRules(normalizedContent, locale);
    case "dockerfile":
      return runDockerfileRules(normalizedContent, locale);
  }
}

export function auditPipeline(input: {
  readonly content: string;
  readonly target?: PipelineTarget;
  readonly locale?: Locale;
}): AuditPipelineResult {
  const locale: Locale = input.locale ?? "es";
  const guarded = guardPipelineInput(
    input.target !== undefined
      ? { content: input.content, target: input.target }
      : { content: input.content },
    locale,
  );
  if (!guarded.ok) {
    return {
      ok: false,
      code: guarded.code,
      message: guarded.message,
      byteSize: guarded.byteSize,
      lineCount: guarded.lineCount,
    };
  }

  if (guarded.target === null) {
    return {
      ok: false,
      code: "UNRECOGNIZED_FORMAT",
      message: getMessages(locale).auditor.unrecognizedFormatMessage,
      byteSize: guarded.byteSize,
      lineCount: guarded.lineCount,
    };
  }

  const rawFindings = runRulesForTarget(
    guarded.target,
    guarded.content,
    locale,
  );
  const findings = sortFindingsDeterministically(rawFindings);
  const score = calculateScore(findings);
  const grade = mapScoreToGrade(score);
  const summary = summarizeSeverities(findings);

  const report: AuditReport = {
    target: guarded.target,
    score,
    grade,
    findings,
    summary,
    lineCount: guarded.lineCount,
    byteSize: guarded.byteSize,
    engineVersion: SERVICE_VERSION,
  };

  return {
    ok: true,
    report,
    detectedTarget: guarded.detectedTarget,
    detectionConfidence: guarded.detectionConfidence,
    detectionSignals: guarded.detectionSignals,
  };
}
