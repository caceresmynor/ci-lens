import { SUITE_LINKS } from "../config/suiteLinks";
import { getSuggestedPatch } from "../engine/patches";
import { getMessages } from "../i18n";
import {
  OWASP_CICD_NAMES,
  SERVICE_NAME,
  type AuditReport,
  type BuilderPlatform,
  type BuilderStack,
  type FindingSeverity,
  type Locale,
  type PipelineTarget,
} from "../shared/pipelineTypes";

export const SARIF_SCHEMA_URI =
  "https://json.schemastore.org/sarif-2.1.0.json" as const;
export const SARIF_VERSION = "2.1.0" as const;
export const UTF8_BOM = "\uFEFF" as const;

export type SarifLevel = "error" | "warning" | "note";

export interface SarifRuleDescriptor {
  readonly id: string;
  readonly name: string;
  readonly shortDescription: { readonly text: string };
  readonly fullDescription: { readonly text: string };
  readonly help: { readonly text: string };
  readonly helpUri: string;
  readonly defaultConfiguration: { readonly level: SarifLevel };
  readonly properties: {
    readonly tags: readonly string[];
    readonly precision: "high";
    readonly "security-severity": string;
  };
}

export interface SarifResult {
  readonly ruleId: string;
  readonly level: SarifLevel;
  readonly message: { readonly text: string };
  readonly locations: readonly [
    {
      readonly physicalLocation: {
        readonly artifactLocation: { readonly uri: string };
        readonly region: {
          readonly startLine: number;
          readonly snippet: { readonly text: string };
        };
      };
    },
  ];
  readonly properties: {
    readonly owaspCicd: string;
    readonly cwe: string;
    readonly severity: FindingSeverity;
  };
}

export interface SarifLog {
  readonly $schema: typeof SARIF_SCHEMA_URI;
  readonly version: typeof SARIF_VERSION;
  readonly runs: readonly [
    {
      readonly tool: {
        readonly driver: {
          readonly name: typeof SERVICE_NAME;
          readonly version: string;
          readonly informationUri: string;
          readonly rules: readonly SarifRuleDescriptor[];
        };
      };
      readonly results: readonly SarifResult[];
    },
  ];
}

const TARGET_DEFAULT_ARTIFACT_URIS: Readonly<Record<PipelineTarget, string>> = {
  "github-actions": ".github/workflows/ci.yml",
  "azure-pipelines": "azure-pipelines.yml",
  dockerfile: "Dockerfile",
};

const CSV_FORMULA_PREFIXES = new Set<string>(["=", "+", "-", "@", "\t", "\r"]);
const CSV_LEADING_FORMULA_CHARS = new Set<string>(["=", "+", "-", "@"]);

export function mapSeverityToSarifLevel(severity: FindingSeverity): SarifLevel {
  switch (severity) {
    case "critical":
    case "high":
      return "error";
    case "medium":
      return "warning";
    case "low":
    case "info":
      return "note";
  }
}

function mapSeverityToSecurityScore(severity: FindingSeverity): string {
  switch (severity) {
    case "critical":
      return "9.5";
    case "high":
      return "7.8";
    case "medium":
      return "5.5";
    case "low":
      return "3.0";
    case "info":
      return "1.0";
  }
}

export function buildSarifReport(
  report: AuditReport,
  locale: Locale = "es",
): SarifLog {
  const copy = getMessages(locale).exporters;
  const seenRuleIds = new Set<string>();
  const rules: SarifRuleDescriptor[] = [];
  const artifactUri = TARGET_DEFAULT_ARTIFACT_URIS[report.target];

  for (const finding of report.findings) {
    if (seenRuleIds.has(finding.ruleId)) {
      continue;
    }
    seenRuleIds.add(finding.ruleId);
    const owaspAnchor = finding.owaspCicd.toLowerCase();
    rules.push({
      id: finding.ruleId,
      name: finding.ruleId,
      shortDescription: { text: finding.title },
      fullDescription: { text: finding.message },
      help: { text: finding.remediation },
      helpUri: `https://owasp.org/www-project-top-10-ci-cd-security-risks/${owaspAnchor}`,
      defaultConfiguration: {
        level: mapSeverityToSarifLevel(finding.severity),
      },
      properties: {
        tags: ["security", "ci-cd", finding.owaspCicd, finding.cwe],
        precision: "high",
        "security-severity": mapSeverityToSecurityScore(finding.severity),
      },
    });
  }

  const results: SarifResult[] = report.findings.map((finding) => ({
    ruleId: finding.ruleId,
    level: mapSeverityToSarifLevel(finding.severity),
    message: {
      text: `${finding.title}. ${finding.message} ${copy.sarifRemediationLabel}: ${finding.remediation}`,
    },
    locations: [
      {
        physicalLocation: {
          artifactLocation: { uri: artifactUri },
          region: {
            startLine: Math.max(1, finding.line),
            snippet: { text: finding.snippet },
          },
        },
      },
    ],
    properties: {
      owaspCicd: finding.owaspCicd,
      cwe: finding.cwe,
      severity: finding.severity,
    },
  }));

  return {
    $schema: SARIF_SCHEMA_URI,
    version: SARIF_VERSION,
    runs: [
      {
        tool: {
          driver: {
            name: SERVICE_NAME,
            version: report.engineVersion,
            informationUri: SUITE_LINKS.githubRepo,
            rules,
          },
        },
        results,
      },
    ],
  };
}

export function exportToSarif(
  report: AuditReport,
  locale: Locale = "es",
): string {
  return JSON.stringify(buildSarifReport(report, locale), null, 2);
}

export function exportToJson(report: AuditReport): string {
  return JSON.stringify(report, null, 2);
}

export function escapeMarkdownTableCell(value: string): string {
  return value
    .replace(/\r\n?/g, "\n")
    .replace(/\\/g, "\\\\")
    .replace(/\|/g, "\\|")
    .replace(/\n/g, "<br>");
}

function sanitizeCodeFenceBody(text: string): string {
  return text.replace(/```/g, "`\u200B``");
}

export function exportToMarkdown(
  report: AuditReport,
  locale: Locale = "es",
): string {
  const dict = getMessages(locale);
  const copy = dict.exporters;
  const sev = dict.severities;

  const lines: string[] = [
    copy.mdTitle,
    "",
    `- **${copy.mdPlatform}:** ${dict.targets[report.target]}`,
    `- **${copy.mdScore}:** **${report.score}/100** (${copy.mdGrade} **${report.grade}**)`,
    `- **${copy.mdSummary}:** ${report.summary.critical} ${sev.critical} · ${report.summary.high} ${sev.high} · ${report.summary.medium} ${sev.medium} · ${report.summary.low} ${sev.low}`,
    copy.mdLinesAnalyzed(report.lineCount, report.byteSize),
    `- **Engine:** \`ci-lens v${report.engineVersion}\` (${copy.mdEngineNote})`,
    "",
  ];

  if (report.findings.length === 0) {
    lines.push(copy.mdResultHeading, "", copy.mdCleanResult, "");
    return lines.join("\n");
  }

  const [hRule, hSev, hLine, hOwasp, hCwe, hFinding, hSnippet] =
    copy.mdTableHeaders;

  lines.push(
    copy.mdFindingsHeading,
    "",
    `| ${hRule} | ${hSev} | ${hLine} | ${hOwasp} | ${hCwe} | ${hFinding} | ${hSnippet} |`,
    "| --- | --- | ---: | --- | --- | --- | --- |",
  );

  for (const finding of report.findings) {
    lines.push(
      `| ${escapeMarkdownTableCell(finding.ruleId)} | ${escapeMarkdownTableCell(
        sev[finding.severity].toUpperCase(),
      )} | ${finding.line} | ${escapeMarkdownTableCell(
        `${finding.owaspCicd} (${OWASP_CICD_NAMES[finding.owaspCicd]})`,
      )} | ${escapeMarkdownTableCell(finding.cwe)} | ${escapeMarkdownTableCell(
        finding.title,
      )} | \`${escapeMarkdownTableCell(finding.snippet)}\` |`,
    );
  }

  lines.push("", copy.mdPatchesHeading, "");

  for (const finding of report.findings) {
    const patch = getSuggestedPatch(finding, locale);
    lines.push(
      `### ${finding.ruleId} (${copy.mdLineLabel} ${finding.line}) — ${finding.title}`,
      "",
      `- **${copy.mdSeverityLabel}:** \`${finding.severity}\` · **OWASP:** \`${finding.owaspCicd}\` · **CWE:** \`${finding.cwe}\``,
      `- **${copy.mdDetailLabel}:** ${finding.message}`,
      `- **${copy.mdRemediationLabel}:** ${patch.summary}`,
      "",
      "```diff",
      sanitizeCodeFenceBody(patch.unifiedDiff),
      "```",
      "",
    );
  }

  return lines.join("\n");
}

/**
 * Neutralizes CSV Formula Injection (CWE-1236) by prefixing a single quote
 * whenever the raw cell starts with `=`, `+`, `-`, `@`, `\t`, or `\r`, OR
 * whenever the first non-whitespace, non-control character is `=`, `+`, `-`, or `@`.
 */
export function sanitizeCsvCell(value: string | number): string {
  const raw = String(value);
  if (raw.length === 0) {
    return "";
  }

  const firstChar = raw.charAt(0);
  if (CSV_FORMULA_PREFIXES.has(firstChar)) {
    return `'${raw}`;
  }

  let idx = 0;
  while (idx < raw.length) {
    const code = raw.charCodeAt(idx);
    const isWhitespaceOrControl =
      code <= 0x20 || code === 0x7f || code === 0xfeff;
    if (!isWhitespaceOrControl) {
      break;
    }
    idx += 1;
  }

  if (idx < raw.length && CSV_LEADING_FORMULA_CHARS.has(raw.charAt(idx))) {
    return `'${raw}`;
  }

  return raw;
}

export function escapeCsvField(value: string | number): string {
  const safe = sanitizeCsvCell(value);
  const needsQuotes =
    safe.includes('"') ||
    safe.includes(",") ||
    safe.includes("\n") ||
    safe.includes("\r");

  if (!needsQuotes) {
    return safe;
  }
  return `"${safe.replace(/"/g, '""')}"`;
}

export function exportToCsv(
  report: AuditReport,
  locale: Locale = "en",
): string {
  const headers = getMessages(locale).exporters.csvHeaders;
  const rows: string[] = [headers.join(",")];

  for (const finding of report.findings) {
    const row = [
      escapeCsvField(finding.ruleId),
      escapeCsvField(finding.severity),
      escapeCsvField(finding.line),
      escapeCsvField(finding.owaspCicd),
      escapeCsvField(finding.cwe),
      escapeCsvField(finding.title),
      escapeCsvField(finding.snippet),
      escapeCsvField(finding.message),
      escapeCsvField(finding.remediation),
    ];
    rows.push(row.join(","));
  }

  return `${UTF8_BOM}${rows.join("\r\n")}\r\n`;
}

export function getReportExportFilename(
  target: PipelineTarget,
  extension: "sarif" | "md" | "json" | "csv",
): string {
  return `ci-lens-${target}-report.${extension}`;
}

export function getBuilderDownloadFilename(
  target: BuilderPlatform,
  stack: BuilderStack,
): string {
  if (target === "github-actions") {
    return `ci-${stack}.yml`;
  }
  return "azure-pipelines.yml";
}

export function downloadTextFile(
  filename: string,
  content: string,
  mimeType: string,
): void {
  const blob = new Blob([content], { type: mimeType });
  const objectUrl = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = objectUrl;
  anchor.download = filename;
  anchor.rel = "noopener";
  document.body.appendChild(anchor);
  anchor.click();
  document.body.removeChild(anchor);
  URL.revokeObjectURL(objectUrl);
}
