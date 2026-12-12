import { describe, expect, it } from "vitest";
import { auditPipeline } from "../engine/auditor";
import { getSampleByTarget } from "../engine/samples";
import type { AuditReport } from "../shared/pipelineTypes";
import {
  SARIF_SCHEMA_URI,
  SARIF_VERSION,
  UTF8_BOM,
  buildSarifReport,
  escapeCsvField,
  escapeMarkdownTableCell,
  exportToCsv,
  exportToJson,
  exportToMarkdown,
  exportToSarif,
  getBuilderDownloadFilename,
  mapSeverityToSarifLevel,
  sanitizeCsvCell,
} from "./exporters";

function createReportWithFindings(
  overrides?: Partial<AuditReport>,
): AuditReport {
  return {
    target: "github-actions",
    score: 48,
    grade: "F",
    lineCount: 40,
    byteSize: 1024,
    engineVersion: "1.0.0",
    summary: { critical: 1, high: 1, medium: 1, low: 1, info: 0 },
    findings: [
      {
        id: "GHA-004-L12",
        ruleId: "GHA-004",
        severity: "critical",
        title: "Script injection",
        line: 12,
        snippet: '=cmd|\' /C calc\'!A0 | echo "test"',
        owaspCicd: "CICD-SEC-4",
        cwe: "CWE-78",
        message: "Línea con pipe | y salto\nde línea",
        remediation: "+1+1 evita interpolación directa",
      },
      {
        id: "GHA-003-L18",
        ruleId: "GHA-003",
        severity: "high",
        title: "Acción sin SHA",
        line: 18,
        snippet: "- uses: actions/checkout@v4",
        owaspCicd: "CICD-SEC-3",
        cwe: "CWE-829",
        message: "Tag mutable",
        remediation: "Fija commit SHA",
      },
      {
        id: "GHA-007-L20",
        ruleId: "GHA-007",
        severity: "medium",
        title: "Sin timeout-minutes",
        line: 20,
        snippet: "@SUM(1+1)",
        owaspCicd: "CICD-SEC-7",
        cwe: "CWE-400",
        message: "Sin límite de tiempo",
        remediation: "Agrega timeout-minutes: 15",
      },
      {
        id: "DOC-007-L35",
        ruleId: "DOC-007",
        severity: "low",
        title: "Sin HEALTHCHECK",
        line: 35,
        snippet: "\t=1+1",
        owaspCicd: "CICD-SEC-7",
        cwe: "CWE-693",
        message: "   =HYPERLINK(\"http://evil\")",
        remediation: "Agrega HEALTHCHECK",
      },
    ],
    ...overrides,
  };
}

describe("SARIF 2.1.0 exporter", () => {
  it("generates a valid SARIF 2.1.0 document with rules, levels, tags, and startLine", () => {
    const sample = getSampleByTarget("github-actions");
    expect(sample).toBeDefined();
    if (sample === undefined) return;

    const audit = auditPipeline({ content: sample.content });
    expect(audit.ok).toBe(true);
    if (!audit.ok) return;

    const sarifJson = exportToSarif(audit.report);
    const parsed: unknown = JSON.parse(sarifJson);
    const built = buildSarifReport(audit.report);

    expect(parsed).toEqual(built);
    expect(built.$schema).toBe(SARIF_SCHEMA_URI);
    expect(built.version).toBe(SARIF_VERSION);
    expect(built.runs).toHaveLength(1);

    const run = built.runs[0];
    expect(run.tool.driver.name).toBe("ci-lens");
    expect(run.tool.driver.version).toBe("1.0.0");
    expect(run.tool.driver.rules.length).toBeGreaterThan(0);
    expect(run.results).toHaveLength(audit.report.findings.length);

    // Rules should be deduplicated even when a rule fires multiple times (e.g., GHA-003)
    const ruleIds = run.tool.driver.rules.map((r) => r.id);
    expect(new Set(ruleIds).size).toBe(ruleIds.length);

    for (const rule of run.tool.driver.rules) {
      expect(rule.helpUri).toContain("owasp.org");
      expect(rule.properties.tags).toContain("security");
      expect(rule.properties.tags).toContain("ci-cd");
    }

    for (let i = 0; i < audit.report.findings.length; i += 1) {
      const finding = audit.report.findings[i];
      const result = run.results[i];
      expect(finding).toBeDefined();
      expect(result).toBeDefined();
      if (finding !== undefined && result !== undefined) {
        expect(result.ruleId).toBe(finding.ruleId);
        expect(result.level).toBe(mapSeverityToSarifLevel(finding.severity));
        expect(result.locations[0].physicalLocation.region.startLine).toBe(
          finding.line,
        );
      }
    }
  });

  it("maps severities to SARIF levels accurately", () => {
    expect(mapSeverityToSarifLevel("critical")).toBe("error");
    expect(mapSeverityToSarifLevel("high")).toBe("error");
    expect(mapSeverityToSarifLevel("medium")).toBe("warning");
    expect(mapSeverityToSarifLevel("low")).toBe("note");
    expect(mapSeverityToSarifLevel("info")).toBe("note");
  });
});

describe("CSV exporter & anti-Formula Injection (CWE-1236)", () => {
  it("neutralizes all dangerous CWE-1236 formula prefixes including leading spaces and control characters", () => {
    const payloads = [
      "=cmd|' /C calc'!A0",
      "+1+1",
      "-2+3",
      "@SUM(1+1)",
      "\t=1+1",
      "\r=1+1",
      "   =1+1",
      "  \t +HYPERLINK(\"https://example.invalid\")",
      "\u0000=1+1",
    ];

    for (const payload of payloads) {
      const sanitized = sanitizeCsvCell(payload);
      expect(sanitized.startsWith("'")).toBe(true);
      expect(sanitized.slice(1)).toBe(payload);
    }
  });

  it("does not alter safe normal text or numbers", () => {
    expect(sanitizeCsvCell("actions/checkout@v4")).toBe("actions/checkout@v4");
    expect(sanitizeCsvCell("GHA-001")).toBe("GHA-001");
    expect(sanitizeCsvCell(42)).toBe("42");
    expect(sanitizeCsvCell("")).toBe("");
  });

  it("applies RFC 4180 quoting and includes UTF-8 BOM in exported CSV", () => {
    const report = createReportWithFindings();
    const csv = exportToCsv(report);

    expect(csv.startsWith(UTF8_BOM)).toBe(true);
    expect(csv).toContain("\r\n");

    const withoutBom = csv.slice(1);
    const lines = withoutBom.split("\r\n");
    expect(lines[0]).toBe(
      "ruleId,severity,line,owaspCicd,cwe,title,snippet,message,remediation",
    );

    // Every formula payload in the mock report must be neutralized with leading single quote
    expect(csv).toContain(`"'=cmd|' /C calc'!A0 | echo ""test"""`);
    expect(csv).toContain("'+1+1 evita interpolación directa");
    expect(csv).toContain("'- uses: actions/checkout@v4");
    expect(csv).toContain("'@SUM(1+1)");
    expect(csv).toContain("'\t=1+1");
    expect(csv).toContain(`"'   =HYPERLINK(""http://evil"")"`);

    expect(escapeCsvField('a,"b",c')).toBe('"a,""b"",c"');
  });
});

describe("Markdown & JSON exporters", () => {
  it("escapes pipes and newlines in Markdown table cells and neutralizes triple backticks in code fences", () => {
    expect(escapeMarkdownTableCell("a | b\nc\r\nd")).toBe("a \\| b<br>c<br>d");

    const report = createReportWithFindings({
      findings: [
        {
          id: "GHA-004-L5",
          ruleId: "GHA-004",
          severity: "critical",
          title: "Inyección | crítica",
          line: 5,
          snippet: "```bash\necho evil | sh",
          owaspCicd: "CICD-SEC-4",
          cwe: "CWE-78",
          message: "Detalle con | pipe",
          remediation: "Usa env:",
        },
      ],
    });

    const md = exportToMarkdown(report);
    expect(md).toContain("# Reporte de Auditoría Shift-Left — ci-lens");
    expect(md).toContain("Inyección \\| crítica");
    expect(md).toContain("## Parches sugeridos (`diff`)");
    expect(md).toContain("```diff");
    // Triple backticks inside untrusted snippet should not break out of the diff fence
    expect(md).not.toContain("- ```bash");
  });

  it("exports valid formatted JSON without storing full user source code", () => {
    const report = createReportWithFindings();
    const json = exportToJson(report);
    const parsed: unknown = JSON.parse(json);

    expect(parsed).toEqual(report);
    expect(json).not.toContain('"content"');
    expect(json).toContain('"engineVersion": "1.0.0"');
  });

  it("builds expected builder download filenames per platform and stack", () => {
    expect(getBuilderDownloadFilename("github-actions", "node")).toBe(
      "ci-node.yml",
    );
    expect(
      getBuilderDownloadFilename("github-actions", "docker-terraform"),
    ).toBe("ci-docker-terraform.yml");
    expect(getBuilderDownloadFilename("azure-pipelines", "dotnet")).toBe(
      "azure-pipelines.yml",
    );
  });
});
