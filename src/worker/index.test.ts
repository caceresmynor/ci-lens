import { describe, expect, it } from "vitest";
import type { TelemetryEventPayload } from "../shared/pipelineTypes";
import { app } from "./index";
import { API_SECURITY_HEADERS } from "./middleware/securityHeaders";
import { MAX_TELEMETRY_BODY_BYTES } from "./storage/telemetryStore";
import { createMockD1Database } from "./storage/mockD1";

const SAMPLE_TELEMETRY_EVENT: TelemetryEventPayload = {
  eventType: "audit",
  target: "github-actions",
  stack: null,
  score: 55,
  grade: "F",
  criticalCount: 1,
  highCount: 1,
  mediumCount: 0,
  lowCount: 1,
  topRuleId: "GHA-004",
};

describe("Worker API (v1.1.0)", () => {
  it("GET /api/health returns v1.1.0, telemetry capability false without D1, and defensive headers", async () => {
    const response = await app.request("/api/health", {
      method: "GET",
    });

    expect(response.status).toBe(200);
    const body: unknown = await response.json();
    expect(body).toEqual({
      status: "ok",
      service: "ci-lens",
      version: "1.1.0",
      capabilities: {
        telemetry: false,
      },
    });

    for (const [header, expectedValue] of Object.entries(
      API_SECURITY_HEADERS,
    )) {
      expect(response.headers.get(header)).toBe(expectedValue);
    }
  });

  it("GET /api/health reports capabilities.telemetry: true when AUDIT_DB is bound", async () => {
    const { db } = createMockD1Database();
    const response = await app.request("/api/health", { method: "GET" }, { AUDIT_DB: db });

    expect(response.status).toBe(200);
    const body: unknown = await response.json();
    expect(body).toEqual({
      status: "ok",
      service: "ci-lens",
      version: "1.1.0",
      capabilities: {
        telemetry: true,
      },
    });
  });

  it("POST /api/telemetry rejects unknown code-bearing properties (yaml, code, filename, snippet) with 400", async () => {
    const { db } = createMockD1Database();
    for (const badKey of ["yaml", "code", "filename", "snippet", "content"]) {
      const response = await app.request(
        "/api/telemetry",
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            ...SAMPLE_TELEMETRY_EVENT,
            [badKey]: "sensitive-user-data",
          }),
        },
        { AUDIT_DB: db },
      );

      expect(response.status).toBe(400);
      const body: unknown = await response.json();
      expect(body).toMatchObject({ code: "INVALID_TELEMETRY_PAYLOAD" });
    }
  });

  it("POST /api/telemetry rejects payloads exceeding 2048 bytes with 413", async () => {
    const oversizedPadding = " ".repeat(MAX_TELEMETRY_BODY_BYTES + 100);
    const bodyText = `${JSON.stringify(SAMPLE_TELEMETRY_EVENT)}${oversizedPadding}`;

    const response = await app.request("/api/telemetry", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: bodyText,
    });

    expect(response.status).toBe(413);
    const body: unknown = await response.json();
    expect(body).toMatchObject({ code: "PAYLOAD_TOO_LARGE" });
  });

  it("POST /api/telemetry degrades cleanly (200) without D1 and records (201) with D1", async () => {
    const withoutDb = await app.request("/api/telemetry", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(SAMPLE_TELEMETRY_EVENT),
    });
    expect(withoutDb.status).toBe(200);
    expect(await withoutDb.json()).toEqual({
      recorded: false,
      reason: "telemetry_disabled",
    });

    const { db } = createMockD1Database();
    const withDb = await app.request(
      "/api/telemetry",
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(SAMPLE_TELEMETRY_EVENT),
      },
      { AUDIT_DB: db },
    );
    expect(withDb.status).toBe(201);
    expect(await withDb.json()).toEqual({ recorded: true });
  });

  it("GET /api/stats returns empty disabled stats without D1 and computed stats with D1", async () => {
    const noDbRes = await app.request("/api/stats", { method: "GET" });
    expect(noDbRes.status).toBe(200);
    expect(await noDbRes.json()).toMatchObject({
      enabled: false,
      totalEvents: 0,
      totalAudits: 0,
      totalBuilds: 0,
      averageAuditScore: null,
      topRules: [],
    });

    const { db } = createMockD1Database();
    await app.request(
      "/api/telemetry",
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(SAMPLE_TELEMETRY_EVENT),
      },
      { AUDIT_DB: db },
    );
    await app.request(
      "/api/telemetry",
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          eventType: "builder",
          target: "github-actions",
          stack: "node",
          score: 100,
          grade: "A+",
          criticalCount: 0,
          highCount: 0,
          mediumCount: 0,
          lowCount: 0,
          topRuleId: null,
        }),
      },
      { AUDIT_DB: db },
    );

    const statsRes = await app.request(
      "/api/stats",
      { method: "GET" },
      { AUDIT_DB: db },
    );
    expect(statsRes.status).toBe(200);
    expect(await statsRes.json()).toEqual({
      enabled: true,
      totalEvents: 2,
      totalAudits: 1,
      totalBuilds: 1,
      averageAuditScore: 55,
      gradeDistribution: {
        "A+": 1,
        A: 0,
        B: 0,
        C: 0,
        D: 0,
        F: 1,
      },
      targetDistribution: {
        "github-actions": 2,
        "azure-pipelines": 0,
        dockerfile: 0,
      },
      topRules: [{ ruleId: "GHA-004", count: 1 }],
    });
  });

  it("returns structured 404 JSON with security headers for unknown /api/* routes", async () => {
    const response = await app.request("/api/unknown-route", {
      method: "GET",
    });

    expect(response.status).toBe(404);
    const body: unknown = await response.json();
    expect(body).toEqual({
      code: "NOT_FOUND",
      error: "Ruta de API no encontrada.",
    });
    expect(response.headers.get("X-Content-Type-Options")).toBe("nosniff");
    expect(response.headers.get("X-Frame-Options")).toBe("DENY");
  });
});
