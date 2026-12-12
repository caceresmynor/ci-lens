import { describe, expect, it } from "vitest";
import { app } from "./index";
import { API_SECURITY_HEADERS } from "./middleware/securityHeaders";

describe("Worker API", () => {
  it("GET /api/health returns service status and defensive security headers", async () => {
    const response = await app.request("/api/health", {
      method: "GET",
    });

    expect(response.status).toBe(200);
    const body: unknown = await response.json();
    expect(body).toEqual({
      status: "ok",
      service: "ci-lens",
      version: "0.1.0",
    });

    for (const [header, expectedValue] of Object.entries(
      API_SECURITY_HEADERS,
    )) {
      expect(response.headers.get(header)).toBe(expectedValue);
    }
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
