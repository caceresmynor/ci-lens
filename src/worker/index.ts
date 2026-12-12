import { Hono } from "hono";
import {
  SERVICE_NAME,
  SERVICE_VERSION,
  type ApiErrorResponse,
  type HealthResponse,
} from "../shared/pipelineTypes";
import type { Env } from "./env";
import { securityHeadersMiddleware } from "./middleware/securityHeaders";
import {
  MAX_TELEMETRY_BODY_BYTES,
  readTelemetryStats,
  recordTelemetryEvent,
  telemetryEventSchema,
} from "./storage/telemetryStore";

const utf8Encoder = new TextEncoder();

export const app = new Hono<{ Bindings: Env }>();

app.use("/api/*", securityHeadersMiddleware);

app.get("/api/health", (c) => {
  const telemetryEnabled = c.env?.AUDIT_DB !== undefined;
  const payload: HealthResponse = {
    status: "ok",
    service: SERVICE_NAME,
    version: SERVICE_VERSION,
    capabilities: {
      telemetry: telemetryEnabled,
    },
  };
  return c.json(payload, 200);
});

app.post("/api/telemetry", async (c) => {
  const contentLengthHeader = c.req.header("content-length");
  if (contentLengthHeader !== undefined) {
    const declaredLength = Number(contentLengthHeader);
    if (
      Number.isFinite(declaredLength) &&
      declaredLength > MAX_TELEMETRY_BODY_BYTES
    ) {
      const errorPayload: ApiErrorResponse = {
        code: "PAYLOAD_TOO_LARGE",
        error: `El cuerpo de telemetría excede el límite máximo de ${MAX_TELEMETRY_BODY_BYTES} bytes.`,
      };
      return c.json(errorPayload, 413);
    }
  }

  let rawBody: string;
  try {
    rawBody = await c.req.text();
  } catch {
    const errorPayload: ApiErrorResponse = {
      code: "INVALID_BODY",
      error: "No se pudo leer el cuerpo de la solicitud.",
    };
    return c.json(errorPayload, 400);
  }

  if (utf8Encoder.encode(rawBody).byteLength > MAX_TELEMETRY_BODY_BYTES) {
    const errorPayload: ApiErrorResponse = {
      code: "PAYLOAD_TOO_LARGE",
      error: `El cuerpo de telemetría excede el límite máximo de ${MAX_TELEMETRY_BODY_BYTES} bytes.`,
    };
    return c.json(errorPayload, 413);
  }

  let parsedJson: unknown;
  try {
    parsedJson = JSON.parse(rawBody);
  } catch {
    const errorPayload: ApiErrorResponse = {
      code: "INVALID_JSON",
      error: "El cuerpo debe ser un objeto JSON válido.",
    };
    return c.json(errorPayload, 400);
  }

  const validated = telemetryEventSchema.safeParse(parsedJson);
  if (!validated.success) {
    const errorPayload: ApiErrorResponse = {
      code: "INVALID_TELEMETRY_PAYLOAD",
      error:
        "Payload de telemetría inválido o con propiedades no permitidas (Zero-Code-Retention).",
    };
    return c.json(errorPayload, 400);
  }

  const result = await recordTelemetryEvent(c.env?.AUDIT_DB, validated.data);
  if (result.recorded) {
    return c.json(result, 201);
  }
  return c.json(result, 200);
});

app.get("/api/stats", async (c) => {
  const stats = await readTelemetryStats(c.env?.AUDIT_DB);
  return c.json(stats, 200);
});

app.all("/api/*", (c) => {
  const errorPayload: ApiErrorResponse = {
    code: "NOT_FOUND",
    error: "Ruta de API no encontrada.",
  };
  return c.json(errorPayload, 404);
});

app.onError((_error, c) => {
  const errorPayload: ApiErrorResponse = {
    code: "INTERNAL_ERROR",
    error: "Error interno del Worker.",
  };
  return c.json(errorPayload, 500);
});

export default app;
