import { Hono } from "hono";
import {
  SERVICE_NAME,
  SERVICE_VERSION,
  type ApiErrorResponse,
  type HealthResponse,
} from "../shared/pipelineTypes";
import { securityHeadersMiddleware } from "./middleware/securityHeaders";

export const app = new Hono();

app.use("/api/*", securityHeadersMiddleware);

app.get("/api/health", (c) => {
  const payload: HealthResponse = {
    status: "ok",
    service: SERVICE_NAME,
    version: SERVICE_VERSION,
  };
  return c.json(payload, 200);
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
