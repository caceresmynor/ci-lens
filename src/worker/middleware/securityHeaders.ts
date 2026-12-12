import type { MiddlewareHandler } from "hono";

export const API_SECURITY_HEADERS: Readonly<Record<string, string>> = {
  "Content-Security-Policy":
    "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "DENY",
  "Referrer-Policy": "no-referrer",
  "Permissions-Policy":
    "accelerometer=(), camera=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), payment=(), usb=()",
  "Cache-Control": "no-store",
};

export const securityHeadersMiddleware: MiddlewareHandler = async (c, next) => {
  await next();
  for (const [header, value] of Object.entries(API_SECURITY_HEADERS)) {
    c.header(header, value);
  }
};
