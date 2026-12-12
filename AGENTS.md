# AGENTS.md — Reglas de Ingeniería y Seguridad para `ci-lens`

Este archivo define las reglas obligatorias de arquitectura, seguridad *Shift-Left*, privacidad y flujo de trabajo para agentes de IA y colaboradores humanos que trabajen en `ci-lens`.

## 1. Visión y Arquitectura

`ci-lens` es un estudio interactivo *Shift-Left* de pipelines CI/CD seguros por diseño (Constructor + Auditor estático para **GitHub Actions**, **Azure Pipelines YAML** y **Dockerfiles**), desplegado en **Cloudflare Workers** (Static Assets + Hono).

- **Frontend (`src/`)**: Vite + React + TypeScript estricto + Tailwind CSS + Lucide icons + `@cloudflare/vite-plugin`.
- **Contratos compartidos (`src/shared/`)**: Tipos puros de TypeScript sin dependencias de DOM ni del runtime de Workers.
- **Motor estático (`src/engine/`)**: Capa defensiva de entrada (`inputGuard.ts`), plantillas vulnerables (`samples.ts`) y, en fases posteriores, reglas estáticas y generador seguro. Debe ejecutarse de forma determinista tanto en navegador como en Worker/Vitest.
- **API Edge (`src/worker/`)**: Aplicación Hono mínima montada en `/api/*` (`run_worker_first: ["/api/*"]` en `wrangler.jsonc`).

## 2. Reglas de Seguridad No Negociables

### 2.1 Prohibición absoluta de llamadas HTTP salientes
- **Cero dependencias de red saliente**: Ni el Worker (`src/worker/`) ni el motor (`src/engine/`) ni el frontend (`src/`) pueden invocar `fetch()` hacia dominios externos, APIs de terceros, telemetría externa, CDNs ni servicios de IA.
- La directiva `connect-src 'self'` en `public/_headers` y en el middleware de seguridad de Hono debe mantenerse estricta.

### 2.2 Política estricta Zero PII y Zero-Code-Retention
- **Nunca persistir código del usuario**: Ningún YAML de GitHub Actions, YAML de Azure Pipelines ni `Dockerfile` pegado o generado por el usuario puede almacenarse en bases de datos, KV, R2, `localStorage`, cookies, cachés ni logs del Worker.
- **Cero PII**: Nunca registrar ni devolver direcciones IP (`CF-Connecting-IP`), `User-Agent`, `Authorization`, cookies, tokens o secretos detectados dentro de archivos del usuario.
- Las respuestas de error deben ser estructuradas y genéricas, nunca exponer *stack traces* ni detalles internos del entorno.

### 2.3 Protección contra DoS, ReDoS y XSS
- **Guardia de entrada obligatoria (`src/engine/inputGuard.ts`)**:
  - Todo contenido de pipeline debe pasar por validación Zod y límites estrictos antes de cualquier análisis: máximo **64 KB (`65 536` bytes UTF-8)** y máximo **1500 líneas**.
  - Rechazar payloads vacíos, bytes nulos (`\u0000`) y caracteres de control binarios no válidos.
  - Normalizar saltos de línea (`\r\n` y `\r` → `\n`) de forma determinista.
- **Reglas libres de ReDoS**:
  - Prohibido escribir expresiones regulares con cuantificadores anidados o *backtracking* catastrófico sobre líneas arbitrarias de YAML/Dockerfile.
  - Preferir escaneo línea por línea en tiempo lineal $O(n)$ con patrones acotados.
- **Renderizado y exportación seguros**:
  - **Cero `dangerouslySetInnerHTML`** en toda la base de código.
  - Al exportar reportes (CSV/SARIF/Markdown en fases posteriores), neutralizar inyección de fórmulas CSV (`=`, `+`, `-`, `@`, `\t`, `\r`) y serializar JSON/SARIF estrictamente con `JSON.stringify` validado por esquema.

### 2.4 Cabeceras defensivas
- `public/_headers` y el middleware `src/worker/middleware/securityHeaders.ts` deben mantener:
  - `Content-Security-Policy` estricta (`default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'`)
  - `X-Content-Type-Options: nosniff`
  - `X-Frame-Options: DENY`
  - `Referrer-Policy: no-referrer`
  - `Permissions-Policy` restrictiva.

## 3. Estándares de Código (TypeScript Estricto)

- Mantener activos `strict: true`, `noUncheckedIndexedAccess: true`, `noImplicitOverride: true`, `exactOptionalPropertyTypes: true`, `noUnusedLocals: true` y `noUnusedParameters: true`.
- **Prohibiciones absolutas** en todo `src/`:
  - Cero `any`
  - Cero `@ts-ignore`
  - Cero `@ts-expect-error`
  - Cero `dangerouslySetInnerHTML`
- Usar `unknown` + esquemas Zod o *type guards* explícitos en todas las fronteras de entrada/salida.
- Mantener separados los entornos de tipos (`tsconfig.app.json`, `tsconfig.worker.json`, `tsconfig.node.json`).

## 4. Gobernanza de Bindings de Cloudflare

- **Fase 1–3**: Prohibido añadir bindings de D1, KV, R2, Turnstile, Queues, Durable Objects o secretos. `wrangler.jsonc` debe mantenerse limpio con `"previews": {}`.
- **Fase 4 (futura)**: Cualquier binding opcional futuro requerirá documentación explícita en `README.md` (Arquitectura y Threat Model) y `AGENTS.md`, degradación limpia en local/previews y cumplimiento estricto de Zero PII / Zero-Code-Retention.

## 5. Flujo Git y Puertas de Calidad

- **Nunca hacer push directo a `main`**. Trabajar siempre en ramas dedicadas (`feat/...`, `fix/...`, `docs/...`) y abrir Pull Request hacia `main`.
- Fijar todas las acciones de GitHub Actions en `.github/workflows/` por SHA completo de commit (40 caracteres) y mantener permisos mínimos (`contents: read`).
- **Verificación obligatoria antes de cada commit/PR**:
  ```bash
  npm run typecheck
  npm test
  npm run build
  npm audit --audit-level=high
  npx wrangler deploy --dry-run
  ```
