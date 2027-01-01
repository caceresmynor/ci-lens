# AGENTS.md — Reglas de Ingeniería y Seguridad para `ci-lens` (`v1.1.0`)

Este archivo define las reglas obligatorias de arquitectura, seguridad *Shift-Left*, privacidad, identidad visual y flujo de trabajo para agentes de IA y colaboradores humanos que trabajen en `ci-lens`.

## 1. Visión y Arquitectura

`ci-lens` es un estudio interactivo *Shift-Left* de pipelines CI/CD seguros por diseño (Constructor + Auditor estático para **GitHub Actions**, **Azure Pipelines YAML** y **Dockerfiles**), desplegado en **Cloudflare Workers** (Static Assets + Hono) con soporte bilingüe completo **Español / Inglés (`ES / EN`)**.

- **Frontend (`src/`)**: Vite + React 19 + TypeScript estricto + Tailwind CSS v4 + Lucide icons + `@cloudflare/vite-plugin`.
- **Contratos compartidos (`src/shared/`)**: Tipos puros de TypeScript sin dependencias de DOM ni del runtime de Workers (`pipelineTypes.ts`, incluyendo `Locale = 'es' | 'en'`).
- **Arquitectura i18n (`src/i18n/`)**: Diccionarios estrictamente tipados con 0 dependencias (`messages.ts`, `ruleTranslations.ts`, `index.ts`, `I18nContext.tsx`) con detección automática (`navigator.language`) y paridad en tiempo de compilación sobre las 22 reglas y parches `diff`.
- **Motor estático (`src/engine/`)**: Capa defensiva de entrada (`inputGuard.ts`), 22 reglas lineales OWASP CI/CD (`rules/`), puntaje determinístico (`scoring.ts`), orquestador (`auditor.ts`), parches *unified diff* (`patches.ts`), constructor endurecido (`builder.ts`) y plantillas vulnerables (`samples.ts`).
- **Exportadores (`src/utils/exporters.ts`)**: 5 salidas bilingües con 0 dependencias (SARIF 2.1.0, Markdown, JSON, CSV anti-CWE-1236 y PDF).
- **API Edge (`src/worker/`)**: Aplicación Hono montada en `/api/*` (`run_worker_first: ["/api/*"]` en `wrangler.jsonc`) exponiendo `GET /api/health`, `POST /api/telemetry` y `GET /api/stats`.

## 2. Reglas de Seguridad No Negociables

### 2.1 Prohibición absoluta de llamadas HTTP salientes
- **Cero dependencias de red saliente**: Ni el Worker (`src/worker/`) ni el motor (`src/engine/`) ni los exportadores (`src/utils/`) ni el módulo i18n (`src/i18n/`) ni el frontend (`src/`) pueden invocar `fetch()` hacia dominios externos, APIs de terceros, telemetría externa, CDNs ni servicios de IA.
- La directiva `connect-src 'self'` en `public/_headers` y en el middleware de seguridad de Hono debe mantenerse estricta.

### 2.2 Política estricta Zero PII y Zero-Code-Retention
- **Nunca persistir código del usuario**: Ningún YAML de GitHub Actions, YAML de Azure Pipelines ni `Dockerfile` pegado o generado por el usuario puede almacenarse en bases de datos, KV, R2, `localStorage`, cookies, cachés ni logs del Worker. (La única clave permitida en `localStorage` es `ci-lens-lang`, que almacena exclusivamente el enum cerrado `'es' | 'en'` de idioma de interfaz).
- **Cero PII**: Nunca registrar ni devolver direcciones IP (`CF-Connecting-IP`), `User-Agent`, `Authorization`, cookies, tokens o secretos detectados dentro de archivos del usuario.
- **Telemetría estrictamente agregada (`POST /api/telemetry`)**:
  - Solo acepta métricas numéricas y enums cerrados validados mediante `telemetryEventSchema` (Zod `.strict()`) con límite duro de cuerpo de **2048 bytes**.
  - Debe rechazar con `400` cualquier propiedad no declarada (`yaml`, `code`, `content`, `snippet`, `filename`, etc.) y cualquier `topRuleId` fuera de las 22 reglas cerradas.
- Las respuestas de error deben ser estructuradas y genéricas, nunca exponer *stack traces* ni detalles internos del entorno.

### 2.3 Protección contra DoS, ReDoS y XSS
- **Guardia de entrada obligatoria (`src/engine/inputGuard.ts`)**:
  - Todo contenido de pipeline debe pasar por validación Zod y límites estrictos antes de cualquier análisis: máximo **64 KB (`65 536` bytes UTF-8)** y máximo **1500 líneas**.
  - Rechazar payloads vacíos, bytes nulos (`\u0000`) y caracteres de control binarios no válidos.
  - Normalizar saltos de línea (`\r\n` y `\r` → `\n`) de forma determinista.
- **Reglas libres de ReDoS**:
  - Prohibido escribir expresiones regulares con cuantificadores anidados o *backtracking* catastrófico sobre líneas arbitrarias de YAML/Dockerfile.
  - Mantener escaneo línea por línea en tiempo lineal $O(n)$ con patrones acotados.
- **Renderizado y exportación seguros**:
  - **Cero `dangerouslySetInnerHTML`** en toda la base de código.
  - Neutralizar inyección de fórmulas CSV (**CWE-1236**: `=`, `+`, `-`, `@`, `\t`, `\r`, incluso tras espacios/controles iniciales) y serializar JSON/SARIF estrictamente con `JSON.stringify` tipado.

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

## 4. Gobernanza de Bindings de Cloudflare (`v1.1.0`)

- **Nunca introducir bindings silenciosamente** (KV, R2, Queues, Durable Objects, Turnstile, secretos, AI, etc.). Todo binding debe documentarse en `README.md` (Arquitectura y Threat Model) y `AGENTS.md`, declararse explícitamente en `src/worker/env.ts` y degradar limpiamente en desarrollo local y PR Previews (`"previews": {}` en `wrangler.jsonc`).
- **Binding opcional aprobado (`src/worker/env.ts`):**
  - `AUDIT_DB` (`D1Database`, opcional): almacena exclusivamente métricas numéricas agregadas y categorías cerradas en la tabla `ci_telemetry` (`migrations/0001_initial_telemetry.sql`) para el panel de **Pulso comunitario / Community Pulse** (`GET /api/stats`). **Nunca** almacena YAML, Dockerfiles, nombres de archivo, snippets, direcciones IP ni `User-Agent`.
  - En ausencia del binding o si la migración no se ha aplicado, `POST /api/telemetry` responde `200` (`{ recorded: false, reason: "telemetry_disabled" }`) y `GET /api/stats` responde `200` (`{ enabled: false, ... }`) sin afectar la experiencia local en 0 ms.
  - En `wrangler.jsonc`, los bindings de producción de D1 y `"previews": {}` vacío deben preservarse intactos para aislar PR Previews de la base de producción.

## Brand & UI Tokens (Suite Contract)

`ci-lens` comparte identidad visual formalizada con toda la suite *lens* (como `header-lens`):

- **Modo visual:** *Dark-first* exclusivo en pantalla (sin selector de tema claro/oscuro), preservando la hoja `@media print` en paleta clara de alto contraste en `src/index.css` para exportación ejecutiva a PDF.
- **Variables CSS obligatorias en `:root` (`src/index.css`):**
  - Superficies: `--bg-canvas: #090d0f`, `--bg-surface: #0f1519`, `--bg-elevated: #0b1013`
  - Bordes: `--border-subtle: #1e2930`, `--border-hover: #2d3d47`
  - Texto: `--text-primary: #f1f5f9`, `--text-secondary: #94a3b8`, `--text-muted: #64748b`
  - Acentos semánticos: `--accent-primary: #10b981`, `--accent-hover: #059669`, `--accent-warn: #f59e0b`, `--accent-danger: #f43f5e`, `--accent-info: #38bdf8`
- **Header estándar de la suite:** a la izquierda, ícono enmarcado + `ci-lens` + versión `v1.1.0` en monoespaciado; a la derecha, selector compacto **`ES | EN`** y el indicador de estado de `/api/health`, diseñado para no desbordarse en pantallas móviles desde `360 px`.
- **Footer estándar de la suite:** incluye `ci-lens v1.1.0`, indicador de estado de telemetría D1 y fila discreta de ecosistema centralizada en `src/config/suiteLinks.ts` con enlaces accesibles (`target="_blank" rel="noopener noreferrer"`) a **Mynor Cáceres · Hub** (`https://caceresmynor-hub.caceresmynor.workers.dev/`), `header-lens` (`https://header-lens.caceresmynor.workers.dev/`), `cert-sim` (`https://cert-sim.caceresmynor.workers.dev/`) y el repositorio en GitHub (`https://github.com/caceresmynor/ci-lens`).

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
