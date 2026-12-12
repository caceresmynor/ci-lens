# ci-lens

Estudio interactivo *Shift-Left* de pipelines CI/CD seguros por diseño (**Constructor + Auditor estático**) para **GitHub Actions**, **Azure Pipelines YAML** y **Dockerfiles**, desplegado en **Cloudflare Workers** (Static Assets + Hono) con **cero dependencias de red saliente** y política estricta **Zero PII / Zero-Code-Retention**.

> **Estado actual:** Fase 1 (`v0.1.0`) — Base arquitectónica, contratos tipados, guardia defensiva de entrada (`inputGuard`), 3 plantillas vulnerables precargadas, endpoint `/api/health`, cabecera defensiva estricta e interfaz base móvil-primero. El motor de reglas estáticas y el constructor en vivo llegan en Fase 2.

---

## Arquitectura

Todo el análisis estático y la validación defensiva se ejecutan con código TypeScript puro, sin enviar jamás el YAML o `Dockerfile` del usuario a servicios externos ni almacenarlo en servidores o bases de datos.

```mermaid
flowchart TD
    User["Desarrollador / Equipo DevSecOps"] -->|"YAML / Dockerfile (solo en memoria)"| UI["SPA React + Vite + Tailwind CSS"]

    subgraph Browser["Navegador (Ejecución local, cero persistencia)"]
        UI --> Guard["src/engine/inputGuard.ts\nZod + Máx. 64 KB / 1500 líneas\nDetector de formato"]
        UI --> Samples["src/engine/samples.ts\n3 plantillas vulnerables"]
        UI -.->|"Fase 2"| Engine["Motor de reglas estáticas\ny Constructor seguro"]
    end

    subgraph Edge["Cloudflare Workers (Static Assets + Hono)"]
        Assets["Static Assets + public/_headers\nCSP estricta, DENY, nosniff"]
        Worker["src/worker/index.ts (Hono)\nGET /api/health"]
        SecMW["securityHeaders middleware"]
        Worker --> SecMW
    end

    UI -->|"GET /api/health (mismo origen)"| Worker
    User -->|"HTTPS"| Assets
    Edge -.->|"BLOQUEADO por diseño\n0 llamadas salientes · 0 D1/KV"| External["Internet / Terceros"]
```

### Stack técnico

- **Frontend:** Vite + React 19 + TypeScript estricto + Tailwind CSS v4 + Lucide React
- **Edge & Empaquetado:** Cloudflare Workers (Static Assets) + Hono + `@cloudflare/vite-plugin` + Wrangler
- **Validación y pruebas:** Zod v4 + Vitest
- **Política de código:** Cero `any`, cero `@ts-ignore`, cero `@ts-expect-error`, cero `dangerouslySetInnerHTML`

---

## Threat Model Inicial

| Amenaza | Superficie afectada | Impacto potencial | Mitigación implementada / planificada |
| --- | --- | --- | --- |
| **XSS en preview / export** | Renderizado de código YAML/Dockerfile, mensajes de hallazgos y exportaciones | Ejecución de JavaScript arbitrario en el origen de la app | Cero `dangerouslySetInnerHTML` en todo el proyecto; renderizado declarativo de texto en React; CSP estricta (`default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'none'`) tanto en `public/_headers` como en respuestas `/api/*`. |
| **ReDoS en reglas regex sobre YAML malicioso** | Detector de formato y motor de reglas estáticas sobre payloads construidos maliciosamente | Congelamiento del hilo del navegador o agotamiento de CPU en Worker | Corte previo en `inputGuard.ts` antes de analizar; prohibición de regex con cuantificadores anidados o *backtracking* exponencial; evaluación línea por línea en tiempo lineal $O(n)$ con entradas acotadas. |
| **Abuso por tamaño de payload (DoS)** | Editor del cliente y futuros endpoints de análisis | Consumo excesivo de memoria/CPU en navegador o Worker | Validación Zod estricta en `src/engine/inputGuard.ts`: máximo **64 KB (`65 536` bytes UTF-8)** y **1500 líneas**, rechazo de payloads vacíos, bytes nulos (`\u0000`) y caracteres binarios de control. |
| **CSV / SARIF Injection** | Exportación de reportes de auditoría (Fase 3) | Ejecución de fórmulas maliciosas en hojas de cálculo (`=cmd\|...`) o corrupción de archivos SARIF | Neutralización obligatoria de prefijos peligrosos (`=`, `+`, `-`, `@`, `\t`, `\r`) en celdas CSV y serialización SARIF v2.1.0 exclusivamente mediante objetos tipados y `JSON.stringify` sin concatenación manual de cadenas. |
| **Filtración o retención de código del usuario (Zero-Code-Retention / Zero PII)** | Red, logs, almacenamiento del navegador o bindings de Cloudflare | Exposición de secretos internos, topología CI/CD o PII del usuario | Ningún YAML o `Dockerfile` se envía a terceros ni se guarda en disco, `localStorage`, cookies, KV o D1. Cero llamadas `fetch` salientes, `connect-src 'self'`, `Referrer-Policy: no-referrer` y sin bindings de persistencia en Fase 1–3. |

---

## Estructura del proyecto

```text
ci-lens/
├── .github/workflows/ci.yml        # CI con permisos mínimos y acciones fijadas por SHA
├── public/
│   ├── _headers                    # Cabeceras defensivas estrictas para Static Assets
│   └── favicon.svg
├── src/
│   ├── shared/
│   │   └── pipelineTypes.ts        # Contratos tipados (targets, stacks, gates, findings, reportes)
│   ├── engine/
│   │   ├── inputGuard.ts           # Guardia Zod (64 KB / 1500 líneas), normalización y detector de formato
│   │   ├── inputGuard.test.ts
│   │   ├── samples.ts              # 3 plantillas vulnerables (GitHub Actions, Azure Pipelines, Dockerfile)
│   │   └── samples.test.ts
│   ├── worker/
│   │   ├── middleware/
│   │   │   └── securityHeaders.ts  # Cabeceras defensivas para /api/*
│   │   ├── index.ts                # API Hono mínima (GET /api/health)
│   │   └── index.test.ts
│   ├── App.tsx                     # Interfaz móvil-primero (Constructor + Auditor)
│   ├── index.css
│   └── main.tsx
├── AGENTS.md                       # Reglas de ingeniería y seguridad Shift-Left
├── vite.config.ts
├── vitest.config.ts
└── wrangler.jsonc                  # Configuración Cloudflare Workers + Static Assets
```

---

## Desarrollo local y verificación

Requisitos: **Node.js 22+** y **npm 10+**.

```bash
# Instalar dependencias
npm install

# Desarrollo local (Vite + Cloudflare Workers runtime)
npm run dev

# Puertas de calidad obligatorias
npm run typecheck
npm test
npm run build
npm audit --audit-level=high
npx wrangler deploy --dry-run
```

---

## Hoja de ruta

- **Fase 1 (actual — `v0.1.0`):** Base del proyecto, contratos tipados, guardia defensiva de entrada (`64 KB` / `1500` líneas), plantillas vulnerables precargadas, `/api/health`, UI base móvil-primero y CI endurecido.
- **Fase 2:** Motor de reglas estáticas OWASP Top 10 CI/CD + CWE con puntuación (`0–100`, `A+`–`F`) y Constructor interactivo en vivo por stack y *security gates*.
- **Fase 3:** Exportación segura (SARIF v2.1.0, Markdown, CSV anti-inyección) y vista de remediación línea por línea.
- **Fase 4:** Telemetría agregada estrictamente anónima y protecciones opcionales en Cloudflare (sujetas a gobernanza Zero PII / Zero-Code-Retention).
