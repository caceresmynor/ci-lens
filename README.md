# ci-lens

Estudio interactivo *Shift-Left* de pipelines CI/CD seguros por diseño (**Constructor + Auditor estático**) para **GitHub Actions**, **Azure Pipelines YAML** y **Dockerfiles**, desplegado en **Cloudflare Workers** (Static Assets + Hono) con **cero dependencias de red saliente** y política estricta **Zero PII / Zero-Code-Retention**.

> **Estado actual:** Fase 2 (`v0.2.0`) — Motor determinístico de auditoría estática en memoria (22 reglas mapeadas a OWASP Top 10 CI/CD + CWE con puntuación `0–100` y calificación `A+`–`F`), Constructor interactivo endurecido para GitHub Actions y Azure Pipelines (4 stacks × 7 *security gates*) conectado en tiempo real al auditor, y API mínima `/api/health`. Los parches *diff* y la exportación segura (SARIF, Markdown, JSON, CSV anti-CWE-1236 y PDF) llegan en Fase 3.

---

## Arquitectura

Todo el análisis estático, el cálculo de puntuación y la generación de pipelines endurecidos se ejecutan íntegramente en memoria con TypeScript puro (0 ms de red), sin enviar jamás el YAML o `Dockerfile` del usuario a servidores externos ni almacenarlo en bases de datos o cachés.

```mermaid
flowchart TD
    User["Desarrollador / Equipo DevSecOps"] -->|"YAML / Dockerfile (solo en memoria)"| UI["SPA React + Vite + Tailwind CSS"]

    subgraph Browser["Navegador (Ejecución local, cero persistencia)"]
        UI --> Guard["src/engine/inputGuard.ts\nZod + Máx. 64 KB / 1500 líneas\nDetector de formato"]
        Guard --> Auditor["src/engine/auditor.ts\n22 reglas lineales O(n)\n+ scoring.ts (0–100 / A+–F)"]
        UI --> Builder["src/engine/builder.ts\nConstructor Shift-Left\n(2 plataformas × 4 stacks × 7 gates)"]
        Builder -->|"Auditoría en vivo"| Auditor
        UI --> Samples["src/engine/samples.ts\n3 plantillas vulnerables"]
    end

    subgraph Edge["Cloudflare Workers (Static Assets + Hono)"]
        Assets["Static Assets + public/_headers\nCSP estricta, DENY, nosniff"]
        Worker["src/worker/index.ts (Hono)\nGET /api/health (v0.2.0)"]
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

## Modelo de Puntuación

El motor parte de **`100`** puntos y aplica descuentos determinísticos por severidad (acotado al rango `0–100`):

- **Crítico (`critical`):** `-25`
- **Alto (`high`):** `-15`
- **Medio (`medium`):** `-8`
- **Bajo (`low`):** `-4`
- **Informativo (`info`):** `0`

Calificaciones: **`A+`** (`95–100`), **`A`** (`90–94`), **`B`** (`80–89`), **`C`** (`70–79`), **`D`** (`60–69`), **`F`** (`< 60`).

---

## Catálogo de Reglas Estáticas (22 reglas)

Todas las reglas se ejecutan línea por línea en tiempo lineal $O(n)$ (libres de ReDoS), reportan la línea exacta, un extracto acotado (con redacción automática de literales secretos) y una recomendación de remediación accionable.

### GitHub Actions (`src/engine/rules/githubActionsRules.ts`)

| Regla | Severidad | OWASP CI/CD | CWE | Descripción |
| --- | --- | --- | --- | --- |
| `GHA-001` | `critical` | `CICD-SEC-4` | `CWE-829` | Uso riesgoso de `pull_request_target` (especialmente combinado con checkout de la referencia del PR). |
| `GHA-002` | `high` | `CICD-SEC-2` | `CWE-250` | Bloque `permissions:` top-level ausente o configurado como `permissions: write-all`. |
| `GHA-003` | `high` | `CICD-SEC-3` | `CWE-829` | Acciones de terceros en `uses:` sin fijar a commit SHA completo de 40 caracteres hexadecimales (o digest `@sha256:` en `docker://`). |
| `GHA-004` | `critical` | `CICD-SEC-4` | `CWE-78` | Inyección de comandos mediante expresiones no confiables (`pull_request.title`, `issue.title`, `comment.body`, `head_ref`, etc.) interpoladas en bloques `run:`. |
| `GHA-005` | `critical` | `CICD-SEC-6` | `CWE-798` | Secretos/tokens hardcodeados en `env:` o impresión de `${{ secrets.* }}` en salida estándar (`echo`/`printf`). |
| `GHA-006` | `high` | `CICD-SEC-3` | `CWE-829` | Descarga y ejecución remota sin verificación (`curl ... \| sh`, `wget ... \| bash`). |
| `GHA-007` | `medium` | `CICD-SEC-7` | `CWE-400` | Ausencia de `timeout-minutes` en la definición de un job. |
| `GHA-008` | `medium` | `CICD-SEC-7` | `CWE-250` | Uso de runners `self-hosted` sin garantía de aislamiento efímero o etiquetas de runner flotantes/obsoletas (`ubuntu-latest`, etc.). |

### Azure Pipelines YAML (`src/engine/rules/azurePipelinesRules.ts`)

| Regla | Severidad | OWASP CI/CD | CWE | Descripción |
| --- | --- | --- | --- | --- |
| `AZP-001` | `high` | `CICD-SEC-2` | `CWE-522` | `persistCredentials: true` o paso `checkout: self` sin deshabilitar explícitamente `persistCredentials: false`. |
| `AZP-002` | `critical` | `CICD-SEC-4` | `CWE-78` | Inyección de comandos al interpolar variables no confiables (`Build.SourceVersionMessage`, `System.PullRequest.SourceBranch`, `Build.RequestedFor`) en `script:`, `bash:` o `pwsh:`. |
| `AZP-003` | `critical` | `CICD-SEC-6` | `CWE-798` | Secretos, PATs o contraseñas en texto plano en `variables:` o impresos en scripts (`echo` / `Write-Host`). |
| `AZP-004` | `high` | `CICD-SEC-3` | `CWE-829` | Descarga y ejecución directa sin verificación (`curl \| sh`, `wget \| bash`, `Invoke-Expression` / `iex`). |
| `AZP-005` | `high` | `CICD-SEC-3` | `CWE-829` | Templates o repositorios en `resources.repositories` apuntando a ramas mutables (`@main`, `@master`, `@develop`, `refs/heads/...`) en lugar de tags inmutables o SHA. |
| `AZP-006` | `medium` | `CICD-SEC-4` | `CWE-754` | Uso de `continueOnError: true` en pasos o ausencia de `timeoutInMinutes` en el pipeline. |
| `AZP-007` | `medium` | `CICD-SEC-1` | `CWE-269` | Ausencia de `pool:` explícito o uso de imágenes `vmImage` flotantes/obsoletas (`ubuntu-latest`, `windows-2019`, etc.). |

### Dockerfile (`src/engine/rules/dockerfileRules.ts`)

| Regla | Severidad | OWASP CI/CD | CWE | Descripción |
| --- | --- | --- | --- | --- |
| `DOC-001` | `high` | `CICD-SEC-3` | `CWE-1104` | Instrucción `FROM` con etiqueta `:latest` o sin versión/digest fijado (excluye `scratch` y aliases de etapas previas). |
| `DOC-002` | `high` | `CICD-SEC-7` | `CWE-250` | Etapa final ejecutándose como `root` (sin `USER` no privilegiado o `USER root` / `USER 0`). |
| `DOC-003` | `critical` | `CICD-SEC-6` | `CWE-798` | Secretos o credenciales embebidos en instrucciones `ENV` o `ARG` (`PASSWORD`, `SECRET`, `TOKEN`, `API_KEY`, `PRIVATE_KEY`). |
| `DOC-004` | `high` | `CICD-SEC-3` | `CWE-829` | Uso de `ADD` con URL remota (`http://`, `https://`, `ftp://`) en lugar de `COPY` o descarga verificada por checksum. |
| `DOC-005` | `high` | `CICD-SEC-3` | `CWE-829` | Ejecución remota `curl \| sh` / `wget \| bash` o instalación/uso de `sudo` dentro de `RUN`. |
| `DOC-006` | `medium` | `CICD-SEC-7` | `CWE-732` | Permisos excesivos (`chmod 777` / `a+rwx`) en `RUN` o exposición de puertos administrativos sensibles (`EXPOSE 22` / `23`). |
| `DOC-007` | `low` | `CICD-SEC-7` | `CWE-693` | Ausencia de instrucción `HEALTHCHECK` válida en la etapa final. |

---

## Threat Model Inicial

| Amenaza | Superficie afectada | Impacto potencial | Mitigación implementada / planificada |
| --- | --- | --- | --- |
| **XSS en preview / export** | Renderizado de código YAML/Dockerfile, extractos de hallazgos y exportaciones | Ejecución de JavaScript arbitrario en el origen de la app | Cero `dangerouslySetInnerHTML` en todo el proyecto; renderizado declarativo de texto en React; CSP estricta (`default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'none'`) tanto en `public/_headers` como en respuestas `/api/*`. |
| **ReDoS en reglas regex sobre YAML malicioso** | Detector de formato y motor de 22 reglas estáticas sobre payloads construidos maliciosamente | Congelamiento del hilo del navegador o agotamiento de CPU en Worker | Corte previo en `inputGuard.ts` antes de analizar; prohibición de regex con cuantificadores anidados o *backtracking* exponencial; evaluación línea por línea en tiempo lineal $O(n)$ con entradas acotadas. |
| **Abuso por tamaño de payload (DoS)** | Editor del cliente y motor estático | Consumo excesivo de memoria/CPU en navegador o Worker | Validación Zod estricta en `src/engine/inputGuard.ts`: máximo **64 KB (`65 536` bytes UTF-8)** y **1500 líneas**, rechazo de payloads vacíos, bytes nulos (`\u0000`) y caracteres binarios de control. |
| **CSV / SARIF Injection** | Exportación de reportes de auditoría (Fase 3) | Ejecución de fórmulas maliciosas en hojas de cálculo (`=cmd\|...`, CWE-1236) o corrupción de archivos SARIF | Neutralización obligatoria de prefijos peligrosos (`=`, `+`, `-`, `@`, `\t`, `\r`) en celdas CSV y serialización SARIF v2.1.0 exclusivamente mediante objetos tipados y `JSON.stringify` sin concatenación manual de cadenas. |
| **Filtración o retención de código del usuario (Zero-Code-Retention / Zero PII)** | Red, logs, extractos de hallazgos o bindings de Cloudflare | Exposición de secretos internos, topología CI/CD o PII del usuario | Ningún YAML o `Dockerfile` se envía a terceros ni se guarda en disco, `localStorage`, cookies, KV o D1. Redacción automática de valores literales secretos en `snippet`, cero llamadas `fetch` salientes, `connect-src 'self'`, `Referrer-Policy: no-referrer` y sin bindings de persistencia en Fase 1–3. |

---

## Estructura del proyecto

```text
ci-lens/
├── .github/workflows/ci.yml            # CI con permisos mínimos y acciones fijadas por SHA
├── public/
│   ├── _headers                        # Cabeceras defensivas estrictas para Static Assets
│   └── favicon.svg
├── src/
│   ├── shared/
│   │   └── pipelineTypes.ts            # Contratos tipados (targets, stacks, gates, findings, OWASP, reportes)
│   ├── engine/
│   │   ├── rules/
│   │   │   ├── ruleHelpers.ts          # Utilidades lineales anti-ReDoS y redacción de secretos
│   │   │   ├── githubActionsRules.ts   # 8 reglas (GHA-001 a GHA-008)
│   │   │   ├── azurePipelinesRules.ts  # 7 reglas (AZP-001 a AZP-007)
│   │   │   └── dockerfileRules.ts      # 7 reglas (DOC-001 a DOC-007)
│   │   ├── inputGuard.ts               # Guardia Zod (64 KB / 1500 líneas), normalización y detector de formato
│   │   ├── scoring.ts                  # Puntaje determinístico 0–100 y calificación A+–F
│   │   ├── auditor.ts                  # Orquestador estático en memoria
│   │   ├── builder.ts                  # Constructor endurecido (GitHub Actions & Azure Pipelines)
│   │   ├── samples.ts                  # 3 plantillas vulnerables precargadas
│   │   └── *.test.ts                   # Suites Vitest (inputGuard, samples, auditor, builder)
│   ├── components/
│   │   ├── ScoreCard.tsx               # Tarjeta de puntaje, severidades y píldoras OWASP CI/CD
│   │   ├── FindingsList.tsx            # Lista de hallazgos filtrable con snippet y remediación
│   │   └── BuilderPanel.tsx            # Constructor interactivo + barra de auditoría en vivo
│   ├── worker/
│   │   ├── middleware/
│   │   │   └── securityHeaders.ts      # Cabeceras defensivas para /api/*
│   │   ├── index.ts                    # API Hono mínima (GET /api/health v0.2.0)
│   │   └── index.test.ts
│   ├── App.tsx                         # Shell móvil-primero (Auditor + Constructor)
│   ├── index.css
│   └── main.tsx
├── AGENTS.md                           # Reglas de ingeniería y seguridad Shift-Left
├── vite.config.ts
├── vitest.config.ts
└── wrangler.jsonc                      # Configuración Cloudflare Workers + Static Assets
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

- **Fase 1 (`v0.1.0` — completada):** Base del proyecto, contratos tipados, guardia defensiva de entrada (`64 KB` / `1500` líneas), plantillas vulnerables precargadas, `/api/health`, UI base móvil-primero y CI endurecido.
- **Fase 2 (`v0.2.0` — actual):** Motor determinístico de 22 reglas OWASP Top 10 CI/CD + CWE con puntuación (`0–100`, `A+`–`F`) y Constructor interactivo en vivo (GitHub Actions + Azure Pipelines × 4 stacks × 7 *security gates*) autoconsistente con el auditor.
- **Fase 3:** Parches *diff* línea por línea y exportación segura (SARIF v2.1.0, Markdown, JSON, CSV anti-CWE-1236 y PDF).
- **Fase 4:** Telemetría agregada estrictamente anónima y protecciones opcionales en Cloudflare (sujetas a gobernanza Zero PII / Zero-Code-Retention).
