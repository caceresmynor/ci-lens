# ci-lens

Estudio interactivo *Shift-Left* de pipelines CI/CD seguros por diseño (**Constructor + Auditor estático**) para **GitHub Actions**, **Azure Pipelines YAML** y **Dockerfiles**, desplegado en **Cloudflare Workers** (Static Assets + Hono) con **cero dependencias de red saliente** y política estricta **Zero PII / Zero-Code-Retention**.

> **Versión actual:** **`v1.1.0`** — Soporte bilingüe completo **Español / Inglés (`ES / EN`)** con 0 dependencias y detección automática del navegador, identidad visual formalizada (*Suite Contract* dark-first + PDF claro), motor determinístico de 22 reglas OWASP Top 10 CI/CD + CWE, Constructor interactivo endurecido (2 plataformas × 4 stacks × 7 *security gates*), parches `diff` accionables, 5 formatos de exportación segura (SARIF 2.1.0, Markdown, JSON, CSV anti-CWE-1236 y PDF) y telemetría agregada opcional **Zero-PII / Zero-Code-Retention** en **Cloudflare D1**.

---

## Arquitectura

Todo el análisis estático, la internacionalización (`ES / EN`), la generación de parches `diff`, la construcción de pipelines y la exportación de reportes se ejecutan íntegramente en memoria con TypeScript puro (0 ms de red). Opcionalmente, cuando el binding `AUDIT_DB` de Cloudflare D1 está aprovisionado, el cliente envía únicamente métricas numéricas y categorías cerradas (sin código fuente ni PII) para alimentar el panel de **Pulso comunitario / Community Pulse**.

```mermaid
flowchart TD
    User["Desarrollador / Equipo DevSecOps"] -->|"YAML / Dockerfile (solo en memoria)"| UI["SPA React + Vite + Tailwind CSS\nSuite Contract UI · ES | EN"]

    subgraph Browser["Navegador (Ejecución local, cero persistencia de código)"]
        UI <--> I18n["src/i18n/\nDiccionarios tipados ES/EN (0 deps)\n22 reglas + parches + UI + exportadores"]
        UI --> Guard["src/engine/inputGuard.ts\nZod + Máx. 64 KB / 1500 líneas\nDetector de formato"]
        Guard --> Auditor["src/engine/auditor.ts\n22 reglas lineales O(n)\n+ scoring.ts (0–100 / A+–F)"]
        Auditor --> Patches["src/engine/patches.ts\nParches unified diff (22 reglas)"]
        Auditor --> Exporters["src/utils/exporters.ts\nSARIF 2.1.0 · MD · JSON · CSV (anti-CWE-1236) · PDF"]
        UI --> Builder["src/engine/builder.ts\nConstructor Shift-Left\n(2 plataformas × 4 stacks × 7 gates)"]
        Builder -->|"Auditoría en vivo"| Auditor
        UI --> Samples["src/engine/samples.ts\n3 plantillas vulnerables"]
    end

    subgraph Edge["Cloudflare Edge (WAF + Workers Static Assets + Hono)"]
        WAF["Cloudflare WAF\nRate Limiting sobre /api/telemetry"]
        Assets["Static Assets + public/_headers\nCSP estricta, DENY, nosniff"]
        Worker["src/worker/index.ts (Hono v1.1.0)\nGET /api/health\nPOST /api/telemetry (Zod .strict(), <=2 KB)\nGET /api/stats"]
        SecMW["securityHeaders middleware"]
        D1[("Cloudflare D1 opcional\nAUDIT_DB · ci_telemetry\nSolo métricas numéricas y enums cerrados")]
        WAF --> Assets
        WAF --> Worker
        Worker --> SecMW
        Worker -->|"Opcional · degradación limpia"| D1
    end

    UI -->|"Mismo origen (/api/health, /api/stats, /api/telemetry)"| WAF
    User -->|"HTTPS"| WAF
    Edge -.->|"BLOQUEADO por diseño\n0 llamadas salientes"| External["Internet / Terceros"]
```

### Stack técnico

- **Frontend:** Vite + React 19 + TypeScript estricto + Tailwind CSS v4 + Lucide React + i18n tipado `ES / EN` (0 deps)
- **Edge & Empaquetado:** Cloudflare Workers (Static Assets) + Hono + `@cloudflare/vite-plugin` + Wrangler + Cloudflare D1 (opcional)
- **Validación y pruebas:** Zod v4 + Vitest
- **Política de código:** Cero `any`, cero `@ts-ignore`, cero `@ts-expect-error`, cero `dangerouslySetInnerHTML`, cero librerías externas de exportación/i18n y cero llamadas HTTP salientes

---

## Soporte Bilingüe (`ES / EN`) e Identidad Visual (`v1.1.0`)

- **Bilingüe de punta a punta (`src/i18n/`):** Selector instantáneo **`ES | EN`** en la cabecera con detección automática (`localStorage.getItem('ci-lens-lang')` con respaldo en `navigator.language`: `es*` → `es`, resto → `en`) y sincronización de `<html lang>` y `<title>`. Traduce en tiempo real toda la interfaz, los títulos/mensajes/remediaciones de las **22 reglas**, los **22 parches `diff`** (conservando intactos `ruleId`, `CICD-SEC-*` y `CWE-*`), los comentarios descriptivos del YAML generado en el **Constructor** y los reportes exportados (**SARIF 2.1.0**, **Markdown**, **CSV** y **PDF**).
- **Identidad visual formalizada (*Suite Contract*):** Diseño *dark-first* (sin interruptor de tema claro/oscuro, manteniendo `@media print` claro para PDF) gobernado por tokens CSS compartidos en `:root` (`--bg-canvas: #090d0f`, `--bg-surface: #0f1519`, `--bg-elevated: #0b1013`, `--border-subtle: #1e2930`, `--border-hover: #2d3d47`, `--text-primary: #f1f5f9`, `--text-secondary: #94a3b8`, `--text-muted: #64748b`, `--accent-primary: #10b981`, `--accent-hover: #059669`, `--accent-warn: #f59e0b`, `--accent-danger: #f43f5e`, `--accent-info: #38bdf8`), cabecera responsiva desde `360 px` y pie de ecosistema centralizado en `src/config/suiteLinks.ts`.

---

## Suite DevSecOps / Open-Source

`ci-lens` forma parte de una suite de herramientas *Shift-Left* y aprendizaje técnico con arquitectura *zero-backend* / *Zero-PII* desplegada en Cloudflare Workers:

| Proyecto | Rol en la suite | Enlace |
| --- | --- | --- |
| **`caceresmynor-hub`** | Hub personal y portafolio de ingeniería & ciberseguridad (**Mynor Cáceres · Hub**) | https://caceresmynor-hub.caceresmynor.workers.dev/ |
| **`ci-lens`** | Estudio *Shift-Left* (Constructor + Auditor estático) para GitHub Actions, Azure Pipelines y Dockerfiles | Repositorio actual |
| **`header-lens`** | Auditor interactivo de cabeceras HTTP defensivas (`CSP`, `HSTS`, `Permissions-Policy`, etc.) | https://header-lens.caceresmynor.workers.dev/ |
| **`cert-sim`** | Simulador interactivo de certificaciones técnicas y práctica enfocada | https://cert-sim.caceresmynor.workers.dev/ |

---

## Exportación segura (5 formatos, 0 dependencias)

Desde la tarjeta de resultados del **Auditor** puedes exportar el reporte sin salir del navegador:

| Formato | Extensión | Uso principal | Controles de seguridad integrados |
| --- | --- | --- | --- |
| **SARIF 2.1.0** | `.sarif` | GitHub Code Scanning y Azure DevOps Advanced Security | Esquema oficial `sarif-2.1.0.json`, reglas deduplicadas con `helpUri`/tags OWASP + CWE, mapeo de `level` (`error`/`warning`/`note`) y `region.startLine`. |
| **Markdown** | `.md` | Pull Requests, Issues y Jira | Escapado estricto de pipes (`\|`), saltos de línea (`<br>`) y *code fences* (` ``` `) para evitar inyección de formato; incluye parches `diff`. |
| **JSON** | `.json` | Integración automatizada y evidencia auditable | Serialización estricta de `AuditReport` con `JSON.stringify`, sin incluir nunca el código fuente completo del usuario (**Zero-Code-Retention**). |
| **CSV (Excel)** | `.csv` | Hojas de cálculo y tableros ejecutivos | UTF-8 BOM (`\uFEFF`), escapado RFC 4180 y **protección anti-CSV Formula Injection (CWE-1236)** prefijando `'` ante `=`, `+`, `-`, `@`, `\t` o `\r` (incluso tras espacios o controles iniciales). |
| **PDF** | Impresión | Reporte ejecutivo listo para compartir | `window.print()` + hoja `@media print` en paleta clara de alto contraste, ocultando controles/editor y aplicando `break-inside: avoid` por hallazgo. |

### Integración real de `.sarif` con GitHub Code Scanning

El archivo `ci-lens-*.sarif` exportado cumple **SARIF 2.1.0** y puede subirse directamente a la pestaña **Security → Code scanning alerts** de GitHub:

```yaml
name: Upload ci-lens SARIF
on:
  push:
    branches: [main]

permissions:
  contents: read
  security-events: write

jobs:
  upload-sarif:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - name: Checkout
        uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4

      - name: Subir reporte SARIF de ci-lens
        uses: github/codeql-action/upload-sarif@ce28f5bb42b7a9f2c824e633a3f6ee835bab6858 # v3
        with:
          sarif_file: ci-lens-github-actions-report.sarif
          category: ci-lens
```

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

## Catálogo de Reglas Estáticas (22 reglas + 22 parches `diff`)

Todas las reglas se ejecutan línea por línea en tiempo lineal $O(n)$ (libres de ReDoS), reportan la línea exacta, un extracto acotado (con redacción automática de literales secretos), un parche `diff` contextualizado (`src/engine/patches.ts`) y una recomendación de remediación accionable.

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

## Threat Model (`v1.0.0`)

| Amenaza | Superficie afectada | Impacto potencial | Mitigación implementada |
| --- | --- | --- | --- |
| **XSS en preview / export** | Renderizado de código YAML/Dockerfile, extractos `snippet`, parches `diff` y exportaciones | Ejecución de JavaScript arbitrario en el origen de la app | Cero `dangerouslySetInnerHTML` en todo el proyecto; renderizado declarativo de texto en React; CSP estricta (`default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'none'`) en `public/_headers` y middleware `/api/*`. |
| **CSV Formula Injection (`CWE-1236`)** | Exportación `.csv` consumida en Microsoft Excel / LibreOffice Calc / Google Sheets | Ejecución de fórmulas o comandos DDE (`=cmd\|' /C calc'!A0`, `+1+1`, `-2+3`, `@SUM(...)`, `\t=1+1`, espacios previos a `=`) | `sanitizeCsvCell()` en `src/utils/exporters.ts` inspecciona tanto el primer carácter como el primer carácter no-espacio/no-control en tiempo lineal y prefija comilla simple (`'`) ante cualquier `=`, `+`, `-`, `@`, `\t` o `\r`, junto con UTF-8 BOM y escapado RFC 4180. |
| **SARIF / Markdown Injection** | Exportación `.sarif` y `.md` con fragmentos no confiables | Corrupción de alertas Code Scanning o ruptura de tablas/bloques de código | Serialización SARIF 2.1.0 estricta mediante objetos tipados y `JSON.stringify`; escapado obligatorio de `\|`, `\`, saltos de línea y triple *backtick* en `exportToMarkdown()`. |
| **ReDoS en reglas regex sobre YAML malicioso** | Detector de formato y motor de 22 reglas estáticas | Congelamiento del hilo del navegador o agotamiento de CPU en Worker | Corte previo en `inputGuard.ts`; prohibición de regex con cuantificadores anidados o *backtracking* catastrófico; evaluación lineal $O(n)$ con entradas acotadas. |
| **Abuso por tamaño de payload (DoS)** | Editor del cliente y `POST /api/telemetry` | Consumo excesivo de memoria/CPU o saturación de D1 | `inputGuard.ts` impone máximo **64 KB (`65 536` bytes UTF-8)** y **1500 líneas**; `POST /api/telemetry` aplica corte duro a **2048 bytes** antes de parsear JSON; el panel UI colapsa snippets > 160 caracteres. |
| **Inyección de código o PII en telemetría (`POST /api/telemetry`)** | Endpoint `/api/telemetry` y tabla D1 `ci_telemetry` | Almacenamiento accidental de YAML, Dockerfiles, secretos, nombres de archivo o PII | **Zero-Code-Retention garantizado por diseño:** validación Zod `.strict()` rechaza con `400` cualquier campo no permitido (`yaml`, `code`, `content`, `snippet`, `filename`), `topRuleId` se valida contra el enum cerrado de 22 reglas y SQLite impone `CHECK` constraints equivalentes. Jamás se registran `CF-Connecting-IP`, `User-Agent`, cookies ni cabeceras de autorización. |
| **Abuso o *flooding* de telemetría D1** | `POST /api/telemetry` | Inflación artificial de métricas o agotamiento de cuota gratuita de escrituras D1 | Deduplicación en memoria por sesión en el cliente + regla recomendada de **Cloudflare WAF Rate Limiting** sobre `POST /api/telemetry` en el borde + degradación silenciosa si D1 no está enlazado o falla. |

---

## Aprovisionamiento en Cloudflare (D1 y WAF)

En local, CI y Cloudflare PR Previews (`"previews": {}`), `ci-lens` funciona 100% sin requerir una base de datos D1. Para activar la telemetría agregada anónima y el panel de **Pulso comunitario** en producción:

### 1. Crear la base de datos D1
```bash
npx wrangler d1 create ci-lens-telemetry
```
Copia el `database_id` (UUID real) devuelto por Wrangler.

### 2. Aplicar la migración SQL inicial
```bash
# Local (opcional para pruebas con wrangler dev)
npx wrangler d1 migrations apply ci-lens-telemetry --local

# Producción remota
npx wrangler d1 migrations apply ci-lens-telemetry --remote
```

### 3. Activar el binding en `wrangler.jsonc`
Descomenta el bloque `d1_databases` en `wrangler.jsonc` reemplazando `<REPLACE_WITH_REAL_D1_DATABASE_ID>` con el UUID real (mantén `"previews": {}` vacío para aislar PR Previews):

```jsonc
  "d1_databases": [
    {
      "binding": "AUDIT_DB",
      "database_name": "ci-lens-telemetry",
      "database_id": "<TU_UUID_REAL_DE_D1>",
      "migrations_dir": "migrations"
    }
  ]
```

### 4. Configurar Cloudflare WAF Rate Limiting (recomendado)
En el panel de Cloudflare (**Security → WAF → Rate limiting rules**), crea una regla para proteger las escrituras agregadas en D1:
- **Expression:** `(http.request.method eq "POST" and http.request.uri.path eq "/api/telemetry")`
- **Characteristics:** IP (evaluado únicamente en el borde de Cloudflare; el Worker nunca lee ni almacena la IP)
- **Threshold:** `30` solicitudes por `1 minuto` → Acción: `Block` (`429`) durante `1 minuto`.

---

## Estructura del proyecto

```text
ci-lens/
├── .github/workflows/ci.yml            # CI con permisos mínimos y acciones fijadas por SHA
├── migrations/
│   └── 0001_initial_telemetry.sql      # Esquema D1 Zero-PII con CHECK constraints cerrados
├── public/
│   ├── _headers                        # Cabeceras defensivas estrictas para Static Assets
│   └── favicon.svg
├── src/
│   ├── config/
│   │   ├── suiteLinks.ts               # URLs centralizadas (caceresmynor-hub, header-lens, cert-sim, GitHub)
│   │   └── suiteLinks.test.ts
│   ├── shared/
│   │   └── pipelineTypes.ts            # Contratos tipados (targets, stacks, gates, 22 reglas, Locale, telemetría)
│   ├── i18n/
│   │   ├── messages.ts                 # Diccionarios de interfaz ES / EN estrictamente tipados
│   │   ├── ruleTranslations.ts         # Traducciones ES / EN de las 22 reglas y 22 parches diff
│   │   ├── I18nContext.tsx             # Contexto React + sincronización de <html lang> y <title>
│   │   ├── index.ts                    # Detección navigator.language + persistencia ci-lens-lang
│   │   └── i18n.test.ts                # Suite Vitest de paridad bilingüe y autoconsistencia
│   ├── engine/
│   │   ├── rules/
│   │   │   ├── ruleHelpers.ts          # Utilidades lineales anti-ReDoS y redacción de secretos
│   │   │   ├── githubActionsRules.ts   # 8 reglas (GHA-001 a GHA-008)
│   │   │   ├── azurePipelinesRules.ts  # 7 reglas (AZP-001 a AZP-007)
│   │   │   └── dockerfileRules.ts      # 7 reglas (DOC-001 a DOC-007)
│   │   ├── inputGuard.ts               # Guardia Zod (64 KB / 1500 líneas), normalización y detector
│   │   ├── scoring.ts                  # Puntaje determinístico 0–100 y calificación A+–F
│   │   ├── auditor.ts                  # Orquestador estático en memoria
│   │   ├── patches.ts                  # Generador de parches unified diff para las 22 reglas
│   │   ├── builder.ts                  # Constructor endurecido bilingüe (GitHub Actions & Azure Pipelines)
│   │   ├── samples.ts                  # 3 plantillas vulnerables precargadas
│   │   └── *.test.ts                   # Suites Vitest del motor
│   ├── utils/
│   │   ├── exporters.ts                # Exportadores 0-deps bilingües (SARIF 2.1.0, MD, JSON, CSV anti-CWE-1236)
│   │   └── exporters.test.ts
│   ├── components/
│   │   ├── ScoreCard.tsx               # Puntaje, OWASP CI/CD y barra de exportación (5 formatos)
│   │   ├── FindingsList.tsx            # Hallazgos filtrables, snippets colapsables y parches diff
│   │   ├── BuilderPanel.tsx            # Constructor interactivo, auditoría en vivo y descarga
│   │   └── TelemetryCard.tsx           # Panel Pulso comunitario / Community Pulse
│   ├── worker/
│   │   ├── middleware/
│   │   │   └── securityHeaders.ts      # Cabeceras defensivas para /api/*
│   │   ├── storage/
│   │   │   ├── telemetryStore.ts       # Validación Zod .strict() y agregación D1 con degradación limpia
│   │   │   └── telemetryStore.test.ts
│   │   ├── env.ts                      # Binding opcional AUDIT_DB?: D1Database
│   │   ├── index.ts                    # API Hono (/api/health, /api/telemetry, /api/stats)
│   │   └── index.test.ts
│   ├── App.tsx                         # Shell Suite Contract (ES | EN + Auditor + Constructor + Footer)
│   ├── index.css                       # Tokens CSS Suite Contract (:root) + Tailwind v4 + @media print
│   └── main.tsx
├── AGENTS.md                           # Reglas de ingeniería, seguridad y Suite Contract (v1.1.0)
├── vite.config.ts
├── vitest.config.ts
└── wrangler.jsonc                      # Configuración Cloudflare Workers + Static Assets + D1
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

## Historial de versiones (`v1.1.0`)

- **Fase 1 (`v0.1.0`):** Base del proyecto, contratos tipados, guardia defensiva (`64 KB` / `1500` líneas), 3 plantillas vulnerables, `/api/health`, UI base móvil-primero y CI endurecido.
- **Fase 2 (`v0.2.0`):** Motor determinístico de 22 reglas OWASP Top 10 CI/CD + CWE (`0–100`, `A+`–`F`) y Constructor interactivo en vivo autoconsistente (`100/100 A+`).
- **Fase 3 (`v0.3.0`):** Parches `diff` accionables para las 22 reglas, descarga directa del Constructor y 5 formatos de exportación segura con 0 dependencias (SARIF 2.1.0, Markdown, JSON, CSV anti-CWE-1236 y PDF).
- **Fase 4 (`v1.0.0`):** Telemetría agregada estrictamente anónima Zero-PII / Zero-Code-Retention en Cloudflare D1 (`POST /api/telemetry`, `GET /api/stats`), degradación elegante sin binding y panel de **Pulso comunitario**.
- **Release `v1.1.0`:** Identidad visual formalizada (*Suite Contract* `:root` tokens dark-first, header móvil desde `360 px` y footer de ecosistema con `header-lens`) y soporte bilingüe completo **Español / Inglés (`ES / EN`)** con 0 dependencias en UI, 22 reglas, 22 parches `diff`, Constructor y exportadores.
