# SpecDrift Desk

> Browser-local OpenAPI 3.x & Webhook Contract Drift Auditor built for the **Open Agentic Web (OAW) MVP Profile 0.3**.

SpecDrift Desk compares baseline vs. candidate OpenAPI 3.x specs, JSON Schemas, and production webhook payloads **100% inside the browser**, isolates credentials and PII strictly inside browser-local `sly_data` via the standalone **`oaw-sly-sanitizer`** ES module, runs a 4-agent Neuro SAN network (`nsDeploy`) with `cruse` v1 UI blocks, and exposes a peer-callable read-only `diff_api_contract` bridge endpoint.

## Architecture & Key Files

- **`packages/oaw-sly-sanitizer/`** — Zero-dependency ES module (`sanitizeForPeer`, `restoreRedacted`, `assertNoSecrets`, `extractStructuralSchema`) for OAW apps.
- **`src/lib/diffEngine.js`** — Deterministic OpenAPI 3.x / JSON Schema / Webhook diff engine with release risk scoring (`SAFE` / `CAUTION` / `BLOCK_RELEASE`), RFC 6902 patch hints, migration checklists, and generated Vitest/Jest regression tests.
- **`src/lib/presets.js`** — 3 one-click scenarios: *Broker Feed Spec Drift*, *Stripe-Style Webhook Breaking Change*, and *PII / Auth Token Leak Audit*.
- **`src/main.js` & `src/styles.css`** — Dark DevTools workbench UI with live privacy shield badge, interactive diff filter/highlight inspector, redacted peer preview, confirmation modals for `irreversible` actions, and explicit cross-origin peer consent modals.
- **`public/` (OAW MVP Profile 0.3 Bundle):**
  - `agent-manifest.json` — OAW 0.3 manifest (`drift_orchestrator`, BYOK + Mozilla Otari + OpenRouter + Gemini + OpenAI + Ollama + local demo mode, closed `peer_policy`, `actions`).
  - `specdrift.hocon` & `specdrift.network.json` — 4-agent Neuro SAN graph (`drift_orchestrator`, `schema_differ`, `breaking_risk_scorer`, `migration_patch_writer`) with `cruse: { version: 1 }` and deny-by-default `sly_data` rules.
  - `links.json` — Symbolic peer map to live OAW peers (`Shutdown Clerk`, `Agent Customs`).
  - `site-actions.js` — All 7 site actions (`get_active_diff`, `list_endpoints` [`read`]; `highlight_breaking_change`, `load_sample_pair`, `apply_redaction_rules` [`write`]; `export_sanitized_audit_bundle`, `clear_workspace` [`irreversible`]).
  - `bridge/action-bridge.html` & `bridge/bridge-actions.js` — Cross-origin iframe bridge exposing sanitized `diff_api_contract`, `get_active_diff`, and `list_endpoints`.
  - `runtime/` — Official `nsDeploy` browser runtime (Apache 2.0, preserved unmodified).

## Commands

```bash
npm install
npm test          # Syncs public/lib & runs sanitizer, diffEngine, and OAW 0.3 conformance tests
npm run dev       # Local Vite dev server (http://localhost:5173)
npm run build     # Production static bundle in dist/
```

## Static Hosting & Security

- `_headers` sets `Access-Control-Allow-Origin: *` on public OAW JSON/discovery files (`agent-manifest.json`, `specdrift.network.json`, `links.json`, `agent-mcp.json`, `.well-known/*`) and locks down `runtime/sandbox-worker.js` CSP.
- `bridge/action-bridge.html` must NOT be blocked by `X-Frame-Options` or `frame-ancestors` so external OAW peers can load it in a hidden frame.
- Visitor BYOK keys are stored only in browser storage (`localStorage` / `sessionStorage`) and sent only to the user's selected LLM router—never to peer sites or `SpecDrift Desk` servers.
