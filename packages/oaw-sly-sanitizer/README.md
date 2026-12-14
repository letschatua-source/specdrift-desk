# `oaw-sly-sanitizer`

Zero-dependency ES module for **Open Agentic Web (OAW)** websites and agents.  
Automatically detects and redacts API keys, `Authorization: Bearer` headers, JWTs, PEM private keys, emails, IPv4 addresses, Luhn credit card numbers, and sensitive JSON fields before any payload leaves browser-local `sly_data` to an LLM router or an external OAW peer.

## Features
- **Zero dependencies:** Works natively in modern browsers, Vite/ESM apps, and Node (`>= 20`).
- **Deterministic & reversible locally:** Returns `{ sanitized, findings, vault, stats }`, keeping `vault` strictly inside browser-local `sly_data` and enabling `restoreRedacted(text, vault)` locally without ever sending secrets upstream.
- **Built-in detectors:**
  - API keys: OpenAI (`sk-`, `sk-proj-`), Stripe (`sk_live_`, `whsec_`), Google AI (`AIza`, `AQ.`), GitHub (`ghp_`, `github_pat_`), Slack (`xoxb-`, `xoxp-`), AWS (`AKIA`, `ASIA`), Otari (`otk_`).
  - Auth & crypto: `Authorization: Bearer ...`, `Basic ...`, JWT (`eyJ...`), PEM private keys (`-----BEGIN ... PRIVATE KEY-----`).
  - PII & financial: Emails, IPv4 addresses, Luhn-validated credit/debit card numbers.
  - Sensitive JSON keys: `token`, `secret`, `password`, `api_key`, `ssn`, `account_number`, `authorization`, `cookie`, `stripe-signature`, plus custom `extraKeys` / `extraPatterns`.

## 10-Line Drop-In Recipe for OAW `site-actions.js` / `bridge-actions.js`

```js
import { sanitizeForPeer, assertNoSecrets } from "oaw-sly-sanitizer";

export function preparePeerContractSummary(rawPayload, extraKeys = []) {
  const { sanitized, vault, stats, findings } = sanitizeForPeer(rawPayload, { extraKeys });
  assertNoSecrets(sanitized); // fails closed if any secret remains
  return {
    sanitizedPayload: sanitized,
    redactionCount: stats.totalRedacted,
    findings,
    // Return vault ONLY inside sly_data so it stays out of LLM prompts & peer responses
    sly_data: { local_redaction_vault: vault, sly_vault_count: stats.uniqueSecrets },
  };
}
```

## API

### `sanitizeForPeer(input, options?)`
Returns `{ sanitized, findings, vault, stats }`.
- `options.sensitiveKeys` / `options.extraKeys`: `string[]` of extra JSON field names to redact.
- `options.extraPatterns`: `(RegExp | string)[]` of extra regex patterns to redact.
- `options.schemaAware`: `boolean` (default `false`). When `true`, preserves OpenAPI JSON Schema descriptors (`{ type: "string", format: "password" }`) while scrubbing scalar values and examples.

### `restoreRedacted(input, vault)`
Replaces `[REDACTED:<CATEGORY>#<N>]` placeholders back to original values from `vault`.

### `assertNoSecrets(payload, options?)`
Throws an `Error` if any unredacted secret or PII pattern is detected (egress firewall).

### `extractStructuralSchema(payload)`
Extracts a type-only structural skeleton with zero scalar values.
