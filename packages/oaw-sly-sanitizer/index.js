/**
 * oaw-sly-sanitizer — Zero-dependency secret & PII sanitizer for Open Agentic Web (OAW) apps.
 * Keeps raw credentials, tokens, headers, and PII strictly inside browser-local `sly_data`
 * before payloads cross to LLMs, site actions, or external OAW peers.
 */

export const DEFAULT_SENSITIVE_KEYS = Object.freeze([
  "token",
  "access_token",
  "refresh_token",
  "id_token",
  "secret",
  "client_secret",
  "webhook_secret",
  "signing_secret",
  "password",
  "passwd",
  "passphrase",
  "api_key",
  "apikey",
  "x-api-key",
  "x_api_key",
  "authorization",
  "proxy-authorization",
  "cookie",
  "set-cookie",
  "ssn",
  "social_security",
  "social_security_number",
  "account_number",
  "routing_number",
  "iban",
  "credit_card",
  "card_number",
  "cvv",
  "cvc",
  "pin",
  "private_key",
  "hmac",
  "signature",
  "x-signature",
  "stripe-signature",
  "x-hub-signature-256",
  "bearer",
  "session_id",
  "session_secret",
  "credentials",
]);

const SAFE_DESCRIPTOR_SUFFIXES = [
  "_header",
  "_headers",
  "_header_name",
  "_scheme",
  "_type",
  "_format",
  "_count",
  "_limit",
  "_length",
  "_min_length",
  "_max_length",
  "_required",
  "_description",
  "_ttl",
  "_enabled",
  "_mode",
];

const SCHEMA_TYPES = new Set([
  "string",
  "number",
  "integer",
  "boolean",
  "array",
  "object",
  "http",
  "apiKey",
  "oauth2",
  "openIdConnect",
]);

const PLACEHOLDER_PATTERN = /\[REDACTED:[A-Z0-9_]+#\d+\]/g;
const EXACT_PLACEHOLDER = /^\[REDACTED:[A-Z0-9_]+#\d+\]$/;

/**
 * Validate a digit string with the Luhn checksum (for credit/debit cards).
 *
 * @param {string} raw
 * @returns {boolean}
 */
export function isValidLuhn(raw) {
  const digits = String(raw || "").replace(/\D/g, "");
  if (digits.length < 13 || digits.length > 19) return false;
  if (/^(\d)\1+$/.test(digits)) return false;
  let sum = 0;
  let alt = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let n = Number(digits[i]);
    if (alt) {
      n *= 2;
      if (n > 9) n -= 9;
    }
    sum += n;
    alt = !alt;
  }
  return sum % 10 === 0;
}

/**
 * Normalize a JSON key name to lowercase snake_case for matching.
 *
 * @param {string} key
 * @returns {string}
 */
function normalizeKey(key) {
  return String(key || "")
    .replace(/([a-z0-9])([A-Z])/g, "$1_$2")
    .replace(/[-\s.]+/g, "_")
    .toLowerCase()
    .replace(/^_+|_+$/g, "");
}

function buildSensitiveSet(options = {}) {
  const custom = [
    ...(Array.isArray(options.sensitiveKeys) ? options.sensitiveKeys : []),
    ...(Array.isArray(options.extraKeys) ? options.extraKeys : []),
  ];
  const merged = new Set();
  for (const k of [...DEFAULT_SENSITIVE_KEYS, ...custom]) {
    const norm = normalizeKey(k);
    if (norm) merged.add(norm);
  }
  return merged;
}

function isSensitiveKeyName(key, sensitiveSet) {
  const norm = normalizeKey(key);
  if (!norm) return false;
  if (sensitiveSet.has(norm)) return true;
  if (SAFE_DESCRIPTOR_SUFFIXES.some((sfx) => norm.endsWith(sfx))) return false;
  for (const target of sensitiveSet) {
    if (target.length < 3) continue;
    if (norm.endsWith(`_${target}`) || norm.startsWith(`${target}_`)) {
      return true;
    }
  }
  return false;
}

function isSchemaDescriptorObject(obj) {
  if (!obj || typeof obj !== "object" || Array.isArray(obj)) return false;
  return typeof obj.type === "string" && SCHEMA_TYPES.has(obj.type);
}

function maskPreview(raw, category) {
  const s = String(raw || "");
  if (s.length <= 6) return `[${category}:${s.length}ch]`;
  return `${s.slice(0, 3)}***${s.slice(-2)}`;
}

function buildPatternDetectors(options = {}) {
  const detectors = [
    {
      category: "PEM_PRIVATE_KEY",
      regex: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g,
      group: 0,
    },
    {
      category: "BEARER_TOKEN",
      regex: /(\b(?:Proxy-)?Authorization\s*:\s*(?:Bearer|Basic|Token)\s+)([^\s"',;\r\n]+)/gi,
      group: 2,
    },
    {
      category: "BEARER_TOKEN",
      regex: /(\bBearer\s+)([A-Za-z0-9._~+/=-]{12,})/gi,
      group: 2,
    },
    {
      category: "JWT",
      regex: /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g,
      group: 0,
    },
    {
      category: "AWS_ACCESS_KEY",
      regex: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
      group: 0,
    },
    {
      category: "GITHUB_TOKEN",
      regex: /\b(?:(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b/g,
      group: 0,
    },
    {
      category: "SLACK_TOKEN",
      regex: /\bxox(?:b|p|a|r|s)-[A-Za-z0-9-]{10,}\b/g,
      group: 0,
    },
    {
      category: "GOOGLE_API_KEY",
      regex: /\b(?:AIza[0-9A-Za-z_-]{20,}|AQ\.[A-Za-z0-9._-]{16,})\b/g,
      group: 0,
    },
    {
      category: "OTARI_KEY",
      regex: /\botk_(?:v1_(?:eu_)?|)[A-Za-z0-9_-]{12,}\b/g,
      group: 0,
    },
    {
      category: "API_KEY",
      regex: /\b(?:sk-(?:proj-|svcacct-|or-v1-|ant-|live-|test-)?[A-Za-z0-9_-]{12,}|(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{12,}|whsec_[A-Za-z0-9_-]{12,})\b/g,
      group: 0,
    },
    {
      category: "EMAIL",
      regex: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g,
      group: 0,
    },
    {
      category: "CREDIT_CARD",
      regex: /\b(?:\d[ -]?){12,18}\d\b/g,
      group: 0,
      validate: (matchText) => isValidLuhn(matchText),
    },
    {
      category: "IPV4",
      regex: /\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b/g,
      group: 0,
    },
  ];

  const extras = Array.isArray(options.extraPatterns) ? options.extraPatterns : [];
  for (const rawPattern of extras) {
    if (rawPattern instanceof RegExp) {
      const flags = rawPattern.flags.includes("g") ? rawPattern.flags : `${rawPattern.flags}g`;
      detectors.push({
        category: "CUSTOM_PATTERN",
        regex: new RegExp(rawPattern.source, flags),
        group: 0,
      });
    } else if (typeof rawPattern === "string" && rawPattern.trim()) {
      detectors.push({
        category: "CUSTOM_PATTERN",
        regex: new RegExp(rawPattern.trim(), "g"),
        group: 0,
      });
    }
  }
  return detectors;
}

/**
 * Sanitize strings, headers, JSON objects, or nested API/webhook payloads for LLM or peer egress.
 *
 * @param {unknown} input
 * @param {object} [options]
 * @returns {{
 *   sanitized: unknown,
 *   findings: Array<{id: number, token: string, category: string, path: string, key: string|null, preview: string, source: string}>,
 *   vault: Record<string, string>,
 *   stats: { totalRedacted: number, uniqueSecrets: number, byCategory: Record<string, number> }
 * }}
 */
export function sanitizeForPeer(input, options = {}) {
  const sensitiveSet = buildSensitiveSet(options);
  const detectors = buildPatternDetectors(options);
  const schemaAware = options.schemaAware === true;

  const vault = Object.create(null);
  const rawToToken = new Map();
  const categoryCounters = Object.create(null);
  const byCategory = Object.create(null);
  const findings = [];
  let totalRedacted = 0;

  function allocateToken(rawValue, category, path, key, source) {
    const str = String(rawValue);
    let token = rawToToken.get(`${category}::${str}`);
    if (!token) {
      categoryCounters[category] = (categoryCounters[category] || 0) + 1;
      token = `[REDACTED:${category}#${categoryCounters[category]}]`;
      rawToToken.set(`${category}::${str}`, token);
      vault[token] = str;
    }
    totalRedacted += 1;
    byCategory[category] = (byCategory[category] || 0) + 1;
    findings.push({
      id: totalRedacted,
      token,
      category,
      path,
      key: key || null,
      preview: maskPreview(str, category),
      source,
    });
    return token;
  }

  function scrubString(text, path, key) {
    let out = String(text);
    // Avoid double-redacting already created placeholders
    for (const detector of detectors) {
      detector.regex.lastIndex = 0;
      out = out.replace(detector.regex, (...args) => {
        const full = args[0];
        if (EXACT_PLACEHOLDER.test(full)) {
          return full;
        }
        const target = detector.group > 0 ? args[detector.group] : full;
        if (!target || EXACT_PLACEHOLDER.test(target) || (detector.validate && !detector.validate(target))) {
          return full;
        }
        const token = allocateToken(target, detector.category, path, key, "pattern");
        if (detector.group > 0) {
          const prefix = args[1] || "";
          return `${prefix}${token}`;
        }
        return token;
      });
    }
    // Also detect inline prose key=value or "key": "value" for sensitive keys
    if (options.scrubInlineKeyValues !== false) {
      out = out.replace(
        /\b([A-Za-z][A-Za-z0-9_-]{1,40})(\s*[:=]\s*)(?:"([^"\r\n]{3,})"|'([^'\r\n]{3,})'|([^\s"',;}\]]{4,}))/g,
        (full, k, sep, q1, q2, bare, offset, whole) => {
          const val = q1 ?? q2 ?? bare ?? "";
          if (!val || EXACT_PLACEHOLDER.test(val)) return full;
          if (!isSensitiveKeyName(k, sensitiveSet)) return full;
          if (/^(?:true|false|null)$/i.test(val)) return full;
          // Skip auth scheme keyword when already followed by a redacted credential
          const after = whole.slice(offset + full.length);
          if (/^(?:Bearer|Basic|Token)$/i.test(val) && /^\s+\[REDACTED:[A-Z0-9_]+#\d+\](?:\s|$|[",;}\]])/.test(after)) {
            return full;
          }
          const token = allocateToken(val, "SENSITIVE_FIELD", path, k, "inline_key");
          if (q1 !== undefined) return `${k}${sep}"${token}"`;
          if (q2 !== undefined) return `${k}${sep}'${token}'`;
          return `${k}${sep}${token}`;
        }
      );
    }
    return out;
  }

  function walk(value, path, currentKey, insideSensitive, insideSensitiveSchema = false) {
    if (value === null || value === undefined) return value;

    if (typeof value === "string") {
      // If caller passed a serialized JSON object/array string at root or nested, inspect it structurally too
      const trimmed = value.trim();
      if (
        options.parseJsonStrings !== false &&
        ((trimmed.startsWith("{") && trimmed.endsWith("}")) ||
          (trimmed.startsWith("[") && trimmed.endsWith("]")))
      ) {
        try {
          const parsed = JSON.parse(trimmed);
          const sanitizedParsed = walk(parsed, path, currentKey, insideSensitive, insideSensitiveSchema);
          const indent = trimmed.includes("\n") ? 2 : 0;
          return JSON.stringify(sanitizedParsed, null, indent);
        } catch {
          // Fall through to string scrubbing if not valid JSON
        }
      }
      if (insideSensitive) {
        if (EXACT_PLACEHOLDER.test(value)) return value;
        return allocateToken(value, "SENSITIVE_FIELD", path, currentKey, "field");
      }
      return scrubString(value, path, currentKey);
    }

    if (typeof value === "number" || typeof value === "boolean") {
      if (insideSensitive) {
        return allocateToken(String(value), "SENSITIVE_FIELD", path, currentKey, "field");
      }
      return value;
    }

    if (Array.isArray(value)) {
      return value.map((item, idx) =>
        walk(item, `${path}[${idx}]`, currentKey, insideSensitive, insideSensitiveSchema)
      );
    }

    if (typeof value === "object") {
      const result = {};
      const isSchemaObj = schemaAware && isSchemaDescriptorObject(value);
      const effectiveSensitiveSchema =
        insideSensitiveSchema || (isSchemaObj && value.format === "password");
      for (const [k, v] of Object.entries(value)) {
        const nextPath = path === "$" ? `$.${k}` : `${path}.${k}`;
        const keySensitive = isSensitiveKeyName(k, sensitiveSet);
        const childIsSchema = schemaAware && isSchemaDescriptorObject(v);
        const isSchemaExample =
          effectiveSensitiveSchema && (k === "example" || k === "default" || k === "const");
        const shouldRedactChild =
          isSchemaExample ||
          (insideSensitive &&
            !(isSchemaObj && (k === "type" || k === "format" || k === "description"))) ||
          (keySensitive && !childIsSchema);
        const nextSensitiveSchema =
          (keySensitive && childIsSchema) ||
          (effectiveSensitiveSchema && k === "items");
        result[k] = walk(v, nextPath, k, shouldRedactChild, nextSensitiveSchema);
      }
      return result;
    }

    return value;
  }

  const sanitized = walk(input, "$", null, false, false);
  return {
    sanitized,
    findings,
    vault: { ...vault },
    stats: {
      totalRedacted,
      uniqueSecrets: Object.keys(vault).length,
      byCategory: { ...byCategory },
    },
  };
}

/**
 * Restore redacted tokens inside text or structured data using a browser-local vault.
 *
 * @param {unknown} input
 * @param {Record<string, string> | Map<string, string> | { vault?: Record<string, string> }} vaultInput
 * @returns {unknown}
 */
export function restoreRedacted(input, vaultInput) {
  if (!vaultInput) return input;
  const rawVault =
    vaultInput instanceof Map
      ? Object.fromEntries(vaultInput.entries())
      : typeof vaultInput === "object" && vaultInput.vault && typeof vaultInput.vault === "object"
        ? vaultInput.vault
        : vaultInput;

  const replaceInString = (str) =>
    String(str).replace(PLACEHOLDER_PATTERN, (token) =>
      Object.prototype.hasOwnProperty.call(rawVault, token) ? rawVault[token] : token
    );

  function walk(val) {
    if (typeof val === "string") return replaceInString(val);
    if (Array.isArray(val)) return val.map(walk);
    if (val && typeof val === "object") {
      const out = {};
      for (const [k, v] of Object.entries(val)) {
        out[k] = walk(v);
      }
      return out;
    }
    return val;
  }

  return walk(input);
}

/**
 * Assert that a payload contains zero unredacted secrets before crossing a peer or LLM boundary.
 *
 * @param {unknown} payload
 * @param {object} [options]
 * @returns {{ clean: boolean, count: number, findings: Array<object> }}
 */
export function assertNoSecrets(payload, options = {}) {
  const check = sanitizeForPeer(payload, options);
  if (check.stats.totalRedacted > 0) {
    const categories = Object.keys(check.stats.byCategory).join(", ");
    const error = new Error(
      `Egress blocked: detected ${check.stats.totalRedacted} unredacted secret/PII item(s) (${categories}).`
    );
    error.findings = check.findings;
    throw error;
  }
  return { clean: true, count: 0, findings: [] };
}

/**
 * Extract a purely structural type skeleton from any JSON payload (zero raw scalar values).
 *
 * @param {unknown} payload
 * @returns {unknown}
 */
export function extractStructuralSchema(payload) {
  if (payload === null) return { type: "null" };
  if (Array.isArray(payload)) {
    return {
      type: "array",
      items: payload.length > 0 ? extractStructuralSchema(payload[0]) : { type: "unknown" },
    };
  }
  if (typeof payload === "object") {
    const properties = {};
    for (const [k, v] of Object.entries(payload)) {
      properties[k] = extractStructuralSchema(v);
    }
    return { type: "object", properties };
  }
  if (typeof payload === "number") {
    return { type: Number.isInteger(payload) ? "integer" : "number" };
  }
  return { type: typeof payload };
}

export const sanitizeSlyData = sanitizeForPeer;
