/**
 * Browser-local Web Crypto ECDSA P-256 + SHA-256 audit receipt module.
 * Zero external dependencies; relies strictly on standard globalThis.crypto.subtle
 * and works identically in modern browsers and Node 24.
 */

export const RECEIPT_SCHEMA = "specdrift.audit-receipt/v1";
export const RECEIPT_ALGORITHM = "ECDSA-P256-SHA256";

const IDENTITY_CACHE_KEY = "__SPECDRIFT_SIGNING_IDENTITY_PROMISE__";
const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: true });

function getSubtle() {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    throw new Error("Web Crypto subtle API (globalThis.crypto.subtle) is unavailable.");
  }
  return subtle;
}

/**
 * Deterministic canonical JSON serialization with lexicographically sorted object keys.
 * Matches standard JSON omission of undefined object properties and converts Date/toJSON values.
 *
 * @param {unknown} value
 * @returns {string}
 */
export function canonicalJson(value) {
  if (value !== null && typeof value === "object" && typeof value.toJSON === "function") {
    value = value.toJSON();
  }
  if (value === null || value === undefined) {
    return "null";
  }
  if (typeof value === "boolean") {
    return value ? "true" : "false";
  }
  if (typeof value === "number") {
    return Number.isFinite(value) ? JSON.stringify(value) : "null";
  }
  if (typeof value === "string") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    const items = value.map((item) => (item === undefined ? "null" : canonicalJson(item)));
    return `[${items.join(",")}]`;
  }
  if (typeof value === "object") {
    const keys = Object.keys(value).sort();
    const entries = [];
    for (const key of keys) {
      const prop = value[key];
      if (prop === undefined || typeof prop === "function" || typeof prop === "symbol") {
        continue;
      }
      entries.push(`${JSON.stringify(key)}:${canonicalJson(prop)}`);
    }
    return `{${entries.join(",")}}`;
  }
  return "null";
}

function bytesToHex(bytes) {
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

function bytesToBase64Url(bytes) {
  let bin = "";
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    bin += String.fromCharCode(...bytes.subarray(i, i + chunkSize));
  }
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function base64UrlToBytes(b64url) {
  if (typeof b64url !== "string" || !/^[A-Za-z0-9_-]+$/.test(b64url) || b64url.length % 4 === 1) {
    throw new Error("Invalid base64url string.");
  }
  const padded = b64url.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (b64url.length % 4)) % 4);
  const bin = atob(padded);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    out[i] = bin.charCodeAt(i);
  }
  if (bytesToBase64Url(out) !== b64url) {
    throw new Error("Non-canonical base64url string.");
  }
  return out;
}

function isPlainObject(value) {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return (
    (proto === Object.prototype || proto === null) &&
    Object.prototype.toString.call(value) === "[object Object]"
  );
}

async function sha256HexFromBytes(bytes) {
  const digest = await getSubtle().digest("SHA-256", bytes);
  return bytesToHex(new Uint8Array(digest));
}

async function sha256Hex(text) {
  return sha256HexFromBytes(encoder.encode(String(text)));
}

function normalizePublicJwk(rawJwk) {
  if (!isPlainObject(rawJwk)) {
    throw new Error("Invalid public JWK.");
  }
  if (
    rawJwk.kty !== "EC" ||
    rawJwk.crv !== "P-256" ||
    typeof rawJwk.x !== "string" ||
    !rawJwk.x.length ||
    typeof rawJwk.y !== "string" ||
    !rawJwk.y.length
  ) {
    throw new Error("Invalid EC P-256 public JWK.");
  }
  return {
    crv: rawJwk.crv,
    kty: rawJwk.kty,
    x: rawJwk.x,
    y: rawJwk.y,
  };
}

async function computeJwkFingerprint(publicKeyJwk) {
  const canonicalJwk = normalizePublicJwk(publicKeyJwk);
  return sha256Hex(canonicalJson(canonicalJwk));
}

async function createFreshSigningIdentity() {
  const subtle = getSubtle();
  const keyPair = await subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign", "verify"]
  );
  const exported = await subtle.exportKey("jwk", keyPair.publicKey);
  const publicKeyJwk = normalizePublicJwk(exported);
  const keyFingerprint = await computeJwkFingerprint(publicKeyJwk);
  return {
    privateKey: keyPair.privateKey,
    publicKey: keyPair.publicKey,
    publicKeyJwk,
    keyFingerprint,
  };
}

/**
 * Return the session-cached ECDSA P-256 signing identity, generating it once on demand.
 *
 * @param {{ forceNew?: boolean }} [options]
 * @returns {Promise<{ privateKey: CryptoKey, publicKey: CryptoKey, publicKeyJwk: object, keyFingerprint: string }>}
 */
export async function getOrCreateSigningIdentity({ forceNew = false } = {}) {
  if (forceNew) {
    return createFreshSigningIdentity();
  }
  if (!globalThis[IDENTITY_CACHE_KEY]) {
    globalThis[IDENTITY_CACHE_KEY] = createFreshSigningIdentity().catch((err) => {
      delete globalThis[IDENTITY_CACHE_KEY];
      throw err;
    });
  }
  return globalThis[IDENTITY_CACHE_KEY];
}

function buildFindingsDigestSource(diffReport, sanitization) {
  const changes = (Array.isArray(diffReport?.changes) ? diffReport.changes : []).map((ch) => ({
    id: String(ch?.id ?? ""),
    severity: String(ch?.severity ?? ""),
    category: String(ch?.category ?? ""),
    endpoint: String(ch?.endpoint ?? ""),
    jsonPath: String(ch?.jsonPath ?? ""),
  }));
  const redactions = (Array.isArray(sanitization?.findings) ? sanitization.findings : []).map((f) => ({
    id: Number(f?.id ?? 0),
    token: String(f?.token ?? ""),
    category: String(f?.category ?? ""),
    path: String(f?.path ?? ""),
  }));
  return { changes, redactions };
}

/**
 * Create a strictly secret-free, ECDSA P-256 + SHA-256 signed audit receipt.
 *
 * @param {{
 *   diffReport?: object|null,
 *   sanitization?: object|null,
 *   presetId?: string,
 *   origin?: string,
 *   issuedAt?: string,
 *   identity?: object
 * }} params
 */
export async function signAuditReceipt({
  diffReport = null,
  sanitization = null,
  presetId = "custom",
  origin,
  issuedAt,
  identity,
} = {}) {
  const activeIdentity = identity || (await getOrCreateSigningIdentity());
  const resolvedIssuedAt = typeof issuedAt === "string" && issuedAt ? issuedAt : new Date().toISOString();
  const resolvedOrigin =
    typeof origin === "string" && origin
      ? origin
      : typeof location !== "undefined" && location.origin
        ? location.origin
        : "https://specdrift-desk.pages.dev";

  const summary = diffReport?.summary || {};
  const stats = sanitization?.stats || {};
  const findingsSummary = buildFindingsDigestSource(diffReport, sanitization);
  const findingsDigest = await sha256Hex(canonicalJson(findingsSummary));

  const payload = {
    schema: RECEIPT_SCHEMA,
    issuedAt: resolvedIssuedAt,
    origin: resolvedOrigin,
    presetId: String(presetId || "custom"),
    format: String(diffReport?.format || "empty"),
    riskScore: Number(summary.riskScore ?? 0),
    riskGrade: String(summary.riskGrade || "SAFE"),
    counts: {
      breaking: Number(summary.breakingCount ?? 0),
      highRisk: Number(summary.highRiskCount ?? 0),
      compatible: Number(summary.compatibleCount ?? 0),
      total: Number(summary.totalChanges ?? 0),
      endpoints: Number(summary.endpointCount ?? 0),
    },
    slyDataVault: {
      secretsStoredLocally: Number(stats.uniqueSecrets ?? 0),
      occurrencesScrubbed: Number(stats.totalRedacted ?? 0),
      outboundSecretBytes: 0,
    },
    findingsDigest,
  };

  const canonicalPayload = canonicalJson(payload);
  const payloadBytes = encoder.encode(canonicalPayload);
  const payloadSha256 = await sha256HexFromBytes(payloadBytes);

  const signatureBuffer = await getSubtle().sign(
    { name: "ECDSA", hash: "SHA-256" },
    activeIdentity.privateKey,
    payloadBytes
  );
  const signatureB64Url = bytesToBase64Url(new Uint8Array(signatureBuffer));

  return {
    schema: RECEIPT_SCHEMA,
    algorithm: RECEIPT_ALGORITHM,
    issuedAt: payload.issuedAt,
    keyFingerprint: activeIdentity.keyFingerprint,
    publicKeyJwk: normalizePublicJwk(activeIdentity.publicKeyJwk),
    payload,
    canonicalPayload,
    payloadSha256,
    signatureB64Url,
  };
}

/**
 * Verify a signed audit receipt independently using its envelope metadata, embedded public JWK
 * (with optional caller key pinning), SHA-256 digest check, canonical payload sync check, and
 * canonical 64-byte ECDSA P-256 signature verification.
 *
 * @param {object} receipt
 * @param {{ expectedKeyFingerprint?: string, trustedPublicKeyJwk?: object }} [options]
 * @returns {Promise<{
 *   valid: boolean,
 *   envelopeValid: boolean,
 *   hashValid: boolean,
 *   signatureValid: boolean,
 *   payloadSyncValid: boolean,
 *   fingerprintValid: boolean,
 *   expectedSha256: string,
 *   computedSha256: string,
 *   reason: string
 * }>}
 */
export async function verifyAuditReceipt(receipt, options = {}) {
  const opts = options && typeof options === "object" ? options : {};

  if (!isPlainObject(receipt)) {
    return {
      valid: false,
      envelopeValid: false,
      hashValid: false,
      signatureValid: false,
      payloadSyncValid: false,
      fingerprintValid: false,
      expectedSha256: "",
      computedSha256: "",
      reason: "Missing or invalid receipt object.",
    };
  }

  const payloadIsPlainObject = isPlainObject(receipt.payload);
  const envelopeValid =
    receipt.schema === RECEIPT_SCHEMA &&
    receipt.algorithm === RECEIPT_ALGORITHM &&
    payloadIsPlainObject &&
    receipt.payload.schema === RECEIPT_SCHEMA &&
    typeof receipt.issuedAt === "string" &&
    receipt.issuedAt.length > 0 &&
    receipt.issuedAt === receipt.payload.issuedAt;

  let fingerprintValid = false;
  let fingerprintReason = "Public key fingerprint mismatch: keyFingerprint does not match publicKeyJwk.";
  try {
    const recomputedFp = await computeJwkFingerprint(receipt.publicKeyJwk);
    const embeddedMatch =
      typeof receipt.keyFingerprint === "string" &&
      receipt.keyFingerprint.length > 0 &&
      receipt.keyFingerprint === recomputedFp;

    let pinningMatch = true;
    if (opts.expectedKeyFingerprint !== undefined && opts.expectedKeyFingerprint !== null) {
      pinningMatch =
        typeof opts.expectedKeyFingerprint === "string" &&
        opts.expectedKeyFingerprint.length > 0 &&
        recomputedFp === opts.expectedKeyFingerprint &&
        embeddedMatch;
    }
    if (opts.trustedPublicKeyJwk !== undefined && opts.trustedPublicKeyJwk !== null) {
      const trustedFp = await computeJwkFingerprint(opts.trustedPublicKeyJwk);
      pinningMatch = pinningMatch && recomputedFp === trustedFp && embeddedMatch;
    }

    fingerprintValid = embeddedMatch && pinningMatch;
    if (embeddedMatch && !pinningMatch) {
      fingerprintReason =
        "Untrusted signing key: receipt keyFingerprint does not match expected session identity.";
    }
  } catch {
    fingerprintValid = false;
    fingerprintReason = "Public key fingerprint verification failed: invalid publicKeyJwk or pinned key.";
  }

  const expectedSha256 = typeof receipt.payloadSha256 === "string" ? receipt.payloadSha256 : "";
  if (typeof receipt.canonicalPayload !== "string" || !receipt.canonicalPayload.length) {
    return {
      valid: false,
      envelopeValid,
      hashValid: false,
      signatureValid: false,
      payloadSyncValid: false,
      fingerprintValid,
      expectedSha256,
      computedSha256: "",
      reason: "Receipt canonicalPayload is missing or empty.",
    };
  }

  const payloadBytes = encoder.encode(receipt.canonicalPayload);
  const computedSha256 = await sha256HexFromBytes(payloadBytes);
  const hashValid = Boolean(expectedSha256) && computedSha256 === expectedSha256;

  const payloadSyncValid = Boolean(
    payloadIsPlainObject && canonicalJson(receipt.payload) === receipt.canonicalPayload
  );

  let signatureValid = false;
  try {
    const publicKey = await getSubtle().importKey(
      "jwk",
      normalizePublicJwk(receipt.publicKeyJwk),
      { name: "ECDSA", namedCurve: "P-256" },
      false,
      ["verify"]
    );
    const sigBytes = base64UrlToBytes(receipt.signatureB64Url);
    if (sigBytes.length !== 64 || bytesToBase64Url(sigBytes) !== receipt.signatureB64Url) {
      throw new Error("Invalid ECDSA P-256 signature length or non-canonical encoding.");
    }
    signatureValid = await getSubtle().verify(
      { name: "ECDSA", hash: "SHA-256" },
      publicKey,
      sigBytes,
      payloadBytes
    );
  } catch {
    signatureValid = false;
  }

  const valid = envelopeValid && hashValid && signatureValid && payloadSyncValid && fingerprintValid;

  let reason;
  if (valid) {
    reason =
      "Verified: envelope metadata, ECDSA P-256 signature, SHA-256 payload digest, canonical payload sync, and key fingerprint all match.";
  } else if (!hashValid && !signatureValid) {
    reason = "Tamper detected: SHA-256 digest mismatch and ECDSA P-256 signature verification failed.";
  } else if (!hashValid) {
    reason = "SHA-256 digest mismatch: canonicalPayload does not match payloadSha256.";
  } else if (!signatureValid) {
    reason = "ECDSA P-256 signature verification failed over canonicalPayload.";
  } else if (!payloadSyncValid) {
    reason = "Canonical payload desync: receipt.payload does not match signed canonicalPayload.";
  } else if (!envelopeValid) {
    reason =
      "Envelope validation failed: receipt schema, algorithm, payload object, or issuedAt is invalid or mismatched.";
  } else {
    reason = fingerprintReason;
  }

  return {
    valid,
    envelopeValid,
    hashValid,
    signatureValid,
    payloadSyncValid,
    fingerprintValid,
    expectedSha256,
    computedSha256,
    reason,
  };
}

function pickTamperTargetIndex(canonicalPayload) {
  const candidates = [
    /"outboundSecretBytes":(\d+)/,
    /"riskScore":(\d+)/,
    /"findingsDigest":"([0-9a-f]+)/,
  ];
  for (const regex of candidates) {
    const match = regex.exec(canonicalPayload);
    if (match && match[1].length > 0) {
      if (regex.source.includes("findingsDigest")) {
        return match.index + match[0].indexOf(match[1]);
      }
      // Target the last digit of numeric values so the mutated text remains clean valid JSON
      return match.index + match[0].length - 1;
    }
  }
  for (let i = 0; i < canonicalPayload.length; i++) {
    const code = canonicalPayload.charCodeAt(i);
    if (code >= 0x30 && code <= 0x7e) {
      return i;
    }
  }
  return 0;
}

function mutateAsciiByte(orig) {
  if (orig >= 0x30 && orig <= 0x39) {
    // Flip least-significant bit of ASCII digit ('0'<->'1', '8'<->'9', etc.)
    return orig ^ 0x01;
  }
  if (orig >= 0x61 && orig <= 0x66) {
    // Toggle hex nibble ('a'<->'b', 'c'<->'d', 'e'<->'f')
    return orig % 2 === 1 ? orig + 1 : orig - 1;
  }
  if (orig >= 0x20 && orig <= 0x7e) {
    return orig === 0x7e ? 0x7d : orig + 1;
  }
  throw new Error("Unable to flip non-ASCII byte safely.");
}

function formatSnippet(text, charIndex, radius = 26) {
  const start = Math.max(0, charIndex - radius);
  const end = Math.min(text.length, charIndex + radius + 1);
  const prefix = start > 0 ? "..." : "";
  const suffix = end < text.length ? "..." : "";
  return `${prefix}${text.slice(start, end)}${suffix}`;
}

/**
 * Purely clone a receipt and flip strictly 1 byte inside canonicalPayload while preserving
 * valid UTF-8 so UI and tests can display exact byte offset, hex delta, and before/after snippets.
 *
 * @param {object} receipt
 * @returns {{
 *   tamperedReceipt: object,
 *   byteOffset: number,
 *   originalByteHex: string,
 *   mutatedByteHex: string,
 *   originalSnippet: string,
 *   mutatedSnippet: string
 * }}
 */
export function tamperReceiptOneByte(receipt) {
  if (!receipt || typeof receipt !== "object" || typeof receipt.canonicalPayload !== "string" || !receipt.canonicalPayload.length) {
    throw new Error("Cannot tamper receipt without a non-empty canonicalPayload.");
  }

  const originalCanonical = receipt.canonicalPayload;
  const originalBytes = encoder.encode(originalCanonical);

  const targetCharIndex = pickTamperTargetIndex(originalCanonical);
  const byteOffset = encoder.encode(originalCanonical.slice(0, targetCharIndex)).length;
  const originalByte = originalBytes[byteOffset];
  const mutatedByte = mutateAsciiByte(originalByte);

  const mutatedBytes = new Uint8Array(originalBytes);
  mutatedBytes[byteOffset] = mutatedByte;
  const mutatedCanonical = decoder.decode(mutatedBytes);

  const tamperedReceipt = structuredClone(receipt);
  tamperedReceipt.canonicalPayload = mutatedCanonical;

  return {
    tamperedReceipt,
    byteOffset,
    originalByteHex: `0x${originalByte.toString(16).padStart(2, "0")}`,
    mutatedByteHex: `0x${mutatedByte.toString(16).padStart(2, "0")}`,
    originalSnippet: formatSnippet(originalCanonical, targetCharIndex),
    mutatedSnippet: formatSnippet(mutatedCanonical, targetCharIndex),
  };
}
