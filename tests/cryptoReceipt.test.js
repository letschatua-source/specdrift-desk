import assert from "node:assert/strict";
import test from "node:test";
import {
  RECEIPT_ALGORITHM,
  RECEIPT_SCHEMA,
  canonicalJson,
  getOrCreateSigningIdentity,
  signAuditReceipt,
  tamperReceiptOneByte,
  verifyAuditReceipt,
} from "../src/lib/cryptoReceipt.js";
import { compareContracts } from "../src/lib/diffEngine.js";
import { CONTRACT_PRESETS } from "../src/lib/presets.js";
import { SpecDriftWorkspace } from "../src/lib/workspaceCore.js";
import { assertNoSecrets, sanitizeForPeer } from "../packages/oaw-sly-sanitizer/index.js";

test("canonicalJson produces deterministic sorted JSON independent of key insertion order", () => {
  const a = { z: 1, a: { d: true, b: [3, undefined, { y: "hi", x: null }] }, skip: undefined };
  const b = { a: { b: [3, undefined, { x: null, y: "hi" }], d: true }, z: 1 };
  assert.equal(canonicalJson(a), canonicalJson(b));
  assert.equal(canonicalJson(a), '{"a":{"b":[3,null,{"x":null,"y":"hi"}],"d":true},"z":1}');
});

test("getOrCreateSigningIdentity generates and caches an ECDSA P-256 session identity", async () => {
  const id1 = await getOrCreateSigningIdentity();
  const id2 = await getOrCreateSigningIdentity();
  assert.equal(id1, id2);
  assert.equal(id1.publicKeyJwk.kty, "EC");
  assert.equal(id1.publicKeyJwk.crv, "P-256");
  assert.match(id1.keyFingerprint, /^[0-9a-f]{64}$/);
});

test("signAuditReceipt and verifyAuditReceipt pass for valid canonical receipts", async () => {
  const preset = CONTRACT_PRESETS["broker-feed-drift"];
  const diffReport = compareContracts(preset.baseline, preset.candidate);
  const sanitization = sanitizeForPeer({ baseline: preset.baseline, candidate: preset.candidate }, { schemaAware: true });

  const receipt = await signAuditReceipt({
    diffReport,
    sanitization,
    presetId: "broker-feed-drift",
    origin: "https://specdrift-desk.pages.dev",
    issuedAt: "2026-12-14T16:55:00.000Z",
  });

  assert.equal(receipt.schema, RECEIPT_SCHEMA);
  assert.equal(receipt.algorithm, RECEIPT_ALGORITHM);
  assert.equal(receipt.issuedAt, "2026-12-14T16:55:00.000Z");
  assert.equal(receipt.payload.slyDataVault.outboundSecretBytes, 0);
  assert.match(receipt.payloadSha256, /^[0-9a-f]{64}$/);
  assert.match(receipt.payload.findingsDigest, /^[0-9a-f]{64}$/);
  assert.ok(receipt.signatureB64Url.length >= 60);

  const verification = await verifyAuditReceipt(receipt);
  assert.equal(verification.valid, true);
  assert.equal(verification.envelopeValid, true);
  assert.equal(verification.hashValid, true);
  assert.equal(verification.signatureValid, true);
  assert.equal(verification.payloadSyncValid, true);
  assert.equal(verification.fingerprintValid, true);
  assert.equal(verification.expectedSha256, receipt.payloadSha256);
  assert.equal(verification.computedSha256, receipt.payloadSha256);

  const pinnedVerification = await verifyAuditReceipt(receipt, {
    expectedKeyFingerprint: receipt.keyFingerprint,
    trustedPublicKeyJwk: receipt.publicKeyJwk,
  });
  assert.equal(pinnedVerification.valid, true);
  assert.equal(pinnedVerification.fingerprintValid, true);
});

test("tamperReceiptOneByte flips strictly 1 byte without mutating original and verifyAuditReceipt rejects it", async () => {
  const preset = CONTRACT_PRESETS["stripe-webhook-v2"];
  const diffReport = compareContracts(preset.baseline, preset.candidate);
  const sanitization = sanitizeForPeer({ baseline: preset.baseline, candidate: preset.candidate }, { schemaAware: false });

  const receipt = await signAuditReceipt({
    diffReport,
    sanitization,
    presetId: "stripe-webhook-v2",
    origin: "https://specdrift-desk.pages.dev",
  });
  const receiptSnapshot = JSON.stringify(receipt);

  const tamper = tamperReceiptOneByte(receipt);
  assert.equal(JSON.stringify(receipt), receiptSnapshot, "Input receipt must not be mutated");

  const enc = new TextEncoder();
  const origBytes = enc.encode(receipt.canonicalPayload);
  const modBytes = enc.encode(tamper.tamperedReceipt.canonicalPayload);
  assert.equal(modBytes.length, origBytes.length);

  let diffByteCount = 0;
  let diffIndex = -1;
  for (let i = 0; i < origBytes.length; i++) {
    if (origBytes[i] !== modBytes[i]) {
      diffByteCount += 1;
      diffIndex = i;
    }
  }
  assert.equal(diffByteCount, 1);
  assert.equal(diffIndex, tamper.byteOffset);
  assert.notEqual(tamper.originalByteHex, tamper.mutatedByteHex);
  assert.notEqual(tamper.originalSnippet, tamper.mutatedSnippet);

  const result = await verifyAuditReceipt(tamper.tamperedReceipt);
  assert.equal(result.valid, false);
  assert.equal(result.hashValid, false);
  assert.equal(result.signatureValid, false);
  assert.equal(result.payloadSyncValid, false);
  assert.notEqual(result.expectedSha256, result.computedSha256);
});

test("verifyAuditReceipt catches signature tampering, payload desync, forged re-hashing, and key fingerprint tampering", async () => {
  const preset = CONTRACT_PRESETS["broker-feed-drift"];
  const diffReport = compareContracts(preset.baseline, preset.candidate);
  const receipt = await signAuditReceipt({
    diffReport,
    sanitization: { stats: { totalRedacted: 0, uniqueSecrets: 0 }, findings: [] },
    presetId: "broker-feed-drift",
  });

  // 1. Tamper signatureB64Url (flip an interior non-padding character so decoded bytes always change)
  const sigTampered = structuredClone(receipt);
  const tamperIdx = 10;
  const origChar = sigTampered.signatureB64Url[tamperIdx];
  const flippedChar = origChar === "A" ? "B" : "A";
  sigTampered.signatureB64Url =
    sigTampered.signatureB64Url.slice(0, tamperIdx) +
    flippedChar +
    sigTampered.signatureB64Url.slice(tamperIdx + 1);
  const sigResult = await verifyAuditReceipt(sigTampered);
  assert.equal(sigResult.valid, false);
  assert.equal(sigResult.hashValid, true);
  assert.equal(sigResult.payloadSyncValid, true);
  assert.equal(sigResult.signatureValid, false);

  // 2. Tamper payload object without touching canonicalPayload
  const payloadTampered = structuredClone(receipt);
  payloadTampered.payload.riskScore = 0;
  const payloadResult = await verifyAuditReceipt(payloadTampered);
  assert.equal(payloadResult.valid, false);
  assert.equal(payloadResult.hashValid, true);
  assert.equal(payloadResult.signatureValid, true);
  assert.equal(payloadResult.payloadSyncValid, false);

  // 3. Recompute payloadSha256 & sync payload after tampering without private key
  const forged = tamperReceiptOneByte(receipt).tamperedReceipt;
  forged.payload = JSON.parse(forged.canonicalPayload);
  const forgedHashBuf = await globalThis.crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(forged.canonicalPayload)
  );
  forged.payloadSha256 = [...new Uint8Array(forgedHashBuf)].map((b) => b.toString(16).padStart(2, "0")).join("");
  const forgedResult = await verifyAuditReceipt(forged);
  assert.equal(forgedResult.valid, false);
  assert.equal(forgedResult.hashValid, true);
  assert.equal(forgedResult.payloadSyncValid, true);
  assert.equal(forgedResult.signatureValid, false);

  // 4. Tamper keyFingerprint
  const fpTampered = structuredClone(receipt);
  fpTampered.keyFingerprint = "0".repeat(64);
  const fpResult = await verifyAuditReceipt(fpTampered);
  assert.equal(fpResult.valid, false);
  assert.equal(fpResult.fingerprintValid, false);
});

test("signed audit receipt and export bundle leak zero raw secrets from pii-token-leak-audit or custom webhook secrets", async () => {
  const ws = new SpecDriftWorkspace();
  ws.loadPreset("pii-token-leak-audit");

  const receipt = await ws.signCurrentAuditReceipt();
  assert.ok(receipt);
  assert.equal(receipt.payload.slyDataVault.outboundSecretBytes, 0);
  assert.ok(receipt.payload.slyDataVault.secretsStoredLocally >= 9);
  assert.ok(receipt.payload.slyDataVault.occurrencesScrubbed >= 9);
  assert.equal(assertNoSecrets(receipt.payload).clean, true);

  const serializedReceipt = JSON.stringify(receipt);
  const forbiddenSecrets = [
    "live_prod_session_token_998877665544332211",
    "sk-proj-TestDemoSecretKey0123456789AbCdEf",
    "sha256=9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
    "AKIAIOSFODNN7EXAMPLE",
    "ghp_1234567890abcdefghij1234567890abcd",
    "AIzaSyDaBcdEfGhIjKlMnOpQrStUvWxYz12345",
    "treasury.ops@acme-fintech.example",
    "198.51.100.77",
    "4111-1111-1111-1111",
    "884400112299",
    "123-45-6789",
  ];
  for (const secret of forbiddenSecrets) {
    assert.equal(serializedReceipt.includes(secret), false, `Receipt JSON leaked secret: ${secret}`);
  }

  // Also test raw Stripe-format / Bearer secrets injected into custom webhook specs
  const syntheticWebhookKey = ["sk", "live", "CustomWebhookSecret99887766"].join("_");
  const syntheticBearerKey = ["sk", "live", "BearerLeakValue11223344"].join("_");
  ws.setSpecs(
    JSON.stringify({
      event: syntheticWebhookKey,
      authorization: `Bearer ${syntheticBearerKey}`,
      amount: 10,
    }),
    JSON.stringify({
      event: syntheticWebhookKey,
      authorization: `Bearer ${syntheticBearerKey}`,
      amount: "10.00",
    })
  );
  const customReceipt = await ws.signCurrentAuditReceipt();
  assert.ok(customReceipt);
  const customJson = JSON.stringify(customReceipt);
  assert.equal(customJson.includes(syntheticWebhookKey), false);
  assert.equal(customJson.includes(syntheticBearerKey), false);
  assert.equal(assertNoSecrets(customReceipt.payload).clean, true);

  const exported = await ws.exportSanitizedAuditBundle({ format: "json+md", includeRegressionTests: true });
  assert.equal(exported.ok, true);
  assert.ok(exported.cryptoReceipt);
  const exportedVerify = await verifyAuditReceipt(exported.cryptoReceipt);
  assert.equal(exportedVerify.valid, true);
});

test("SpecDriftWorkspace stale-generation guard discards outdated async signing results", async () => {
  const ws = new SpecDriftWorkspace();
  ws.loadPreset("broker-feed-drift");
  const stalePromise = ws.signCurrentAuditReceipt();
  ws.loadPreset("stripe-webhook-v2");
  const staleResult = await stalePromise;
  assert.equal(staleResult, null);
  assert.equal(ws.getLatestReceipt(), null);

  const fresh = await ws.signCurrentAuditReceipt();
  assert.ok(fresh);
  assert.equal(fresh.payload.presetId, "stripe-webhook-v2");
  assert.equal(ws.getLatestReceipt(), fresh);
});

test("verifyAuditReceipt rejects non-canonical base64url trailing padding bits and non-64-byte signatures", async () => {
  const preset = CONTRACT_PRESETS["broker-feed-drift"];
  const diffReport = compareContracts(preset.baseline, preset.candidate);
  const receipt = await signAuditReceipt({
    diffReport,
    sanitization: { stats: { totalRedacted: 0, uniqueSecrets: 0 }, findings: [] },
    presetId: "broker-feed-drift",
  });

  // 64-byte IEEE P1363 raw ECDSA P-256 signature encodes to 86 canonical base64url chars (4 unused low bits in last char)
  assert.equal(receipt.signatureB64Url.length, 86);
  const b64UrlAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
  const lastChar = receipt.signatureB64Url.at(-1);
  const lastIdx = b64UrlAlphabet.indexOf(lastChar);
  assert.equal(lastIdx & 0x0f, 0, "Canonical 64-byte base64url must zero the 4 trailing padding bits");

  // Mutate only a trailing padding bit so decoded 64 bytes remain identical while base64url string is non-canonical
  const nonCanonicalSig = receipt.signatureB64Url.slice(0, -1) + b64UrlAlphabet[lastIdx ^ 1];
  const nonCanonicalReceipt = structuredClone(receipt);
  nonCanonicalReceipt.signatureB64Url = nonCanonicalSig;

  const nonCanonicalResult = await verifyAuditReceipt(nonCanonicalReceipt);
  assert.equal(nonCanonicalResult.valid, false);
  assert.equal(nonCanonicalResult.signatureValid, false);
  assert.equal(nonCanonicalResult.hashValid, true);
  assert.equal(nonCanonicalResult.payloadSyncValid, true);
  assert.equal(nonCanonicalResult.envelopeValid, true);
  assert.equal(nonCanonicalResult.fingerprintValid, true);

  // Reject canonical base64url with wrong byte length (e.g., 63 zero bytes -> 84 base64url chars)
  const shortSigReceipt = structuredClone(receipt);
  shortSigReceipt.signatureB64Url = "A".repeat(84);
  const shortSigResult = await verifyAuditReceipt(shortSigReceipt);
  assert.equal(shortSigResult.valid, false);
  assert.equal(shortSigResult.signatureValid, false);
});

test("verifyAuditReceipt validates envelope fields and always includes envelopeValid and fingerprintValid", async () => {
  const preset = CONTRACT_PRESETS["broker-feed-drift"];
  const diffReport = compareContracts(preset.baseline, preset.candidate);
  const receipt = await signAuditReceipt({
    diffReport,
    sanitization: { stats: { totalRedacted: 0, uniqueSecrets: 0 }, findings: [] },
    presetId: "broker-feed-drift",
    issuedAt: "2026-12-14T16:55:00.000Z",
  });

  // 1. Alter receipt.issuedAt without touching signed payload
  const issuedAtTampered = structuredClone(receipt);
  issuedAtTampered.issuedAt = "2099-01-01T00:00:00.000Z";
  const issuedAtRes = await verifyAuditReceipt(issuedAtTampered);
  assert.equal(issuedAtRes.valid, false);
  assert.equal(issuedAtRes.envelopeValid, false);
  assert.equal(issuedAtRes.hashValid, true);
  assert.equal(issuedAtRes.signatureValid, true);
  assert.equal(issuedAtRes.payloadSyncValid, true);
  assert.equal(issuedAtRes.fingerprintValid, true);

  // 2. Alter receipt.algorithm
  const algTampered = structuredClone(receipt);
  algTampered.algorithm = "RSASSA-PKCS1-v1_5";
  const algRes = await verifyAuditReceipt(algTampered);
  assert.equal(algRes.valid, false);
  assert.equal(algRes.envelopeValid, false);

  // 3. Alter receipt.schema and payload.schema
  const schemaTampered = structuredClone(receipt);
  schemaTampered.schema = "evil.receipt/v99";
  const schemaRes = await verifyAuditReceipt(schemaTampered);
  assert.equal(schemaRes.valid, false);
  assert.equal(schemaRes.envelopeValid, false);

  const payloadSchemaTampered = structuredClone(receipt);
  payloadSchemaTampered.payload.schema = "evil.receipt/v99";
  payloadSchemaTampered.canonicalPayload = canonicalJson(payloadSchemaTampered.payload);
  const payloadSchemaRes = await verifyAuditReceipt(payloadSchemaTampered);
  assert.equal(payloadSchemaRes.valid, false);
  assert.equal(payloadSchemaRes.envelopeValid, false);

  // 4. Non-plain-object payload (Array) rejected
  const arrayPayload = structuredClone(receipt);
  arrayPayload.payload = [];
  arrayPayload.canonicalPayload = "[]";
  const arrayRes = await verifyAuditReceipt(arrayPayload);
  assert.equal(arrayRes.valid, false);
  assert.equal(arrayRes.envelopeValid, false);

  // 5. Missing/empty canonicalPayload still computes and returns envelopeValid & fingerprintValid
  const missingCanonical = structuredClone(receipt);
  missingCanonical.canonicalPayload = "";
  const missingCanonicalRes = await verifyAuditReceipt(missingCanonical);
  assert.equal(missingCanonicalRes.valid, false);
  assert.equal(missingCanonicalRes.envelopeValid, true);
  assert.equal(missingCanonicalRes.fingerprintValid, true);

  const nullRes = await verifyAuditReceipt(null);
  assert.equal(nullRes.valid, false);
  assert.equal(nullRes.envelopeValid, false);
  assert.equal(nullRes.fingerprintValid, false);
});

test("verifyAuditReceipt rejects untrusted keypair substitution when expectedKeyFingerprint or trustedPublicKeyJwk is pinned", async () => {
  const sessionIdentity = await getOrCreateSigningIdentity();
  const rogueIdentity = await getOrCreateSigningIdentity({ forceNew: true });
  assert.notEqual(rogueIdentity.keyFingerprint, sessionIdentity.keyFingerprint);

  const preset = CONTRACT_PRESETS["broker-feed-drift"];
  const diffReport = compareContracts(preset.baseline, preset.candidate);
  const rogueReceipt = await signAuditReceipt({
    diffReport,
    sanitization: { stats: { totalRedacted: 0, uniqueSecrets: 0 }, findings: [] },
    presetId: "broker-feed-drift",
    identity: rogueIdentity,
  });

  // Self-consistent standalone receipt passes without pinning...
  const unpinned = await verifyAuditReceipt(rogueReceipt);
  assert.equal(unpinned.valid, true);
  assert.equal(unpinned.fingerprintValid, true);

  // ...but MUST fail when pinned to the session identity's expectedKeyFingerprint
  const pinnedFp = await verifyAuditReceipt(rogueReceipt, {
    expectedKeyFingerprint: sessionIdentity.keyFingerprint,
  });
  assert.equal(pinnedFp.valid, false);
  assert.equal(pinnedFp.fingerprintValid, false);
  assert.equal(pinnedFp.envelopeValid, true);
  assert.equal(pinnedFp.hashValid, true);
  assert.equal(pinnedFp.signatureValid, true);
  assert.equal(pinnedFp.payloadSyncValid, true);

  // Also rejected when pinned via trustedPublicKeyJwk
  const pinnedJwk = await verifyAuditReceipt(rogueReceipt, {
    trustedPublicKeyJwk: sessionIdentity.publicKeyJwk,
  });
  assert.equal(pinnedJwk.valid, false);
  assert.equal(pinnedJwk.fingerprintValid, false);

  // Empty expectedKeyFingerprint fails closed rather than bypassing pinning
  const emptyPin = await verifyAuditReceipt(rogueReceipt, {
    expectedKeyFingerprint: "",
  });
  assert.equal(emptyPin.valid, false);
  assert.equal(emptyPin.fingerprintValid, false);
});
