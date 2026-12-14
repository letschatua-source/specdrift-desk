import assert from "node:assert/strict";
import test from "node:test";
import {
  assertNoSecrets,
  extractStructuralSchema,
  isValidLuhn,
  restoreRedacted,
  sanitizeForPeer,
} from "../index.js";

function buildFakeJwt() {
  const h = Buffer.from(JSON.stringify({ alg: "HS256", typ: "JWT" })).toString("base64url");
  const p = Buffer.from(JSON.stringify({ sub: "usr_42", role: "admin" })).toString("base64url");
  return `${h}.${p}.sig_998877665544332211`;
}

function buildFakePem() {
  return [
    "-----BEGIN RSA PRIVATE KEY-----",
    "MIIBOgIBAAJBALe7FakeTestKeyMaterial00000000000000000000000000000",
    "-----END RSA PRIVATE KEY-----",
  ].join("\n");
}

test("redacts all major API key prefixes, Bearer headers, JWTs, PEMs, emails, IPv4, and Luhn cards", () => {
  const jwt = buildFakeJwt();
  const pem = buildFakePem();
  const sample = {
    headers: {
      Authorization: "Bearer super_secret_bearer_token_987654321",
      "X-API-Key": "custom-header-secret-123",
    },
    keys: {
      openai: ["sk", "proj", "AbCdEfGhIjKlMnOpQrStUvWxYz123456"].join("-"),
      googleOld: ["AIza", "SyDaBcdEfGhIjKlMnOpQrStUvWxYz12345"].join(""),
      googleNew: ["AQ.", "Ab8RN6ExampleGoogleAiStudioToken12345"].join(""),
      github: ["ghp_", "1234567890abcdefghij1234567890abcd"].join(""),
      slack: ["xoxb", "1234567890", "1234567890123", "AbCdEfGhIjKlMnOpQrStUv"].join("-"),
      aws: ["AKIA", "IOSFODNN7EXAMPLE"].join(""),
      stripeWebhook: ["whsec_", "abcdef1234567890abcdef"].join(""),
      otari: ["otk_v1_eu_", "example_998877665544"].join(""),
    },
    jwt,
    pem,
    contact: {
      email: "alice.developer@fintech.example",
      clientIp: "203.0.113.42",
      testCard: "4111-1111-1111-1111",
    },
  };

  const { sanitized, findings, vault, stats } = sanitizeForPeer(sample);
  const serialized = JSON.stringify(sanitized);

  assert.equal(serialized.includes("super_secret_bearer_token_987654321"), false);
  assert.equal(serialized.includes("custom-header-secret-123"), false);
  assert.equal(serialized.includes("sk-proj-"), false);
  assert.equal(serialized.includes("AIzaSy"), false);
  assert.equal(serialized.includes("AQ.Ab8RN6"), false);
  assert.equal(serialized.includes("ghp_1234"), false);
  assert.equal(serialized.includes("xoxb-1234"), false);
  assert.equal(serialized.includes("AKIAIOSFODNN7EXAMPLE"), false);
  assert.equal(serialized.includes("whsec_abcdef"), false);
  assert.equal(serialized.includes("otk_v1_eu_"), false);
  assert.equal(serialized.includes(jwt), false);
  assert.equal(serialized.includes("BEGIN RSA PRIVATE KEY"), false);
  assert.equal(serialized.includes("alice.developer@fintech.example"), false);
  assert.equal(serialized.includes("203.0.113.42"), false);
  assert.equal(serialized.includes("4111-1111-1111-1111"), false);

  assert.ok(stats.totalRedacted >= 15);
  assert.ok(stats.uniqueSecrets >= 15);
  assert.ok(findings.every((f) => !JSON.stringify(f).includes("sk-proj-AbCdEfGhIjKlMnOpQrStUvWxYz123456")));
  assert.equal(assertNoSecrets(sanitized).clean, true);

  // Local restoration round-trip
  const restored = restoreRedacted(sanitized, vault);
  assert.deepEqual(restored, sample);
});

test("redacts sensitive JSON field names across nested objects, arrays, and prose", () => {
  const payload = {
    user: {
      accountNumber: "998811223344",
      ssn: "123-45-6789",
      password: "CorrectHorseBatteryStaple!",
      nestedSecrets: [
        { api_key: "vendor-key-001", secret: "hmac-999" },
        { customField: "safe-public-value" },
      ],
    },
    rawLog: 'POST /v1/hooks Authorization: Bearer my_live_token_abc123456 email=bob@corp.io custom_pin="8472"',
  };

  const { sanitized, vault, stats } = sanitizeForPeer(payload, {
    extraKeys: ["custom_pin"],
  });

  const text = JSON.stringify(sanitized);
  for (const leak of [
    "998811223344",
    "123-45-6789",
    "CorrectHorseBatteryStaple!",
    "vendor-key-001",
    "hmac-999",
    "my_live_token_abc123456",
    "bob@corp.io",
    "8472",
  ]) {
    assert.equal(text.includes(leak), false, `Secret leaked: ${leak}`);
  }
  assert.equal(sanitized.user.nestedSecrets[1].customField, "safe-public-value");
  assert.ok(stats.totalRedacted >= 8);
  assert.deepEqual(restoreRedacted(sanitized, vault), payload);
});

test("supports extraPatterns, schemaAware OpenAPI preservation, and assertNoSecrets egress guard", () => {
  const schemaWithExampleSecret = {
    openapi: "3.0.3",
    components: {
      schemas: {
        AuthInput: {
          type: "object",
          properties: {
            password: {
              type: "string",
              format: "password",
              example: "admin123456",
            },
            tenantCode: {
              type: "string",
              example: "INTERNAL-998877",
            },
          },
        },
      },
    },
  };

  const { sanitized, stats } = sanitizeForPeer(schemaWithExampleSecret, {
    schemaAware: true,
    extraPatterns: ["INTERNAL-\\d{6}"],
  });

  assert.equal(sanitized.components.schemas.AuthInput.properties.password.type, "string");
  assert.equal(sanitized.components.schemas.AuthInput.properties.password.format, "password");
  assert.notEqual(sanitized.components.schemas.AuthInput.properties.password.example, "admin123456");
  assert.notEqual(sanitized.components.schemas.AuthInput.properties.tenantCode.example, "INTERNAL-998877");
  assert.equal(stats.totalRedacted, 2);

  assert.throws(
    () => assertNoSecrets({ authorization: "Bearer raw_token_1234567890" }),
    /Egress blocked/
  );
});

test("validates Luhn numbers accurately without redacting version numbers or short IDs", () => {
  assert.equal(isValidLuhn("4111-1111-1111-1111"), true);
  assert.equal(isValidLuhn("4111-1111-1111-1112"), false);

  const nonSecret = {
    version: "3.0.3",
    orderId: "1234567890123", // 13 digits that fail Luhn
    timestampMs: 1734182400000,
  };
  const { sanitized, stats } = sanitizeForPeer(nonSecret);
  assert.equal(stats.totalRedacted, 0);
  assert.deepEqual(sanitized, nonSecret);

  const skeleton = extractStructuralSchema({ id: 42, active: true, tags: ["a"] });
  assert.deepEqual(skeleton, {
    type: "object",
    properties: {
      id: { type: "integer" },
      active: { type: "boolean" },
      tags: { type: "array", items: { type: "string" } },
    },
  });
});

test("rejects spoofed [REDACTED:...] prefix bypasses in strings and sensitive fields", () => {
  const spoofedPayload = {
    note: "[REDACTED:FAKE#0] Bearer sk-proj-SpoofedSecret1234567890",
    headers: {
      Authorization: "[REDACTED:FAKE#0] Bearer real_secret_9876543210",
    },
    api_key: "[REDACTED:FAKE#0] sk-proj-HiddenTailKey000111222",
    validPlaceholder: "[REDACTED:API_KEY#1]",
  };

  const { sanitized, stats } = sanitizeForPeer(spoofedPayload);
  const serialized = JSON.stringify(sanitized);

  assert.equal(serialized.includes("sk-proj-SpoofedSecret1234567890"), false);
  assert.equal(serialized.includes("real_secret_9876543210"), false);
  assert.equal(serialized.includes("sk-proj-HiddenTailKey000111222"), false);
  assert.ok(stats.totalRedacted >= 3);

  // Exact placeholders without trailing secrets stay untouched; spoofed ones still trip assertNoSecrets
  assert.equal(assertNoSecrets({ ok: "[REDACTED:API_KEY#1]" }).clean, true);
  assert.throws(
    () => assertNoSecrets("[REDACTED:FAKE#0] Bearer sk-proj-Leak999988887777"),
    /Egress blocked/
  );
});
