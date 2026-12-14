import assert from "node:assert/strict";
import test from "node:test";
import { compareContracts, parseContractInput } from "../src/lib/diffEngine.js";
import { CONTRACT_PRESETS } from "../src/lib/presets.js";

test("detects all OpenAPI 3.x BREAKING, HIGH_RISK, and COMPATIBLE changes accurately", () => {
  const baseline = {
    openapi: "3.0.3",
    paths: {
      "/v1/orders": {
        get: {
          parameters: [
            { name: "limit", in: "query", required: false, schema: { type: "integer", maximum: 100 } },
          ],
          responses: {
            "200": {
              description: "ok",
              content: {
                "application/json": {
                  schema: {
                    type: "object",
                    required: ["id", "total", "status"],
                    properties: {
                      id: { type: "string" },
                      total: { type: "number" },
                      status: { type: "string", enum: ["OPEN", "FILLED", "CANCELLED"] },
                      note: { type: "string", nullable: true },
                      legacyTag: { type: "string" },
                    },
                  },
                },
              },
            },
          },
        },
        post: {
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  required: ["symbol"],
                  properties: {
                    symbol: { type: "string", minLength: 2 },
                    qty: { type: "number", minimum: 1 },
                  },
                },
              },
            },
          },
          responses: {
            "200": { description: "created" },
          },
        },
      },
      "/v1/legacy": {
        delete: {
          responses: { "204": { description: "deleted" } },
        },
      },
    },
  };

  const candidate = {
    openapi: "3.0.3",
    paths: {
      "/v1/orders": {
        get: {
          parameters: [
            { name: "limit", in: "query", required: false, schema: { type: "integer", maximum: 50 } },
          ],
          responses: {
            "200": {
              description: "ok",
              content: {
                "application/json": {
                  schema: {
                    type: "object",
                    required: ["id", "status"],
                    properties: {
                      // total removed (BREAKING)
                      id: { type: "integer" }, // type change string -> integer (BREAKING)
                      status: { type: "string", enum: ["OPEN", "FILLED", "PARTIAL"] }, // CANCELLED removed, PARTIAL added
                      note: { type: "string", nullable: false }, // nullable narrowed (BREAKING)
                      // legacyTag removed (optional -> HIGH_RISK)
                      cursor: { type: "string" }, // new optional field (COMPATIBLE)
                    },
                  },
                },
              },
            },
          },
        },
        post: {
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  required: ["symbol", "idempotencyKey"],
                  properties: {
                    symbol: { type: "string", minLength: 4 }, // constraint tightened (HIGH_RISK)
                    qty: { type: "number", minimum: 1 },
                    idempotencyKey: { type: "string" }, // new required request field (HIGH_RISK)
                  },
                },
              },
            },
          },
          responses: {
            "201": { description: "created" }, // status code changed 200 -> 201 (HIGH_RISK)
          },
        },
      },
      "/v1/health": {
        get: { responses: { "200": { description: "healthy" } } }, // new endpoint (COMPATIBLE)
      },
    },
  };

  const report = compareContracts(baseline, candidate);
  assert.equal(report.format, "openapi");
  assert.equal(report.summary.riskGrade, "BLOCK_RELEASE");
  assert.ok(report.summary.riskScore >= 85);

  const cats = new Set(report.changes.map((c) => c.category));
  assert.ok(cats.has("REMOVED_ENDPOINT"));
  assert.ok(cats.has("REMOVED_REQUIRED_FIELD"));
  assert.ok(cats.has("TYPE_CHANGE"));
  assert.ok(cats.has("ENUM_REMOVED"));
  assert.ok(cats.has("ENUM_EXPANDED"));
  assert.ok(cats.has("NULLABLE_NARROWED"));
  assert.ok(cats.has("REMOVED_OPTIONAL_FIELD"));
  assert.ok(cats.has("CONSTRAINT_TIGHTENED"));
  assert.ok(cats.has("NEW_REQUIRED_REQUEST_FIELD"));
  assert.ok(cats.has("STATUS_CODE_CHANGED"));
  assert.ok(cats.has("NEW_OPTIONAL_FIELD"));
  assert.ok(cats.has("NEW_ENDPOINT"));

  assert.ok(report.migrationChecklist.length >= 6);
  assert.ok(report.regressionTests.includes("describe("));
  assert.ok(report.regressionTests.includes("expect("));
});

test("detects webhook payload drift including signature header rename, event rename, object->array, and nested items", () => {
  const preset = CONTRACT_PRESETS["stripe-webhook-v2"];
  const report = compareContracts(preset.baseline, preset.candidate);

  assert.equal(report.format, "webhook-payload");
  assert.equal(report.summary.riskGrade, "BLOCK_RELEASE");
  assert.ok(report.summary.breakingCount >= 4);

  const cats = new Set(report.changes.map((c) => c.category));
  assert.ok(cats.has("WEBHOOK_EVENT_RENAMED"));
  assert.ok(cats.has("WEBHOOK_SIGNATURE_CHANGED"));
  assert.ok(cats.has("TYPE_CHANGE"));
  assert.ok(cats.has("REMOVED_REQUIRED_FIELD"));
  assert.ok(cats.has("NEW_OPTIONAL_FIELD"));

  const objToArray = report.changes.find((c) => c.jsonPath === "$.data.object.customer");
  assert.equal(objToArray.before, "object");
  assert.equal(objToArray.after, "array");
  assert.equal(objToArray.severity, "BREAKING");
});

test("resolves OpenAPI $ref components, allOf composition, and YAML-like OpenAPI input safely", () => {
  const yamlBaseline = `
openapi: 3.0.3
paths:
  /v1/items:
    get:
      responses:
        "200":
          description: ok
          content:
            application/json:
              schema:
                $ref: "#/components/schemas/Item"
components:
  schemas:
    Item:
      type: object
      required:
        - id
      properties:
        id:
          type: string
        price:
          type: number
`;
  const candObj = parseContractInput(yamlBaseline);
  candObj.components.schemas.Item.properties.price.type = "string";
  candObj.components.schemas.Item.properties.currency = { type: "string" };

  const report = compareContracts(yamlBaseline, candObj);
  assert.equal(report.format, "openapi");
  assert.equal(report.summary.breakingCount, 1);
  assert.equal(report.summary.compatibleCount, 1);
  assert.equal(report.changes[0].category, "TYPE_CHANGE");
  assert.equal(report.changes[0].jsonPath, "$.paths['/v1/items'].get.responses.200.price");
});

test("scores SAFE when only compatible additive changes are present and handles clean identical contracts", () => {
  const base = { id: "ord_1", amount: 25 };
  const identical = compareContracts(base, base);
  assert.equal(identical.summary.riskScore, 0);
  assert.equal(identical.summary.riskGrade, "SAFE");
  assert.equal(identical.summary.totalChanges, 0);

  const additive = compareContracts(base, { id: "ord_1", amount: 25, trace_id: "tr_9" });
  assert.equal(additive.summary.riskGrade, "SAFE");
  assert.equal(additive.summary.compatibleCount, 1);
  assert.ok(additive.summary.riskScore <= 20);
});

test("scores CAUTION when high-risk constraint/optional changes exist without breaking changes", () => {
  const base = {
    openapi: "3.0.3",
    paths: {
      "/v1/search": {
        get: {
          parameters: [
            { name: "q", in: "query", required: false, schema: { type: "string", minLength: 1 } },
          ],
          responses: { "200": { description: "ok" } },
        },
      },
    },
  };
  const cand = {
    openapi: "3.0.3",
    paths: {
      "/v1/search": {
        get: {
          parameters: [
            { name: "q", in: "query", required: false, schema: { type: "string", minLength: 5 } },
          ],
          responses: { "200": { description: "ok" } },
        },
      },
    },
  };
  const report = compareContracts(base, cand);
  assert.equal(report.summary.breakingCount, 0);
  assert.equal(report.summary.highRiskCount, 1);
  assert.equal(report.summary.riskGrade, "CAUTION");
});

test("handles recursive $ref schemas without stack overflow", () => {
  const recursiveBase = {
    openapi: "3.0.3",
    paths: {
      "/v1/tree": {
        get: {
          responses: {
            "200": {
              description: "ok",
              content: {
                "application/json": {
                  schema: { $ref: "#/components/schemas/TreeNode" },
                },
              },
            },
          },
        },
      },
    },
    components: {
      schemas: {
        TreeNode: {
          type: "object",
          required: ["id"],
          properties: {
            id: { type: "string" },
            children: {
              type: "array",
              items: { $ref: "#/components/schemas/TreeNode" },
            },
          },
        },
      },
    },
  };

  const recursiveCand = structuredClone(recursiveBase);
  recursiveCand.components.schemas.TreeNode.properties.id.type = "integer";

  const report = compareContracts(recursiveBase, recursiveCand);
  assert.equal(report.summary.breakingCount, 1);
  assert.equal(report.changes[0].category, "TYPE_CHANGE");
  assert.equal(report.changes[0].jsonPath, "$.paths['/v1/tree'].get.responses.200.id");
});

test("supports leading YAML comments, OpenAPI 3.1 webhooks JSONPaths, RFC 6901 pointer escaping, and safe test title generation", () => {
  const yamlWithLeadingComments = `# Spec comment line 1
# Spec comment line 2

openapi: 3.1.0
webhooks:
  orderCreated:
    post:
      requestBody:
        required: false
        content:
          application/json:
            schema:
              type: object
              required:
                - eventId
              properties:
                eventId:
                  type: string
      responses:
        "200":
          description: ack
`;

  const candDoc = parseContractInput(yamlWithLeadingComments);
  candDoc.webhooks.orderCreated.post.requestBody.required = true;
  delete candDoc.webhooks.orderCreated.post.requestBody.content["application/json"].schema.properties.eventId;
  candDoc.webhooks.orderCreated.post.responses = {
    "202": { description: "accepted" },
  };
  // Inject a path with "/" and "~" + quotes/newlines to verify RFC 6901 + safe JS test generation
  candDoc.paths = {
    "/v1/orders~beta/{id}": {
      get: {
        responses: {
          "200": {
            description: "ok",
            content: {
              "application/json": {
                schema: { type: "object", properties: {} },
              },
            },
          },
        },
      },
    },
  };

  const baseDoc = parseContractInput(yamlWithLeadingComments);
  baseDoc.paths = {
    "/v1/orders~beta/{id}": {
      get: {
        responses: {
          "200": {
            description: "ok",
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  required: ['weird"name`line\nbreak'],
                  properties: { 'weird"name`line\nbreak': { type: "string" } },
                },
              },
            },
          },
        },
      },
    },
  };

  const report = compareContracts(baseDoc, candDoc);
  const paths = report.changes.map((c) => c.jsonPath);
  assert.ok(paths.some((p) => p.startsWith("$.webhooks['orderCreated'].post.requestBody")));
  assert.ok(paths.some((p) => p.startsWith("$.webhooks['orderCreated'].post.responses")));

  const escapedPatch = report.jsonPatches.find((p) => p.path.includes("~1v1~1orders~0beta~1{id}"));
  assert.ok(escapedPatch, "Expected RFC 6901 ~0/~1 escaped JSON Pointer");

  // Verify generated regressionTests parse as valid JS syntax (no broken quotes/newlines)
  assert.doesNotThrow(() => new Function(report.regressionTests.replace(/^import .*$/m, "")));
});
