/**
 * 3 realistic, battle-tested contract drift presets for SpecDrift Desk.
 * Note: Preset 3 intentionally embeds synthetic leaked credentials & PII to prove
 * oaw-sly-sanitizer browser-local sly_data isolation in real time.
 */

export const CONTRACT_PRESETS = {
  "broker-feed-drift": {
    id: "broker-feed-drift",
    title: "Broker Feed Spec Drift",
    badge: "OpenAPI 3.0",
    description:
      "MT5 / broker symbol specification & quote tick REST contract where a silent broker upgrade changed tickSize to string, tightened volume limits, and removed swapFree.",
    baseline: {
      openapi: "3.0.3",
      info: { title: "Broker Symbol & Quote Feed API", version: "1.4.0" },
      paths: {
        "/v1/symbols/{symbol}/spec": {
          get: {
            summary: "Read live broker symbol specification",
            parameters: [
              {
                name: "symbol",
                in: "path",
                required: true,
                schema: { type: "string", minLength: 3 },
              },
              {
                name: "includeMarginTiers",
                in: "query",
                required: false,
                schema: { type: "boolean" },
              },
            ],
            responses: {
              "200": {
                description: "Contract specification",
                content: {
                  "application/json": {
                    schema: {
                      type: "object",
                      required: ["symbol", "tickSize", "digits", "contractSize", "executionMode"],
                      properties: {
                        symbol: { type: "string" },
                        tickSize: { type: "number", minimum: 0.00001 },
                        digits: { type: "integer", minimum: 0, maximum: 8 },
                        contractSize: { type: "number", minimum: 1 },
                        minLot: { type: "number", minimum: 0.01 },
                        maxLot: { type: "number", maximum: 100 },
                        swapFree: { type: "boolean", nullable: true },
                        executionMode: {
                          type: "string",
                          enum: ["MARKET", "INSTANT", "EXCHANGE"],
                        },
                      },
                    },
                  },
                },
              },
            },
          },
        },
        "/v1/orders/precheck": {
          post: {
            summary: "Validate order margin & stop-level constraints",
            requestBody: {
              required: true,
              content: {
                "application/json": {
                  schema: {
                    type: "object",
                    required: ["symbol", "volume"],
                    properties: {
                      symbol: { type: "string" },
                      volume: { type: "number", minimum: 0.01, maximum: 50 },
                    },
                  },
                },
              },
            },
            responses: {
              "200": {
                description: "Precheck result",
                content: {
                  "application/json": {
                    schema: {
                      type: "object",
                      required: ["allowed"],
                      properties: {
                        allowed: { type: "boolean" },
                      },
                    },
                  },
                },
              },
            },
          },
        },
      },
    },
    candidate: {
      openapi: "3.0.3",
      info: { title: "Broker Symbol & Quote Feed API", version: "2.0.0" },
      paths: {
        "/v1/symbols/{symbol}/spec": {
          get: {
            summary: "Read live broker symbol specification",
            parameters: [
              {
                name: "symbol",
                in: "path",
                required: true,
                schema: { type: "string", minLength: 3 },
              },
            ],
            responses: {
              "200": {
                description: "Contract specification",
                content: {
                  "application/json": {
                    schema: {
                      type: "object",
                      required: ["symbol", "tickSize", "digits", "executionMode"],
                      properties: {
                        symbol: { type: "string" },
                        tickSize: { type: "string" },
                        digits: { type: "integer", minimum: 0, maximum: 5 },
                        minLot: { type: "number", minimum: 0.1 },
                        maxLot: { type: "number", maximum: 50 },
                        swapFree: { type: "boolean", nullable: false },
                        executionMode: {
                          type: "string",
                          enum: ["MARKET", "EXCHANGE", "RFQ"],
                        },
                        freezeLevel: { type: "integer" },
                      },
                    },
                  },
                },
              },
            },
          },
        },
        "/v1/orders/precheck": {
          post: {
            summary: "Validate order margin & stop-level constraints",
            requestBody: {
              required: true,
              content: {
                "application/json": {
                  schema: {
                    type: "object",
                    required: ["symbol", "volume", "accountClass"],
                    properties: {
                      symbol: { type: "string" },
                      volume: { type: "number", minimum: 0.1, maximum: 25 },
                      accountClass: { type: "string", enum: ["ECN", "STANDARD"] },
                    },
                  },
                },
              },
            },
            responses: {
              "202": {
                description: "Precheck queued",
                content: {
                  "application/json": {
                    schema: {
                      type: "object",
                      required: ["allowed"],
                      properties: {
                        allowed: { type: "boolean" },
                      },
                    },
                  },
                },
              },
            },
          },
        },
        "/v1/symbols/{symbol}/sessions": {
          get: {
            summary: "Read market session schedule",
            responses: {
              "200": {
                description: "Sessions",
                content: {
                  "application/json": {
                    schema: {
                      type: "object",
                      properties: { timezone: { type: "string" } },
                    },
                  },
                },
              },
            },
          },
        },
      },
    },
  },

  "stripe-webhook-v2": {
    id: "stripe-webhook-v2",
    title: "Stripe-Style Webhook Breaking Change",
    badge: "Webhook Payload",
    description:
      "Production payment webhook migration where the signature header was renamed, event name shifted, amount changed from integer cents to formatted string, and customer_email was dropped.",
    baseline: {
      id: "evt_3Q9xK2L98a112",
      event: "invoice.payment_succeeded",
      api_version: "2024-06-20",
      headers: {
        "Stripe-Signature": "t=1734182400,v1=5257a869e7ecebeda32affa62cdca3fa51cad7e77a0e56ff536d0ce8e108d8bd",
        "Content-Type": "application/json",
      },
      data: {
        object: {
          invoice_id: "in_1049281",
          amount_paid: 4900,
          currency: "usd",
          customer: {
            id: "cus_99182",
            tier: "pro",
          },
          lines: [
            {
              price_id: "price_pro_monthly",
              quantity: 2,
              proration: false,
            },
          ],
          metadata: {
            workspace_id: "ws_1234",
            coupon_applied: null,
          },
        },
      },
    },
    candidate: {
      id: "evt_3Q9xK2L98a112",
      event: "billing.invoice.settled_v2",
      api_version: "2026-11-01",
      headers: {
        "X-Billing-Signature-V2": "v2=88a12bb0921f991a774b0019c87123aa9012fe",
        "Content-Type": "application/json",
      },
      data: {
        object: {
          invoice_id: "in_1049281",
          amount_paid: "49.00",
          currency: "USD",
          customer: ["cus_99182", "pro"],
          lines: [
            {
              price_id: "price_pro_monthly",
              proration: false,
              tax_rate: 0.2,
            },
          ],
          metadata: {
            workspace_id: "ws_1234",
          },
          settlement_rail: "sepa_instant",
        },
      },
    },
  },

  "pii-token-leak-audit": {
    id: "pii-token-leak-audit",
    title: "PII / Auth Token Leak Audit",
    badge: "sly_data Shield",
    description:
      "Raw captured webhook debug trace containing live Authorization Bearer tokens, JWTs, OpenAI/GitHub/AWS/Google keys, Luhn card numbers, emails, and client IPs — proving zero secrets leave browser-local sly_data.",
    baseline: {
      event: "payout.settlement.created",
      headers: {
        Authorization: "Bearer live_prod_session_token_998877665544332211",
        "X-API-Key": "sk-proj-TestDemoSecretKey0123456789AbCdEf",
        "X-Hub-Signature-256": "sha256=9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
      },
      auth_context: {
        jwt: "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c3JfODg0MiIsIm9yZyI6ImZpbnRlY2gifQ.c2lnXzk5ODg3NzY2NTQ0MzMyMjEx",
        aws_access_key: "AKIAIOSFODNN7EXAMPLE",
        github_pat: "ghp_1234567890abcdefghij1234567890abcd",
        google_key: "AIzaSyDaBcdEfGhIjKlMnOpQrStUvWxYz12345",
      },
      customer: {
        email: "treasury.ops@acme-fintech.example",
        ip_address: "198.51.100.77",
        card_number: "4111-1111-1111-1111",
        account_number: "884400112299",
        ssn: "123-45-6789",
      },
      settlement: {
        payout_id: "po_88123",
        amount_cents: 125000,
        currency: "usd",
        status: "pending",
      },
    },
    candidate: {
      event: "payout.settlement.created",
      headers: {
        Authorization: "Bearer live_prod_session_token_998877665544332211",
        "X-API-Key": "sk-proj-TestDemoSecretKey0123456789AbCdEf",
        "X-Hub-Signature-256": "sha256=9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
      },
      auth_context: {
        jwt: "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c3JfODg0MiIsIm9yZyI6ImZpbnRlY2gifQ.c2lnXzk5ODg3NzY2NTQ0MzMyMjEx",
        aws_access_key: "AKIAIOSFODNN7EXAMPLE",
        github_pat: "ghp_1234567890abcdefghij1234567890abcd",
        google_key: "AIzaSyDaBcdEfGhIjKlMnOpQrStUvWxYz12345",
      },
      customer: {
        email: "treasury.ops@acme-fintech.example",
        ip_address: "198.51.100.77",
        card_number: "4111-1111-1111-1111",
        account_number: "884400112299",
        ssn: "123-45-6789",
      },
      settlement: {
        payout_id: "po_88123",
        amount_cents: "1250.00",
        currency: "usd",
        status: null,
        corridor: "SEPA_INSTANT",
      },
    },
  },
};

export function listPresetIds() {
  return Object.keys(CONTRACT_PRESETS);
}
