// Registers SpecDrift Desk's 7 page-local OAW MVP Profile 0.3 actions.
// All raw credentials/PII stay strictly inside browser-local `sly_data`.
import { getWorkspace } from "./lib/workspaceCore.js";

class SpecDriftSiteActions {
  static registerActions(actions) {
    actions.register(SpecDriftSiteActions.getActiveDiffAction());
    actions.register(SpecDriftSiteActions.listEndpointsAction());
    actions.register(SpecDriftSiteActions.highlightBreakingChangeAction());
    actions.register(SpecDriftSiteActions.loadSamplePairAction());
    actions.register(SpecDriftSiteActions.applyRedactionRulesAction());
    actions.register(SpecDriftSiteActions.exportSanitizedAuditBundleAction());
    actions.register(SpecDriftSiteActions.clearWorkspaceAction());
  }

  static getActiveDiffAction() {
    return {
      name: "get_active_diff",
      description:
        "Read the sanitized active contract diff summary, riskScore, riskGrade, redacted secret counts, endpoints, and JSONPath changes. Raw credentials never leave local sly_data. Call before answering about the loaded contract.",
      effect: "read",
      availability: "local-only",
      slyData: {
        reads: ["local_redaction_vault"],
        writes: ["sly_vault_count", "sanitized_contract_summary"],
      },
      inputSchema: {
        type: "object",
        additionalProperties: false,
        properties: {
          includePaths: {
            type: "boolean",
            description: "Include detailed JSONPath changes and migration checklist items.",
          },
        },
      },
      execute: (args) => getWorkspace().getActiveDiff(args || {}),
    };
  }

  static listEndpointsAction() {
    return {
      name: "list_endpoints",
      description:
        "List every API endpoint or webhook event in the active contract diff with drift severity counts. Changes nothing.",
      effect: "read",
      availability: "local-only",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        properties: {
          severityFilter: {
            type: "string",
            enum: ["ALL", "BREAKING", "HIGH_RISK", "COMPATIBLE"],
            description: "Optional filter by endpoint drift grade.",
          },
        },
      },
      execute: (args) => getWorkspace().listEndpoints(args || {}),
    };
  }

  static highlightBreakingChangeAction() {
    return {
      name: "highlight_breaking_change",
      description:
        "Call only when the visitor asks to inspect or jump to a diff entry. Scrolls and highlights the matching endpoint and JSONPath in the diff viewer.",
      effect: "write",
      availability: "local-only",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["jsonPath"],
        properties: {
          endpoint: {
            type: "string",
            maxLength: 200,
            description: "Optional endpoint or webhook label from website_list_endpoints.",
          },
          jsonPath: {
            type: "string",
            minLength: 1,
            maxLength: 300,
            description: "Exact JSONPath pointer from website_get_active_diff.",
          },
        },
      },
      execute: (args) => getWorkspace().highlightChange(args),
    };
  }

  static loadSamplePairAction() {
    return {
      name: "load_sample_pair",
      description:
        "Call only when the visitor asks to switch contract scenarios. Loads one of the built-in contract presets into Baseline/Candidate editors and re-runs sanitization and diffing.",
      effect: "write",
      availability: "local-only",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["fixtureId"],
        properties: {
          fixtureId: {
            type: "string",
            enum: ["broker-feed-drift", "stripe-webhook-v2", "pii-token-leak-audit"],
            description: "Preset contract drift scenario identifier.",
          },
        },
      },
      execute: (args) => getWorkspace().loadPreset(args.fixtureId),
    };
  }

  static applyRedactionRulesAction() {
    return {
      name: "apply_redaction_rules",
      description:
        "Call only when the visitor asks to add custom secret field names or regex patterns to oaw-sly-sanitizer. Updates local redaction rules and re-scrubs previews.",
      effect: "write",
      availability: "local-only",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        properties: {
          extraKeys: {
            type: "array",
            maxItems: 30,
            items: { type: "string", minLength: 1, maxLength: 64 },
            description: "Additional JSON field names to redact locally.",
          },
          extraPatterns: {
            type: "array",
            maxItems: 20,
            items: { type: "string", minLength: 1, maxLength: 160 },
            description: "Additional regex patterns to redact locally.",
          },
        },
      },
      execute: (args) => getWorkspace().applyRedactionRules(args || {}),
    };
  }

  static exportSanitizedAuditBundleAction() {
    return {
      name: "export_sanitized_audit_bundle",
      description:
        "Export a secret-free sanitized JSON and Markdown audit bundle with SHA-256 digest and regression tests. The browser asks the visitor to confirm before exporting.",
      effect: "irreversible",
      availability: "local-only",
      slyData: {
        reads: ["sanitized_contract_summary"],
        writes: ["audit_bundle_digest"],
      },
      inputSchema: {
        type: "object",
        additionalProperties: false,
        properties: {
          format: {
            type: "string",
            enum: ["json+md", "json", "markdown"],
            description: "Export format (defaults to json+md).",
          },
          includeRegressionTests: {
            type: "boolean",
            description: "Include generated Vitest/Jest regression tests.",
          },
        },
      },
      execute: (args) => getWorkspace().exportSanitizedAuditBundle(args || {}),
    };
  }

  static clearWorkspaceAction() {
    return {
      name: "clear_workspace",
      description:
        "Wipe loaded contracts, diff results, custom redaction rules, and local sly_data vault. The browser asks the visitor to confirm before clearing.",
      effect: "irreversible",
      availability: "local-only",
      slyData: {
        reads: [],
        writes: ["sly_vault_count", "sanitized_contract_summary"],
      },
      inputSchema: {
        type: "object",
        additionalProperties: false,
        properties: {},
      },
      execute: () => getWorkspace().clearWorkspace(),
    };
  }
}

export const registerActions = SpecDriftSiteActions.registerActions;
