// Cross-origin read-only actions shared by SpecDrift Desk via bridge/action-bridge.html.
// Runs inside an isolated hidden iframe on SpecDrift Desk's origin; never touches any visitor tab state.
import { sanitizeForPeer, assertNoSecrets } from "../lib/oaw-sly-sanitizer.js";
import { compareContracts, detectContractFormat, parseContractInput } from "../lib/diffEngine.js";
import { CONTRACT_PRESETS } from "../lib/presets.js";

class SpecDriftBridgeActions {
  // Public contract diffing & sample schema endpoints expose zero visitor-private data.
  static EVERY_SITE = ["*"];

  static registerActions(actions) {
    actions.register(SpecDriftBridgeActions.diffApiContractAction());
    actions.register(SpecDriftBridgeActions.getActiveDiffAction());
    actions.register(SpecDriftBridgeActions.listEndpointsAction());
  }

  static diffApiContractAction() {
    return {
      name: "diff_api_contract",
      description:
        "Compare baseline and candidate OpenAPI 3.x specs or webhook payloads and return a sanitized structural drift verdict, risk score, and migration checklist.",
      effect: "read",
      availability: "bridge",
      callerOrigins: SpecDriftBridgeActions.EVERY_SITE,
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["baselineSpec", "candidateSpec"],
        properties: {
          baselineSpec: {
            type: "string",
            minLength: 2,
            maxLength: 30000,
            description: "JSON or YAML-like string of the baseline contract.",
          },
          candidateSpec: {
            type: "string",
            minLength: 2,
            maxLength: 30000,
            description: "JSON or YAML-like string of the candidate contract.",
          },
          format: {
            type: "string",
            enum: ["auto", "openapi", "webhook-payload", "json-schema"],
            description: "Optional contract format override.",
          },
        },
      },
      execute: (args) => {
        const requestedFormat = args.format || "auto";
        let schemaAware = requestedFormat === "openapi" || requestedFormat === "json-schema";
        if (requestedFormat === "auto") {
          try {
            const b = parseContractInput(args.baselineSpec);
            const c = parseContractInput(args.candidateSpec);
            const detected = detectContractFormat(b, c);
            schemaAware = detected === "openapi" || detected === "json-schema";
          } catch {
            schemaAware = false;
          }
        }
        const sanOptions = { schemaAware };
        const sanitizedInputs = sanitizeForPeer(
          { baseline: args.baselineSpec, candidate: args.candidateSpec },
          sanOptions
        );
        const report = compareContracts(
          sanitizedInputs.sanitized.baseline,
          sanitizedInputs.sanitized.candidate,
          { format: requestedFormat }
        );
        const output = {
          ok: true,
          format: report.format,
          summary: report.summary,
          endpoints: report.endpoints.slice(0, 40),
          changes: report.changes.slice(0, 40),
          migrationChecklist: report.migrationChecklist.slice(0, 20),
          redactionCount: sanitizedInputs.stats.totalRedacted,
        };
        assertNoSecrets(output, sanOptions);
        return output;
      },
    };
  }

  static getActiveDiffAction() {
    return {
      name: "get_active_diff",
      description:
        "Read the sanitized public reference contract drift demo (Broker Feed Spec Drift) and its risk score. Contains no visitor data.",
      effect: "read",
      availability: "bridge",
      callerOrigins: SpecDriftBridgeActions.EVERY_SITE,
      inputSchema: {
        type: "object",
        additionalProperties: false,
        properties: {
          includePaths: {
            type: "boolean",
            description: "Include detailed JSONPath changes.",
          },
        },
      },
      execute: (args = {}) => {
        const preset = CONTRACT_PRESETS["broker-feed-drift"];
        const report = compareContracts(preset.baseline, preset.candidate);
        const output = {
          ok: true,
          preset: preset.id,
          format: report.format,
          summary: report.summary,
          endpoints: report.endpoints,
          changes: args.includePaths === false ? [] : report.changes.slice(0, 40),
          migrationChecklist: report.migrationChecklist.slice(0, 20),
          peerSiteLink: new URL("../index.html", import.meta.url).href,
        };
        assertNoSecrets(output);
        return output;
      },
    };
  }

  static listEndpointsAction() {
    return {
      name: "list_endpoints",
      description:
        "List endpoints from SpecDrift Desk's public reference contract drift scenario.",
      effect: "read",
      availability: "bridge",
      callerOrigins: SpecDriftBridgeActions.EVERY_SITE,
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
      execute: (args = {}) => {
        const preset = CONTRACT_PRESETS["broker-feed-drift"];
        const report = compareContracts(preset.baseline, preset.candidate);
        const filter = args.severityFilter || "ALL";
        const endpoints =
          filter === "ALL"
            ? report.endpoints
            : report.endpoints.filter((ep) => ep.driftGrade === filter);
        const output = {
          ok: true,
          format: report.format,
          severityFilter: filter,
          endpointCount: endpoints.length,
          endpoints,
        };
        assertNoSecrets(output);
        return output;
      },
    };
  }
}

export const registerActions = SpecDriftBridgeActions.registerActions;
