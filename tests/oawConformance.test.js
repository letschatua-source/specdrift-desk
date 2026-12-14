import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import test from "node:test";

import { ActionRegistry } from "../public/runtime/actions.js";
import {
  AgentNetwork,
  allowedDownstreamSly,
  allowedFromDownstreamSly,
  allowedUpstreamSly,
  filterSlyData,
  validateNetwork,
} from "../public/runtime/kernel.js";
import { buildToolTable, dispatchToolCall } from "../public/runtime/runner.js";
import { TraceBus } from "../public/runtime/trace.js";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const PUBLIC = path.join(ROOT, "public");
const BASE = "https://specdrift-desk.pages.dev";

async function readJson(relPath) {
  return JSON.parse(await readFile(path.join(PUBLIC, relPath), "utf8"));
}

test("agent-manifest.json conforms strictly to OAW MVP Profile 0.3", async () => {
  const manifest = await readJson("agent-manifest.json");
  const networkJson = await readJson("specdrift.network.json");

  assert.equal(manifest.brand, "SpecDrift Desk Assistant");
  assert.ok(Array.isArray(manifest.networks) && manifest.networks.length === 1);
  assert.equal(manifest.networks[0].name, "specdrift");
  assert.equal(manifest.networks[0].front_man, "drift_orchestrator");
  assert.equal(manifest.networks[0].hocon, "./specdrift.network.json");
  assert.deepEqual(manifest.networks[0].sample_queries, networkJson.metadata.sample_queries);

  assert.equal(manifest.deployment?.mode, "static");
  assert.equal(manifest.deployment?.direct_byok, true);
  assert.equal(manifest.llm_router?.base_url, "https://api.otari.ai/api/v1");
  assert.equal(manifest.llm_router?.byok_router, "https://api.otari.ai/api/v1");
  assert.equal(manifest.llm_router?.mock, false);

  const providers = manifest.llm_router?.supported_providers || [];
  const providerUrls = new Set(providers.map((p) => p.base_url));
  for (const requiredUrl of [
    "https://api.otari.ai/api/v1",
    "https://openrouter.ai/api/v1",
    "https://generativelanguage.googleapis.com/v1beta/openai",
    "https://api.openai.com/v1",
    "http://127.0.0.1:11434/v1",
    "browser://mock",
  ]) {
    assert.ok(providerUrls.has(requiredUrl), `Missing provider route: ${requiredUrl}`);
  }

  assert.equal(manifest.peer_policy?.mode, "closed");
  assert.ok(manifest.allowed_peers.includes("https://shutdown-clerk.pages.dev"));
  assert.ok(manifest.allowed_peers.includes("https://montbaga.github.io"));

  assert.equal(manifest.linking?.protocol, "nsdeploy-link/v1");
  assert.equal(manifest.agent_mcp?.protocol, "nsdeploy-agent-mcp/v1");

  assert.equal(manifest.actions?.version, 1);
  assert.equal(manifest.actions?.module, "./site-actions.js");
  assert.equal(manifest.actions?.bridge, "./bridge/action-bridge.html");
  for (const name of [
    "get_active_diff",
    "list_endpoints",
    "highlight_breaking_change",
    "load_sample_pair",
    "apply_redaction_rules",
    "export_sanitized_audit_bundle",
    "clear_workspace",
    "diff_api_contract",
  ]) {
    assert.ok(manifest.actions.agentTools.includes(name), `Missing agentTool: ${name}`);
  }
});

test("specdrift.network.json is fully resolved data-only Neuro SAN with deny-by-default sly_data", async () => {
  const rawText = await readFile(path.join(PUBLIC, "specdrift.network.json"), "utf8");
  assert.equal(rawText.includes("${"), false, "Network JSON must not contain unresolved ${...} substitutions");
  assert.equal(/^\s*include\s+/m.test(rawText), false, "Network JSON must not contain include directives");

  const config = JSON.parse(rawText);
  assert.equal(config.cruse?.version, 1);
  assert.equal(config.llm_config?.model_name, "alibaba/qwen3.8-flash");

  const network = new AgentNetwork(config, "specdrift");
  const validation = validateNetwork(network);
  assert.deepEqual(validation.errors, []);
  assert.equal(network.findFrontMan(), "drift_orchestrator");

  // All 4 LLM agents present and reachable
  const agentNames = new Set((config.tools || []).filter((t) => typeof t.instructions === "string").map((t) => t.name));
  assert.deepEqual(
    [...agentNames].sort(),
    ["breaking_risk_scorer", "drift_orchestrator", "migration_patch_writer", "schema_differ"]
  );

  // Verify deny-by-default sly_data rules
  const frontSpec = network.getAgentSpec("drift_orchestrator");
  const sensitiveBag = {
    raw_api_key: "sk-proj-secret",
    raw_jwt: "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abc",
    sanitized_contract_summary: "{\"riskScore\":85}",
    sly_vault_count: 7,
    audit_bundle_digest: "deadbeef",
    peer_advisory_digest: "ok",
  };
  assert.deepEqual(filterSlyData(sensitiveBag, allowedDownstreamSly(frontSpec)), {
    sanitized_contract_summary: "{\"riskScore\":85}",
  });
  assert.deepEqual(filterSlyData(sensitiveBag, allowedUpstreamSly(frontSpec)), {
    sly_vault_count: 7,
    sanitized_contract_summary: "{\"riskScore\":85}",
    audit_bundle_digest: "deadbeef",
  });
  assert.deepEqual(filterSlyData(sensitiveBag, allowedFromDownstreamSly(frontSpec)), {
    peer_advisory_digest: "ok",
  });
  assert.deepEqual(filterSlyData(sensitiveBag, null), {});
});

test("links.json and discovery files conform to OAW MVP Profile 0.3", async () => {
  const manifest = await readJson("agent-manifest.json");
  const links = await readJson("links.json");
  const agentMcp = await readJson("agent-mcp.json");
  const wkNsdeploy = await readJson(".well-known/nsdeploy.json");
  const wkAgent = await readJson(".well-known/nsdeploy-agent.json");

  assert.equal(links.version, 1);
  assert.equal(links.networks.specdrift.shutdown_clerk, "https://shutdown-clerk.pages.dev/shutdown_clerk");
  assert.equal(links.networks.specdrift.agent_customs, "https://montbaga.github.io/agent-customs/agent_customs");

  for (const target of Object.values(links.networks.specdrift)) {
    const origin = new URL(target).origin;
    assert.ok(manifest.allowed_peers.includes(origin), `Peer ${origin} missing from allowed_peers`);
  }

  assert.deepEqual(agentMcp, manifest.agent_mcp);
  assert.deepEqual(wkAgent, manifest.agent_mcp);
  assert.deepEqual(wkNsdeploy, manifest.linking);
});

test("site-actions.js registers all 7 valid actions, enforces irreversible confirmation, and leaks zero secrets", async () => {
  const manifest = await readJson("agent-manifest.json");
  const config = await readJson("specdrift.network.json");
  const network = new AgentNetwork(config, "specdrift");
  const { registerActions } = await import("../public/site-actions.js");

  const registry = new ActionRegistry();
  const scope = { base: BASE, network: "specdrift" };
  await registerActions({
    register: registry.register.bind(registry, scope),
  });

  const catalog = registry.catalog(scope);
  assert.equal(catalog.length, 7);

  const effectByName = Object.fromEntries(catalog.map((a) => [a.name, a.effect]));
  assert.deepEqual(effectByName, {
    get_active_diff: "read",
    list_endpoints: "read",
    highlight_breaking_change: "write",
    load_sample_pair: "write",
    apply_redaction_rules: "write",
    export_sanitized_audit_bundle: "irreversible",
    clear_workspace: "irreversible",
  });
  assert.ok(catalog.every((a) => a.availability === "local-only"));

  const frontSpec = network.getAgentSpec("drift_orchestrator");

  // Without confirmWebsiteActions, irreversible tools must NOT be exposed in tool table
  const noConfirmCtx = {
    network,
    manifest,
    actions: registry,
    baseOrigin: BASE,
    displayOrigin: "specdrift-desk.pages.dev",
    trace: new TraceBus(),
    isTop: true,
    frontMan: "drift_orchestrator",
    slyData: {},
  };
  const noConfirmTable = await buildToolTable(noConfirmCtx, frontSpec, [], null);
  assert.equal(noConfirmTable.toolByName.has("website_export_sanitized_audit_bundle"), false);
  assert.equal(noConfirmTable.toolByName.has("website_clear_workspace"), false);
  assert.equal(noConfirmTable.toolByName.has("website_get_active_diff"), true);

  // With confirmWebsiteActions declining, irreversible actions return cancelled and change nothing
  const declineCtx = { ...noConfirmCtx, confirmWebsiteActions: async () => false };
  const declineTable = await buildToolTable(declineCtx, frontSpec, [], null);
  assert.equal(declineTable.toolByName.has("website_clear_workspace"), true);

  const loadReceipt = await dispatchToolCall(
    declineCtx,
    declineTable.toolByName.get("website_load_sample_pair"),
    { fixtureId: "pii-token-leak-audit" },
    null,
    []
  );
  assert.equal(loadReceipt.status, "succeeded");
  assert.equal(loadReceipt.result.ok, true);

  const cancelClear = await dispatchToolCall(
    declineCtx,
    declineTable.toolByName.get("website_clear_workspace"),
    {},
    null,
    []
  );
  assert.equal(cancelClear.status, "cancelled");

  // Verify loaded pii-token-leak-audit returns scrubbed diff with ZERO raw secrets
  const diffReceipt = await dispatchToolCall(
    declineCtx,
    declineTable.toolByName.get("website_get_active_diff"),
    { includePaths: true },
    null,
    []
  );
  assert.equal(diffReceipt.status, "succeeded");
  const modelText = JSON.stringify(diffReceipt);
  for (const secret of [
    "live_prod_session_token",
    "sk-proj-TestDemoSecretKey",
    "AKIAIOSFODNN7EXAMPLE",
    "ghp_1234567890",
    "AIzaSyDaBcdEf",
    "treasury.ops@acme-fintech.example",
    "4111-1111-1111-1111",
    "884400112299",
    "123-45-6789",
  ]) {
    assert.equal(modelText.includes(secret), false, `Model-visible receipt leaked ${secret}`);
  }
  assert.ok(declineCtx.slyData.sly_vault_count >= 9);
  assert.ok(typeof declineCtx.slyData.sanitized_contract_summary === "string");

  // Invalid regex in apply_redaction_rules returns refusal { ok: false, reason } cleanly
  const badRegexReceipt = await dispatchToolCall(
    declineCtx,
    declineTable.toolByName.get("website_apply_redaction_rules"),
    { extraPatterns: ["[unclosed"] },
    null,
    []
  );
  assert.equal(badRegexReceipt.status, "succeeded");
  assert.equal(badRegexReceipt.result.ok, false);
  assert.match(badRegexReceipt.result.reason, /Invalid regex/);

  // Approved irreversible export succeeds with SHA-256 digest and zero secrets
  const approveCtx = { ...noConfirmCtx, confirmWebsiteActions: async () => true };
  const approveTable = await buildToolTable(approveCtx, frontSpec, [], null);
  const exportReceipt = await dispatchToolCall(
    approveCtx,
    approveTable.toolByName.get("website_export_sanitized_audit_bundle"),
    { format: "json+md", includeRegressionTests: true },
    null,
    []
  );
  assert.equal(exportReceipt.status, "succeeded");
  assert.equal(exportReceipt.result.ok, true);
  assert.ok(exportReceipt.result.redactedCount >= 9);
  assert.ok(typeof approveCtx.slyData.audit_bundle_digest === "string");

  // Restore clean default preset for deterministic subsequent runs
  await dispatchToolCall(
    approveCtx,
    approveTable.toolByName.get("website_load_sample_pair"),
    { fixtureId: "broker-feed-drift" },
    null,
    []
  );
});

test("security regressions: export bundle, workspace errors/endpoints/highlights, clear_workspace sly_data, bridge webhook sanitization, and .nojekyll", async () => {
  const { SpecDriftWorkspace } = await import("../src/lib/workspaceCore.js");
  const { registerActions: registerSiteActions } = await import("../public/site-actions.js");
  const { registerActions: registerBridgeActions } = await import("../public/bridge/bridge-actions.js");
  const manifest = await readJson("agent-manifest.json");
  const config = await readJson("specdrift.network.json");
  const network = new AgentNetwork(config, "specdrift");

  // 1. Export bundle on webhook payload + custom rule must scrub & pass assertNoSecrets cleanly (#1)
  const ws = new SpecDriftWorkspace();
  ws.applyRedactionRules({ extraKeys: ["tenant_pin"], extraPatterns: ["INTERNAL-\\d{4}"] });
  ws.loadPreset("pii-token-leak-audit");
  const exported = await ws.exportSanitizedAuditBundle({ format: "json+md", includeRegressionTests: true });
  assert.equal(exported.ok, true);
  assert.ok(exported.redactedCount >= 9);

  // 2. Parse error / endpoint / highlight paths must sanitize secrets before returning to LLM (#4)
  ws.setSpecs('{"broken": "Authorization: Bearer raw_parse_secret_123456"', '{"ok": true}');
  const errDiff = ws.getActiveDiff();
  assert.equal(errDiff.ok, false);
  assert.equal(errDiff.reason.includes("raw_parse_secret_123456"), false);

  ws.setSpecs(
    JSON.stringify({ event: "sk-proj-LeakedEventSecret1234567890", amount: 10 }),
    JSON.stringify({ event: "sk-proj-LeakedEventSecret1234567890", amount: "10" })
  );
  const epRes = ws.listEndpoints();
  assert.equal(epRes.ok, true);
  assert.equal(JSON.stringify(epRes).includes("sk-proj-LeakedEventSecret1234567890"), false);

  const hlRes = ws.highlightChange({ jsonPath: "$.amount" });
  assert.equal(hlRes.ok, true);
  assert.equal(JSON.stringify(hlRes).includes("sk-proj-LeakedEventSecret1234567890"), false);

  // 3. clear_workspace declares slyData.writes and resets engine.slyData (#6)
  const siteReg = new ActionRegistry();
  const scope = { base: BASE, network: "specdrift" };
  await registerSiteActions({ register: siteReg.register.bind(siteReg, scope) });
  const clearEntry = siteReg.catalog(scope).find((a) => a.name === "clear_workspace");
  assert.ok(clearEntry);
  const frontSpec = network.getAgentSpec("drift_orchestrator");
  const clearCtx = {
    network,
    manifest,
    actions: siteReg,
    baseOrigin: BASE,
    displayOrigin: "specdrift-desk.pages.dev",
    trace: new TraceBus(),
    isTop: true,
    frontMan: "drift_orchestrator",
    slyData: { sly_vault_count: 9, sanitized_contract_summary: "{\"old\":1}" },
    confirmWebsiteActions: async () => true,
  };
  const clearTable = await buildToolTable(clearCtx, frontSpec, [], null);
  const clearReceipt = await dispatchToolCall(
    clearCtx,
    clearTable.toolByName.get("website_clear_workspace"),
    {},
    null,
    []
  );
  assert.equal(clearReceipt.status, "succeeded");
  assert.equal(clearCtx.slyData.sly_vault_count, 0);
  assert.equal(clearCtx.slyData.sanitized_contract_summary, "");

  // 4. bridge diff_api_contract uses strict schemaAware=false on webhook payloads (#9)
  const bridgeReg = new ActionRegistry();
  await registerBridgeActions({ register: bridgeReg.register.bind(bridgeReg, scope) });
  const bridgePlan = bridgeReg.prepare({
    kind: "action",
    action: `${BASE}/specdrift#diff_api_contract`,
    arguments: {
      baselineSpec: JSON.stringify({
        event: "payout.sent",
        api_key: { type: "custom_token", secret: "inline_webhook_secret_999" },
        amount: 100,
      }),
      candidateSpec: JSON.stringify({
        event: "payout.sent",
        api_key: { type: "custom_token", secret: "inline_webhook_secret_999" },
        amount: "100.00",
      }),
    },
  });
  const bridgeReceipts = await bridgeReg.execute(bridgePlan, async () => true, "bridge-webhook-sec");
  assert.equal(bridgeReceipts[0].status, "succeeded");
  assert.equal(JSON.stringify(bridgeReceipts[0]).includes("inline_webhook_secret_999"), false);

  // 5. public/.nojekyll exists for GitHub Pages .well-known preservation (#10)
  const nojekyll = await readFile(path.join(PUBLIC, ".nojekyll"), "utf8");
  assert.equal(typeof nojekyll, "string");
});

test("bridge/action-bridge.html, bridge/agent-manifest.json, and bridge-actions.js expose peer diff_api_contract safely", async () => {
  const bridgeHtml = await readFile(path.join(PUBLIC, "bridge/action-bridge.html"), "utf8");
  assert.match(bridgeHtml, /<script type="module" src="\.\.\/runtime\/action-bridge\.js">/);

  const bridgeManifest = await readJson("bridge/agent-manifest.json");
  assert.equal(bridgeManifest.networks[0].name, "specdrift");
  assert.equal(bridgeManifest.actions?.version, 1);
  assert.equal(bridgeManifest.actions?.module, "./bridge-actions.js");

  const { registerActions } = await import("../public/bridge/bridge-actions.js");
  const registry = new ActionRegistry();
  const scope = { base: BASE, network: "specdrift" };
  await registerActions({
    register: registry.register.bind(registry, scope),
  });

  const catalog = registry.catalog(scope);
  assert.deepEqual(
    catalog.map((a) => a.name).sort(),
    ["diff_api_contract", "get_active_diff", "list_endpoints"]
  );
  assert.ok(catalog.every((a) => a.effect === "read" && a.availability === "bridge"));

  const plan = registry.prepare({
    kind: "action",
    action: `${BASE}/specdrift#diff_api_contract`,
    arguments: {
      baselineSpec: JSON.stringify({
        event: "order.paid",
        headers: { Authorization: "Bearer super_secret_peer_token_999" },
        amount: 100,
      }),
      candidateSpec: JSON.stringify({
        event: "order.paid",
        headers: { Authorization: "Bearer super_secret_peer_token_999" },
        amount: "100.00",
      }),
    },
  });
  const receipts = await registry.execute(plan, async () => true, "peer-test-1");
  assert.equal(receipts[0].status, "succeeded");
  assert.equal(receipts[0].result.ok, true);
  assert.equal(receipts[0].result.summary.riskGrade, "BLOCK_RELEASE");
  assert.ok(receipts[0].result.redactionCount >= 1);
  assert.equal(JSON.stringify(receipts[0]).includes("super_secret_peer_token_999"), false);
});

test("public/lib mirrors match canonical source files byte-for-byte", async () => {
  const pairs = [
    ["packages/oaw-sly-sanitizer/index.js", "public/lib/oaw-sly-sanitizer.js"],
    ["src/lib/diffEngine.js", "public/lib/diffEngine.js"],
    ["src/lib/presets.js", "public/lib/presets.js"],
    ["src/lib/workspaceCore.js", "public/lib/workspaceCore.js"],
    ["src/lib/cryptoReceipt.js", "public/lib/cryptoReceipt.js"],
  ];
  for (const [srcRel, dstRel] of pairs) {
    const [src, dst] = await Promise.all([
      readFile(path.join(ROOT, srcRel), "utf8"),
      readFile(path.join(ROOT, dstRel), "utf8"),
    ]);
    assert.equal(dst, src, `${dstRel} is out of sync with ${srcRel}; run npm run sync:public`);
  }
});
