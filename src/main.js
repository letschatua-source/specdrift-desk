import "./styles.css";
import { getWorkspace } from "./lib/workspaceCore.js";
import { assertNoSecrets, sanitizeForPeer } from "../packages/oaw-sly-sanitizer/index.js";

const PEER_CATALOG = {
  shutdown_clerk: {
    label: "Shutdown Clerk",
    origin: "https://shutdown-clerk.pages.dev",
    networkUrl: "https://shutdown-clerk.pages.dev/shutdown_clerk",
    defaultRequest: "Check if our API contract changes match any known SDK or vendor shutdown timelines.",
  },
  agent_customs: {
    label: "Agent Customs",
    origin: "https://montbaga.github.io",
    networkUrl: "https://montbaga.github.io/agent-customs/agent_customs",
    defaultRequest: "Verify SpecDrift Desk manifest and sanitized contract summary safety posture.",
  },
};

const DIALOGS = {
  export_sanitized_audit_bundle: {
    title: "Export sanitized audit bundle?",
    sentence:
      "This downloads a JSON + Markdown contract audit report verified secret-free by oaw-sly-sanitizer.",
    confirm: "Export Sanitized Bundle",
    decline: "Keep Editing",
    danger: false,
  },
  clear_workspace: {
    title: "Clear workspace and local sly_data vault?",
    sentence:
      "This permanently wipes the baseline/candidate editors, diff state, custom redaction rules, and local secret vault in this tab.",
    confirm: "Wipe Workspace & Vault",
    decline: "Keep Workspace",
    danger: true,
  },
};

const workspace = getWorkspace();
const traceLog = [];
let runtimeEngine = null;
let runtimeUiModule = null;
let activeTab = "diff";

const els = {
  baselineEditor: document.querySelector("#baseline-editor"),
  candidateEditor: document.querySelector("#candidate-editor"),
  formatBadge: document.querySelector("#detected-format-badge"),
  parseErrorBanner: document.querySelector("#parse-error-banner"),
  riskScoreVal: document.querySelector("#risk-score-val"),
  riskGradeBadge: document.querySelector("#risk-grade-badge"),
  countBreaking: document.querySelector("#count-breaking"),
  countHighRisk: document.querySelector("#count-high-risk"),
  countCompatible: document.querySelector("#count-compatible"),
  countEndpoints: document.querySelector("#count-endpoints"),
  privacyShieldBtn: document.querySelector("#privacy-shield-btn"),
  privacyShieldText: document.querySelector("#privacy-shield-text"),
  diffList: document.querySelector("#diff-list"),
  diffDetailCard: document.querySelector("#diff-detail-card"),
  diffSearchInput: document.querySelector("#diff-search-input"),
  redactedPreviewCode: document.querySelector("#redacted-preview-code"),
  vaultFindingsList: document.querySelector("#vault-findings-list"),
  vaultSummaryNote: document.querySelector("#vault-summary-note"),
  migrationChecklist: document.querySelector("#migration-checklist"),
  regressionTestsCode: document.querySelector("#regression-tests-code"),
  assistantStatus: document.querySelector("#assistant-status"),
  sampleQueryChips: document.querySelector("#sample-query-chips"),
  liveTraceList: document.querySelector("#live-trace-list"),
  llmDisclosure: document.querySelector("#llm-settings-disclosure"),
};

function esc(value) {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function addTrace(kind, message, category = "tool") {
  const time = new Date().toISOString().slice(11, 19);
  traceLog.unshift({ time, kind, message, category });
  if (traceLog.length > 40) traceLog.length = 40;
  renderTrace();
}

function renderTrace() {
  if (!els.liveTraceList) return;
  if (!traceLog.length) {
    els.liveTraceList.innerHTML = `<div class="sd-trace-entry">Ready — edit specs, load a preset, or run an OAW agent turn.</div>`;
    return;
  }
  els.liveTraceList.innerHTML = traceLog
    .map(
      (item) =>
        `<div class="sd-trace-entry ${esc(item.category)}"><strong>[${esc(item.time)}] ${esc(item.kind)}</strong> — ${esc(item.message)}</div>`
    )
    .join("");
}

function renderWorkspace() {
  if (document.activeElement !== els.baselineEditor) {
    els.baselineEditor.value = workspace.baselineText;
  }
  if (document.activeElement !== els.candidateEditor) {
    els.candidateEditor.value = workspace.candidateText;
  }

  document.querySelectorAll(".sd-preset-btn").forEach((btn) => {
    btn.classList.toggle("active", btn.dataset.preset === workspace.activePresetId);
  });

  const stats = workspace.sanitization?.stats || { totalRedacted: 0, uniqueSecrets: 0, byCategory: {} };
  const secretCount = stats.uniqueSecrets;
  els.privacyShieldText.textContent = `${secretCount} secret${secretCount === 1 ? "" : "s"} in local sly_data (${stats.totalRedacted} scrubbed)`;
  els.privacyShieldBtn.classList.toggle("has-secrets", secretCount > 0);

  if (workspace.lastError) {
    els.parseErrorBanner.hidden = false;
    els.parseErrorBanner.textContent = `Contract parse error: ${workspace.lastError}`;
    els.formatBadge.textContent = "Parse Error";
    els.riskScoreVal.textContent = "--";
    els.riskGradeBadge.textContent = "INVALID";
    els.riskGradeBadge.className = "sd-grade-badge";
    els.diffList.innerHTML = "";
    els.diffDetailCard.hidden = true;
    renderRedactedPreview();
    return;
  }

  els.parseErrorBanner.hidden = true;
  const report = workspace.diffReport;
  if (!report) return;

  const formatLabels = {
    openapi: "OpenAPI 3.x",
    "json-schema": "JSON Schema",
    "webhook-payload": "Webhook / JSON",
    empty: "Empty",
  };
  els.formatBadge.textContent = formatLabels[report.format] || report.format;

  const { summary } = report;
  els.riskScoreVal.textContent = String(summary.riskScore);
  els.riskGradeBadge.textContent = summary.riskGrade;
  els.riskGradeBadge.className = `sd-grade-badge ${summary.riskGrade}`;
  els.countBreaking.textContent = String(summary.breakingCount);
  els.countHighRisk.textContent = String(summary.highRiskCount);
  els.countCompatible.textContent = String(summary.compatibleCount);
  els.countEndpoints.textContent = String(summary.endpointCount);

  renderDiffList(report.changes);
  renderRedactedPreview();
  renderMigrationAndTests(report);
}

function renderDiffList(changes) {
  const query = (els.diffSearchInput.value || "").trim().toLowerCase();
  const filtered = changes.filter((ch) => {
    if (workspace.severityFilter !== "ALL" && ch.severity !== workspace.severityFilter) return false;
    if (!query) return true;
    return (
      ch.jsonPath.toLowerCase().includes(query) ||
      ch.endpoint.toLowerCase().includes(query) ||
      ch.message.toLowerCase().includes(query)
    );
  });

  if (!filtered.length) {
    els.diffList.innerHTML = `<div class="sd-vault-item">No structural changes match the current filter.</div>`;
    els.diffDetailCard.hidden = true;
    return;
  }

  els.diffList.innerHTML = filtered
    .map((ch) => {
      const isActive = ch.jsonPath === workspace.highlightedJsonPath;
      return `
        <button type="button" class="sd-diff-row ${isActive ? "highlighted" : ""}" data-path="${esc(ch.jsonPath)}" data-ep="${esc(ch.endpoint)}">
          <span class="sd-sev-tag ${esc(ch.severity)}">${esc(ch.severity)}</span>
          <div class="sd-diff-main">
            <div class="sd-diff-msg">${esc(ch.message)}</div>
            <div class="sd-diff-path">${esc(ch.jsonPath)}</div>
          </div>
          <span class="sd-diff-ep">${esc(ch.endpoint)}</span>
        </button>`;
    })
    .join("");

  els.diffList.querySelectorAll(".sd-diff-row").forEach((row) => {
    row.addEventListener("click", () => {
      workspace.highlightChange({
        endpoint: row.dataset.ep,
        jsonPath: row.dataset.path,
      });
      addTrace("website_highlight_breaking_change", `${row.dataset.ep} -> ${row.dataset.path}`);
    });
  });

  const selected =
    filtered.find((c) => c.jsonPath === workspace.highlightedJsonPath) || filtered[0];
  if (selected && workspace.highlightedJsonPath) {
    els.diffDetailCard.hidden = false;
    els.diffDetailCard.innerHTML = `
      <h4>${esc(selected.severity)} · ${esc(selected.category)}</h4>
      <div><strong>Path:</strong> <code>${esc(selected.jsonPath)}</code></div>
      <div class="sd-detail-grid">
        <div><span>Before</span><code>${esc(JSON.stringify(selected.before))}</code></div>
        <div><span>After</span><code>${esc(JSON.stringify(selected.after))}</code></div>
      </div>
      <p style="margin:8px 0 4px"><strong>Consumer Impact:</strong> ${esc(selected.impact)}</p>
      <p style="margin:0"><strong>Remediation:</strong> ${esc(selected.remediation)}</p>
    `;
    const activeRow = els.diffList.querySelector(".sd-diff-row.highlighted");
    activeRow?.scrollIntoView?.({ block: "nearest" });
  } else {
    els.diffDetailCard.hidden = true;
  }
}

function renderRedactedPreview() {
  const san = workspace.sanitization;
  if (!san) return;
  const { totalRedacted, uniqueSecrets, byCategory } = san.stats;
  els.vaultSummaryNote.textContent = `${totalRedacted} occurrence(s) (${uniqueSecrets} unique) held strictly in browser-local sly_data.`;
  els.redactedPreviewCode.textContent = JSON.stringify(
    {
      baseline_for_peer: safeParseMaybe(san.sanitized?.baseline),
      candidate_for_peer: safeParseMaybe(san.sanitized?.candidate),
      category_counts: byCategory,
    },
    null,
    2
  );

  if (!san.findings.length) {
    els.vaultFindingsList.innerHTML = `<div class="sd-vault-item">No secrets or PII detected in active contracts.</div>`;
    return;
  }
  els.vaultFindingsList.innerHTML = san.findings
    .slice(0, 60)
    .map(
      (f) => `
      <div class="sd-vault-item">
        <div><code>${esc(f.token)}</code> · <strong>${esc(f.category)}</strong></div>
        <div style="color:var(--sd-muted);margin-top:2px">Path: <code>${esc(f.path)}</code> · Masked: <code>${esc(f.preview)}</code></div>
      </div>`
    )
    .join("");
}

function safeParseMaybe(val) {
  if (typeof val !== "string") return val;
  try {
    return JSON.parse(val);
  } catch {
    return val;
  }
}

function renderMigrationAndTests(report) {
  if (!report.migrationChecklist.length) {
    els.migrationChecklist.innerHTML = `<div class="sd-check-item">Zero breaking or high-risk migration steps needed.</div>`;
  } else {
    els.migrationChecklist.innerHTML = report.migrationChecklist
      .map(
        (m) => `
        <div class="sd-check-item">
          <div><span class="sd-sev-tag ${esc(m.severity)}">${esc(m.priority)}</span> <strong>${esc(m.title)}</strong></div>
          <div style="margin-top:4px;color:var(--sd-muted)">${esc(m.action)}</div>
        </div>`
      )
      .join("");
  }
  els.regressionTestsCode.textContent = report.regressionTests || "";
}

function switchTab(tabName) {
  activeTab = tabName;
  document.querySelectorAll(".sd-tab").forEach((t) => {
    const active = t.dataset.tab === tabName;
    t.classList.toggle("active", active);
    t.setAttribute("aria-selected", String(active));
  });
  document.querySelectorAll(".sd-tab-panel").forEach((p) => {
    const match = p.id === `tab-panel-${tabName}`;
    p.classList.toggle("active", match);
    p.hidden = !match;
  });
}

function reviewDetailsForAction(action, args = {}) {
  if (action === "export_sanitized_audit_bundle") {
    const check = workspace.checkExportBundle();
    if (!check.ok) return { refusal: check.reason };
    return {
      Preset: check.preset,
      "Risk Grade": `${check.riskScore}/100 (${check.riskGrade})`,
      "Detected Changes": String(check.totalChanges),
      "Secrets Scrubbed (sly_data)": String(check.secretsRedacted),
      "Output Format": args.format || "json+md",
    };
  }
  if (action === "clear_workspace") {
    const check = workspace.checkClearWorkspace();
    if (!check.ok) return { refusal: check.reason };
    return {
      "Active Preset": check.activePreset,
      "Secrets Held in sly_data": String(check.heldSecrets),
      "Custom Rules": String(check.customRules),
    };
  }
  return {};
}

function openIrreversibleConfirmModal(items) {
  const list = Array.isArray(items) && items.length ? items : [];
  if (!list.length) {
    throw new Error("No actions provided for confirmation.");
  }

  // Validate ALL items before rendering modal
  const renderedItems = list.map((item) => {
    const details = reviewDetailsForAction(item.action, item.arguments);
    if (details.refusal) {
      throw new Error(details.refusal);
    }
    return { item, details, cfg: DIALOGS[item.action] };
  });

  const primary = renderedItems[0];
  const isBatch = renderedItems.length > 1;
  const headingTitle = isBatch
    ? `Confirm ${renderedItems.length} irreversible actions?`
    : primary.cfg?.title || `Confirm ${primary.item.action}?`;
  const introSentence = isBatch
    ? "Review every action below before approving. None will run unless you confirm."
    : primary.cfg?.sentence || "This irreversible operation requires your confirmation before running.";
  const confirmLabel = isBatch
    ? `Confirm ${renderedItems.length} Actions`
    : primary.cfg?.confirm || "Confirm Action";
  const declineLabel = isBatch ? "Decline All" : primary.cfg?.decline || "Cancel";
  const isDanger = renderedItems.some((entry) => entry.cfg?.danger);

  return new Promise((resolve) => {
    const dialog = document.createElement("dialog");
    dialog.className = "assistant-review";
    dialog.setAttribute("aria-labelledby", "sd-review-title");

    const sectionsHtml = renderedItems
      .map(({ item, details, cfg }, idx) => {
        const rowsHtml = Object.entries(details)
          .map(([k, v]) => `<dt>${esc(k)}</dt><dd>${esc(v)}</dd>`)
          .join("");
        const subHead = isBatch
          ? `<h3 style="margin:12px 0 4px;font-size:13.5px">#${idx + 1}: ${esc(cfg?.title || item.action)}</h3>`
          : "";
        return `${subHead}${rowsHtml ? `<dl>${rowsHtml}</dl>` : ""}`;
      })
      .join("");

    const technicalText = renderedItems
      .map(
        ({ item }) =>
          `${item.action} on ${item.origin} (${item.effect})\n${JSON.stringify(item.arguments || {}, null, 2)}`
      )
      .join("\n\n---\n\n");

    dialog.innerHTML = `
      <h2 id="sd-review-title">${esc(headingTitle)}</h2>
      <p>${esc(introSentence)}</p>
      ${sectionsHtml}
      <details>
        <summary>Technical details</summary>
        <pre>${esc(technicalText)}</pre>
      </details>
      <div class="sd-dialog-actions">
        <button type="button" class="assistant-confirm ${isDanger ? "danger" : ""}" data-choice="confirm">${esc(confirmLabel)}</button>
        <button type="button" class="assistant-decline" data-choice="decline">${esc(declineLabel)}</button>
      </div>
    `;

    dialog.querySelector('[data-choice="confirm"]').addEventListener("click", () => {
      dialog.close("confirm");
    });
    dialog.querySelector('[data-choice="decline"]').addEventListener("click", () => {
      dialog.close("decline");
    });
    dialog.addEventListener("close", () => {
      const ok = dialog.returnValue === "confirm";
      dialog.remove();
      addTrace(
        `confirm:${list.map((i) => i.action).join("+")}`,
        ok ? "Approved by visitor" : "Declined by visitor",
        "irreversible"
      );
      resolve(ok);
    });
    document.body.appendChild(dialog);
    dialog.showModal();
  });
}

function openPeerConsentModal(info) {
  return new Promise((resolve) => {
    const dialog = document.createElement("dialog");
    dialog.className = "peer-consent-dialog";
    dialog.setAttribute("aria-labelledby", "sd-consent-title");

    // Fail closed if raw secrets or PII remain in outbound peer request
    const { stats } = sanitizeForPeer(info.requestText || "", {
      extraKeys: workspace.extraKeys,
      extraPatterns: workspace.extraPatterns,
    });
    if (stats.totalRedacted > 0) {
      const cats = Object.keys(stats.byCategory).join(", ");
      dialog.innerHTML = `
        <h2 id="sd-consent-title" style="color:#fda4af">Egress blocked by oaw-sly-sanitizer</h2>
        <div class="sd-error-banner" role="alert" style="margin:10px 0">
          Egress blocked by oaw-sly-sanitizer: raw secrets detected in outbound peer request (${stats.totalRedacted} item(s): ${esc(cats)}).
        </div>
        <p style="font-size:12.5px;color:var(--sd-muted)">Destination <code>${esc(info.peerOrigin)}</code> was NOT contacted. Remove sensitive values from the request before retrying.</p>
        <div class="sd-dialog-actions">
          <button type="button" class="assistant-decline" data-d="decline">Close &amp; Block Request</button>
        </div>
      `;
      dialog.querySelector('[data-d="decline"]').addEventListener("click", () => dialog.close("decline"));
      dialog.addEventListener("close", () => {
        dialog.remove();
        addTrace(
          `egress_blocked:${info.peerOrigin}`,
          `Blocked outbound peer request (${cats})`,
          "irreversible"
        );
        resolve("decline");
      });
      document.body.appendChild(dialog);
      dialog.showModal();
      return;
    }

    const previewText = String(info.requestText || "").slice(0, 140);
    const estTokens = info.est?.totalTokens ? `~${Number(info.est.totalTokens).toLocaleString()} tokens` : "~600 tokens";

    dialog.innerHTML = `
      <h2 id="sd-consent-title">Contact external OAW peer "${esc(info.peerLabel)}"?</h2>
      <p>Your browser will fetch and run this peer's published Open Agentic Web network locally. Raw <code>sly_data</code> secrets never leave this tab.</p>
      <dl>
        <dt>Destination Origin</dt><dd>${esc(info.peerOrigin)}</dd>
        <dt>Privacy Check</dt><dd>oaw-sly-sanitizer verified (0 secrets detected)</dd>
        <dt>Estimated Budget</dt><dd>${esc(estTokens)}</dd>
      </dl>
      <div>
        <strong style="font-size:12px;color:var(--sd-muted)">Outbound Request Preview (&le;140 chars):</strong>
        <pre>${esc(previewText)}</pre>
      </div>
      <div class="sd-dialog-actions">
        <button type="button" class="assistant-confirm" data-d="allow">Allow Once</button>
        <button type="button" class="assistant-confirm" data-d="always">Always Allow (Session)</button>
        <button type="button" class="assistant-decline" data-d="decline">Decline</button>
      </div>
    `;

    dialog.querySelectorAll("button[data-d]").forEach((btn) => {
      btn.addEventListener("click", () => dialog.close(btn.dataset.d));
    });
    dialog.addEventListener("close", () => {
      const decision = ["allow", "always", "decline"].includes(dialog.returnValue)
        ? dialog.returnValue
        : "decline";
      dialog.remove();
      addTrace(
        `peer_consent:${info.peerOrigin}`,
        `Visitor chose "${decision}"`,
        "consent"
      );
      resolve(decision);
    });
    document.body.appendChild(dialog);
    dialog.showModal();
  });
}

async function runDeterministicLocalDemoTurn() {
  const msgs = document.querySelector("#ns-msgs");
  if (!msgs || !runtimeUiModule) return;

  addTrace("local_demo_turn", "Starting deterministic 4-agent pipeline (no LLM key required)", "tool");

  const userBubble = document.createElement("div");
  userBubble.className = "ns-msg user";
  userBubble.textContent = "Run deterministic 4-agent drift & sly_data audit on the active contract.";
  msgs.appendChild(userBubble);

  // Execute real registered OAW actions via runtime ActionRegistry when booted
  let diffData = workspace.getActiveDiff({ includePaths: true });
  let endpointsData = workspace.listEndpoints({ severityFilter: "ALL" });

  if (runtimeEngine?.actions && runtimeEngine.top) {
    const scope = { base: runtimeEngine.top.base, network: runtimeEngine.top.network.name };
    const catalog = runtimeEngine.actions.catalog(scope);
    const diffEntry = catalog.find((a) => a.name === "get_active_diff");
    const epEntry = catalog.find((a) => a.name === "list_endpoints");
    if (diffEntry) {
      const plan = runtimeEngine.actions.prepare({ kind: "action", action: diffEntry.ref, arguments: { includePaths: true } });
      const res = await runtimeEngine.actions.execute(plan, async () => true, `demo-diff-${Date.now()}`);
      if (res?.[0]?.result?.ok) diffData = res[0].result;
      addTrace("website_get_active_diff", `Risk ${diffData.summary?.riskScore}/100 (${diffData.summary?.riskGrade})`, "sly");
    }
    if (epEntry) {
      const plan = runtimeEngine.actions.prepare({ kind: "action", action: epEntry.ref, arguments: { severityFilter: "ALL" } });
      const res = await runtimeEngine.actions.execute(plan, async () => true, `demo-ep-${Date.now()}`);
      if (res?.[0]?.result?.ok) endpointsData = res[0].result;
      addTrace("website_list_endpoints", `${endpointsData.endpointCount} endpoint(s) scanned`, "tool");
    }
  }

  const botBubble = document.createElement("div");
  botBubble.className = "ns-msg bot";
  const s = diffData.summary || { riskScore: 0, riskGrade: "SAFE", breakingCount: 0, highRiskCount: 0, compatibleCount: 0 };
  const stats = diffData.redactionStats || { totalRedacted: 0, uniqueSecrets: 0 };
  botBubble.textContent =
    `⚡ Local Deterministic Mode (No API Key): 4-agent audit complete.\n` +
    `• Release Verdict: ${s.riskGrade} (${s.riskScore}/100)\n` +
    `• Findings: ${s.breakingCount} BREAKING · ${s.highRiskCount} HIGH_RISK · ${s.compatibleCount} COMPATIBLE\n` +
    `• sly_data Privacy Shield: ${stats.uniqueSecrets} unique secret(s) (${stats.totalRedacted} token occurrences) isolated locally.`;
  msgs.appendChild(botBubble);

  const tableRows = (diffData.changes || []).slice(0, 8).map((c) => [
    c.severity,
    c.endpoint,
    c.jsonPath,
    c.category,
  ]);

  const components = [
    {
      kind: "info",
      id: "demo-shield-info",
      title: "sly_data Privacy & Risk Summary",
      fields: {
        Format: diffData.format || "unknown",
        "Risk Grade": `${s.riskScore}/100 (${s.riskGrade})`,
        "Secrets Held Locally": `${stats.uniqueSecrets} (${stats.totalRedacted} redacted)`,
        "External Peers Contacted": "0 (consent required)",
      },
    },
  ];

  if (tableRows.length) {
    components.push({
      kind: "table",
      id: "demo-risk-matrix",
      title: "Breaking-Change Risk Matrix",
      columns: ["Severity", "Endpoint / Event", "JSONPath", "Category"],
      rows: tableRows,
    });
  }

  if (diffData.migrationChecklist?.length) {
    components.push({
      kind: "report",
      id: "demo-migration-report",
      title: "Top Migration Actions",
      markdown: diffData.migrationChecklist
        .slice(0, 4)
        .map((m) => `- **[${m.priority}]** \`${m.jsonPath}\` — ${m.action}`)
        .join("\n"),
    });
  }

  runtimeUiModule.renderPresentation(msgs, { version: 1, components }, async () => false, `local-demo-${Date.now()}`);
  msgs.scrollTop = msgs.scrollHeight;
}

async function handlePeerProbeClick(peerId) {
  const peer = PEER_CATALOG[peerId];
  if (!peer) return;

  // When a live LLM key is active, dispatch straight into nsDeploy so runtimeEngine.requestConsent handles consent & "always" once
  const hasRealKey = runtimeEngine && runtimeEngine.byokKey && runtimeEngine.byokKey !== "demo";
  if (hasRealKey) {
    const inputEl = document.querySelector("#ns-input");
    const sendBtn = document.querySelector("#ns-send");
    if (inputEl && sendBtn) {
      inputEl.value = `Ask ${peer.label} to review our sanitized contract summary: ${peer.defaultRequest}`;
      sendBtn.click();
      return;
    }
  }

  const san = sanitizeForPeer(
    {
      summary: workspace.diffReport?.summary || {},
      endpoints: (workspace.diffReport?.endpoints || []).map((e) => e.id),
      query: peer.defaultRequest,
    },
    { extraKeys: workspace.extraKeys, extraPatterns: workspace.extraPatterns }
  );
  assertNoSecrets(san.sanitized);

  const peerHost = new URL(peer.origin).host;
  const alreadyAllowed = runtimeEngine?.consent?.get(peerHost) === "always";
  const decision = alreadyAllowed
    ? "allow"
    : await openPeerConsentModal({
        kind: "network",
        peerLabel: peer.label,
        peerOrigin: peerHost,
        requestText: `${peer.defaultRequest} (Risk: ${workspace.diffReport?.summary?.riskGrade || "SAFE"})`,
        est: { totalTokens: 650, costText: "$0.00 (manifest probe)" },
      });

  if (decision === "always") {
    runtimeEngine?.consent?.set(peerHost, "always");
  }

  const msgs = document.querySelector("#ns-msgs");
  if (!msgs) return;
  const note = document.createElement("div");
  note.className = "ns-msg bot";

  if (decision === "decline") {
    note.textContent = `Consent declined — did not contact ${peerHost}. Zero bytes left the browser.`;
    msgs.appendChild(note);
    msgs.scrollTop = msgs.scrollHeight;
    return;
  }

  try {
    const resp = await fetch(`${peer.origin}${new URL(peer.networkUrl).pathname.replace(/\/[^/]+$/, "")}/agent-manifest.json`);
    if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
    const peerManifest = await resp.json();
    const netNames = (peerManifest.networks || []).map((n) => n.name).join(", ");
    note.textContent =
      `✓ Consented OAW peer handshake succeeded with ${peer.label} (${peerHost}).\n` +
      `• Published networks: ${netNames}\n` +
      `• Sanitized summary verified secret-free (${san.stats.totalRedacted} local secret(s) stripped before check).\n` +
      `Add an Otari/BYOK key in ⚙ AI model settings to run multi-agent peer reasoning live.`;
    addTrace(`peer_handshake:${peerHost}`, `Verified OAW manifest (${netNames})`, "consent");
  } catch (err) {
    note.textContent = `Could not reach ${peerHost} directly (${err.message}). In offline/restricted environments, peer calls require CORS access to ${peerHost}.`;
  }
  msgs.appendChild(note);
  msgs.scrollTop = msgs.scrollHeight;
}

async function bootOawRuntime() {
  try {
    const siteBase = new URL("./", document.baseURI).href;
    const runtimeIndexUrl = new URL("./runtime/index.js", document.baseURI).href;
    const runtimeUiUrl = new URL("./runtime/ui.js", document.baseURI).href;

    const [{ boot }, uiMod] = await Promise.all([
      import(/* @vite-ignore */ runtimeIndexUrl),
      import(/* @vite-ignore */ runtimeUiUrl),
    ]);
    runtimeUiModule = uiMod;

    const booted = await boot("#agent-app", {
      originUrl: siteBase,
      sandboxWorkerUrl: new URL("./runtime/sandbox-worker.js", document.baseURI).href,
    });
    runtimeEngine = booted.engine;
    booted.engine.onActionConfirm = openIrreversibleConfirmModal;
    booted.engine.onConsent = openPeerConsentModal;

    booted.trace.addEventListener("event", (e) => {
      const ev = e.detail;
      if (ev.phase === "start" && ev.kind === "tool") {
        addTrace(`tool:${ev.tool}`, JSON.stringify(ev.args || {}).slice(0, 110), "tool");
      } else if (ev.phase === "note" && ev.kind === "sly_data_written") {
        addTrace("sly_data_written", `Keys kept local: ${(ev.keys || []).join(", ")}`, "sly");
      }
    });

    const manifest = booted.engine.top?.manifest;
    const queries = manifest?.networks?.[0]?.sample_queries || [];
    els.sampleQueryChips.innerHTML = queries
      .map(
        (q) =>
          `<button type="button" class="sd-chip" data-query="${esc(q)}">${esc(q.length > 54 ? q.slice(0, 52) + "…" : q)}</button>`
      )
      .join("");

    els.sampleQueryChips.querySelectorAll(".sd-chip").forEach((chip) => {
      chip.addEventListener("click", () => {
        const hasRealKey = runtimeEngine.byokKey && runtimeEngine.byokKey !== "demo";
        if (!hasRealKey) {
          runDeterministicLocalDemoTurn();
          return;
        }
        const input = document.querySelector("#ns-input");
        const send = document.querySelector("#ns-send");
        if (input && send) {
          input.value = chip.dataset.query;
          send.click();
        }
      });
    });

    const needsKey =
      !booted.engine.mockLLM &&
      !booted.engine.publisherFundedLLM &&
      (!booted.engine.byokKey || booted.engine.byokKey === "demo");
    if (needsKey && els.llmDisclosure) {
      els.llmDisclosure.open = false;
    }
    els.assistantStatus.textContent = needsKey
      ? "OAW 0.3 ready — use ⚡ Local Demo Audit or add Otari / BYOK key below."
      : "Connected to live LLM router — multi-agent OAW network active.";
    addTrace("oaw_boot", "4-agent Neuro SAN network + 7 site-actions mounted", "sly");
  } catch (err) {
    els.assistantStatus.textContent =
      "Assistant runtime unavailable in this context; deterministic workbench remains 100% functional.";
    console.error("OAW runtime boot error:", err);
  }
}

function wireUiEvents() {
  workspace.subscribe(() => renderWorkspace());

  els.baselineEditor.addEventListener("input", () => {
    workspace.setSpecs(els.baselineEditor.value, workspace.candidateText);
  });
  els.candidateEditor.addEventListener("input", () => {
    workspace.setSpecs(workspace.baselineText, els.candidateEditor.value);
  });

  document.querySelectorAll(".sd-preset-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      workspace.loadPreset(btn.dataset.preset);
      addTrace("website_load_sample_pair", `Loaded "${btn.dataset.preset}"`, "tool");
    });
  });

  document.querySelector("#swap-specs-btn").addEventListener("click", () => {
    workspace.setSpecs(workspace.candidateText, workspace.baselineText);
    addTrace("swap_contracts", "Swapped baseline and candidate inputs", "tool");
  });

  document.querySelector("#clear-workspace-btn").addEventListener("click", async () => {
    try {
      const approved = await openIrreversibleConfirmModal([
        {
          action: "clear_workspace",
          origin: location.origin,
          effect: "irreversible",
          arguments: {},
        },
      ]);
      if (approved) workspace.clearWorkspace();
    } catch (err) {
      addTrace("clear_workspace:refused", err.message, "irreversible");
    }
  });

  document.querySelector("#export-bundle-btn").addEventListener("click", async () => {
    try {
      const args = { format: "json+md", includeRegressionTests: true };
      const approved = await openIrreversibleConfirmModal([
        {
          action: "export_sanitized_audit_bundle",
          origin: location.origin,
          effect: "irreversible",
          arguments: args,
        },
      ]);
      if (approved) {
        const res = await workspace.exportSanitizedAuditBundle(args);
        addTrace("website_export_sanitized_audit_bundle", `Exported SHA-256 ${res.sha256.slice(0, 12)}…`, "irreversible");
      }
    } catch (err) {
      addTrace("export_bundle:refused", err.message, "irreversible");
    }
  });

  els.privacyShieldBtn.addEventListener("click", () => switchTab("redacted"));

  document.querySelector("#open-llm-settings-btn").addEventListener("click", () => {
    if (els.llmDisclosure) {
      els.llmDisclosure.open = true;
      els.llmDisclosure.scrollIntoView({ behavior: "smooth", block: "nearest" });
      const innerDetails = els.llmDisclosure.querySelector(".ns-settings");
      if (innerDetails) innerDetails.open = true;
    }
  });

  document.querySelectorAll(".sd-tab").forEach((tab) => {
    tab.addEventListener("click", () => switchTab(tab.dataset.tab));
  });

  document.querySelectorAll(".sd-filter-pill").forEach((pill) => {
    pill.addEventListener("click", () => {
      workspace.severityFilter = pill.dataset.severity;
      document.querySelectorAll(".sd-filter-pill").forEach((p) => {
        p.classList.toggle("active", p === pill);
      });
      renderDiffList(workspace.diffReport?.changes || []);
    });
  });

  els.diffSearchInput.addEventListener("input", () => {
    renderDiffList(workspace.diffReport?.changes || []);
  });

  document.querySelector("#custom-rules-form").addEventListener("submit", (e) => {
    e.preventDefault();
    const extraKeys = document
      .querySelector("#extra-keys-input")
      .value.split(",")
      .map((s) => s.trim())
      .filter(Boolean);
    const patRaw = document.querySelector("#extra-patterns-input").value.trim();
    const extraPatterns = patRaw ? [patRaw] : [];
    const res = workspace.applyRedactionRules({ extraKeys, extraPatterns });
    if (!res.ok) {
      els.parseErrorBanner.hidden = false;
      els.parseErrorBanner.textContent = res.reason;
      return;
    }
    addTrace(
      "website_apply_redaction_rules",
      `Rules updated (${res.stats.totalRedacted} redactions)`,
      "sly"
    );
  });

  document.querySelector("#copy-tests-btn").addEventListener("click", async () => {
    const code = els.regressionTestsCode.textContent || "";
    try {
      await navigator.clipboard.writeText(code);
      addTrace("copy_regression_tests", "Copied Vitest/Jest regression suite to clipboard", "tool");
    } catch {
      addTrace("copy_regression_tests", "Clipboard blocked; select code directly", "tool");
    }
  });

  document.querySelector("#run-local-demo-btn").addEventListener("click", runDeterministicLocalDemoTurn);

  document.querySelectorAll(".sd-peer-btn").forEach((btn) => {
    btn.addEventListener("click", () => handlePeerProbeClick(btn.dataset.peer));
  });

  document.querySelector("#clear-trace-btn").addEventListener("click", () => {
    traceLog.length = 0;
    renderTrace();
  });
}

wireUiEvents();
renderWorkspace();
renderTrace();
void bootOawRuntime();
