import "./styles.css";
import { getWorkspace } from "./lib/workspaceCore.js";
import { verifyAuditReceipt, tamperReceiptOneByte } from "./lib/cryptoReceipt.js";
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
let displayedReceipt = null;
let lastVerification = null;
let lastTamperInfo = null;
let isSigningReceipt = false;
let receiptSignRequestId = 0;
let receiptVerifyRequestId = 0;
let sessionKeyFingerprint = null;
let specsTraceTimer = null;
let traceTotal = 0;

function captureSessionKeyFingerprint(receipt) {
  const fp = receipt?.keyFingerprint;
  if (!sessionKeyFingerprint && typeof fp === "string" && fp.length > 0) {
    sessionKeyFingerprint = fp;
  }
}

function getReceiptVerifyOptions() {
  const expectedKeyFingerprint =
    sessionKeyFingerprint || workspace.getLatestReceipt()?.keyFingerprint || "";
  return expectedKeyFingerprint ? { expectedKeyFingerprint } : {};
}

async function verifyDisplayedReceipt(snapshot, { extraGuard = null } = {}) {
  const verifyReqId = ++receiptVerifyRequestId;
  const ver = await verifyAuditReceipt(snapshot, getReceiptVerifyOptions());
  if (displayedReceipt !== snapshot || verifyReqId !== receiptVerifyRequestId) {
    return null;
  }
  if (extraGuard && !extraGuard()) {
    return null;
  }
  lastVerification = ver;
  renderReceiptPanel();
  return ver;
}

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
  receiptStatusPill: document.querySelector("#receipt-status-pill"),
  receiptVerifyBanner: document.querySelector("#receipt-verify-banner"),
  receiptVerifyTitle: document.querySelector("#receipt-verify-title"),
  receiptVerifyDetail: document.querySelector("#receipt-verify-detail"),
  verifyReceiptBtn: document.querySelector("#verify-receipt-btn"),
  tamperReceiptBtn: document.querySelector("#tamper-receipt-btn"),
  restoreReceiptBtn: document.querySelector("#restore-receipt-btn"),
  copyReceiptBtn: document.querySelector("#copy-receipt-btn"),
  receiptAlgorithm: document.querySelector("#receipt-algorithm"),
  receiptKeyFp: document.querySelector("#receipt-key-fp"),
  receiptExpectedHash: document.querySelector("#receipt-expected-hash"),
  receiptComputedHash: document.querySelector("#receipt-computed-hash"),
  receiptSigPreview: document.querySelector("#receipt-sig-preview"),
  receiptIssuedAt: document.querySelector("#receipt-issued-at"),
  receiptTamperDiff: document.querySelector("#receipt-tamper-diff"),
  receiptJsonPreview: document.querySelector("#receipt-json-preview"),
  verdictHero: document.querySelector("#verdict-hero"),
  verdictTitle: document.querySelector("#verdict-title"),
  verdictSummary: document.querySelector("#verdict-summary"),
  countTotal: document.querySelector("#count-total"),
  riskBarFill: document.querySelector("#risk-bar-fill"),
  contractsSection: document.querySelector("#contracts-section"),
  toggleContractsBtn: document.querySelector("#toggle-contracts-btn"),
  contractsCaret: document.querySelector("#contracts-caret"),
  contractV1Summary: document.querySelector("#contract-v1-summary"),
  contractV2Summary: document.querySelector("#contract-v2-summary"),
  findingsCount: document.querySelector("#findings-count"),
  tabCountDiff: document.querySelector("#tab-count-diff"),
  tabCountVault: document.querySelector("#tab-count-vault"),
  tabCountMigration: document.querySelector("#tab-count-migration"),
  tabReceiptState: document.querySelector("#tab-receipt-state"),
  traceCount: document.querySelector("#trace-count"),
  traceLast: document.querySelector("#trace-last"),
};

const GRADE_COPY = {
  BLOCK_RELEASE: "Release blocked",
  CAUTION: "Review before release",
  SAFE: "Safe to release",
};
const SEV_LABEL = { BREAKING: "Breaking", HIGH_RISK: "High risk", COMPATIBLE: "Compatible" };
const RECEIPT_TAB_GLYPH = { verified: "✓", tampered: "✕", pending: "…", unsigned: "—" };
// Short, scannable pill labels for the manifest's sample queries (full prompt kept in title + sent on click).
const CHIP_LABELS = [
  [/stripe.*webhook/i, "Stripe webhook"],
  [/release risk grade|migration checklist/i, "Risk grade"],
  [/ticksize/i, "Inspect tickSize"],
  [/agent customs|shutdown clerk|peer/i, "Peer check"],
  [/export/i, "Export bundle"],
];

function chipLabel(query) {
  const text = String(query || "");
  const hit = CHIP_LABELS.find(([re]) => re.test(text));
  if (hit) return hit[1];
  const words = text.replace(/[?.!]+$/, "").split(/\s+/);
  return words.length > 4 ? `${words.slice(0, 4).join(" ")}…` : words.join(" ");
}

function setText(el, value) {
  if (el) el.textContent = String(value);
}

function setContractsOpen(open) {
  if (!els.contractsSection) return;
  els.contractsSection.dataset.collapsed = String(!open);
  els.toggleContractsBtn?.setAttribute("aria-expanded", String(open));
  setText(els.contractsCaret, open ? "Collapse ▴" : "Edit ▾");
}

function contractLabel(text) {
  const raw = String(text || "").trim();
  if (!raw) return { title: "", version: "", label: "empty" };
  try {
    const doc = JSON.parse(raw);
    const title = typeof doc?.info?.title === "string" ? doc.info.title : "";
    const version = typeof doc?.info?.version === "string" ? doc.info.version : "";
    if (title || version) return { title, version, label: [title, version].filter(Boolean).join(" ") };
    if (typeof doc?.event === "string") return { title: "", version: "", label: doc.event };
    if (typeof doc?.type === "string") return { title: "", version: "", label: doc.type };
  } catch {
    /* non-JSON input: fall through to line count */
  }
  return { title: "", version: "", label: `${raw.split("\n").length} lines` };
}

function renderContractSummaries() {
  const v1 = contractLabel(workspace.baselineText);
  const v2 = contractLabel(workspace.candidateText);
  setText(els.contractV1Summary, `v1 · ${v1.label}`);
  const sameTitle = v1.title && v1.title === v2.title && v2.version;
  setText(els.contractV2Summary, `v2 · ${sameTitle ? v2.version : v2.label}`);
}

function splitEndpoint(endpoint) {
  const m = /^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|TRACE)\s+(.*)$/i.exec(String(endpoint || ""));
  return m ? { method: m[1].toUpperCase(), path: m[2] } : { method: "", path: String(endpoint || "") };
}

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
  traceTotal += 1;
  renderTrace();
  if (els.traceLast) {
    els.traceLast.classList.remove("flash");
    void els.traceLast.offsetWidth;
    els.traceLast.classList.add("flash");
  }
}

function renderTrace() {
  if (!els.liveTraceList) return;
  setText(els.traceCount, traceTotal);
  setText(els.traceLast, traceLog.length ? `${traceLog[0].kind} — ${traceLog[0].message}` : "");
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
  els.privacyShieldText.textContent =
    secretCount > 0
      ? `0 secret bytes sent · ${secretCount} held locally`
      : "0 secret bytes sent · nothing to redact";
  els.privacyShieldBtn.title = `${secretCount} unique secret${secretCount === 1 ? "" : "s"} (${stats.totalRedacted} occurrence${stats.totalRedacted === 1 ? "" : "s"}) held in browser-local sly_data — click to inspect`;
  els.privacyShieldBtn.classList.toggle("has-secrets", secretCount > 0);
  setText(els.tabCountVault, secretCount);
  renderContractSummaries();

  if (workspace.lastError) {
    els.parseErrorBanner.hidden = false;
    els.parseErrorBanner.textContent = `Contract parse error: ${workspace.lastError}`;
    els.formatBadge.textContent = "Parse Error";
    els.riskScoreVal.textContent = "--";
    els.riskGradeBadge.textContent = "INVALID";
    els.riskGradeBadge.className = "sd-grade-badge";
    if (els.verdictHero) els.verdictHero.dataset.grade = "INVALID";
    setText(els.verdictTitle, "Contract can’t be parsed");
    setText(els.verdictSummary, "Fix the highlighted contract to compute a verdict");
    if (els.riskBarFill) els.riskBarFill.style.width = "0%";
    setContractsOpen(true);
    els.diffList.innerHTML = "";
    els.diffDetailCard.hidden = true;
    setText(els.findingsCount, "No findings — contract parse error");
    renderRedactedPreview();
    renderReceiptPanel();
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

  const isEmpty = report.format === "empty";
  if (els.verdictHero) els.verdictHero.dataset.grade = isEmpty ? "INVALID" : summary.riskGrade;
  setText(
    els.verdictTitle,
    isEmpty ? "Add two contracts to compare" : GRADE_COPY[summary.riskGrade] || summary.riskGrade
  );
  setText(
    els.verdictSummary,
    isEmpty
      ? "Paste a baseline (v1) and candidate (v2) contract, or pick a scenario"
      : `${summary.breakingCount} breaking · ${summary.highRiskCount} high-risk change(s)`
  );
  if (els.riskBarFill) els.riskBarFill.style.width = `${Math.max(0, Math.min(100, Number(summary.riskScore) || 0))}%`;
  setText(els.countTotal, report.changes.length);
  setText(els.tabCountDiff, report.changes.length);
  setText(els.tabCountMigration, report.migrationChecklist?.length || 0);
  if (isEmpty) setContractsOpen(true);

  renderDiffList(report.changes);
  renderRedactedPreview();
  renderMigrationAndTests(report);
  renderReceiptPanel();
}

function renderReceiptPanel() {
  if (!els.receiptStatusPill || !els.receiptVerifyBanner) return;

  const hasAuthentic = Boolean(workspace.getLatestReceipt());
  const receipt = displayedReceipt;
  const ver = lastVerification;

  let stateClass = "unsigned";
  if (isSigningReceipt) {
    stateClass = "pending";
    els.receiptStatusPill.textContent = "⏳ Signing Receipt…";
    els.receiptVerifyTitle.textContent = "Signing audit receipt…";
    els.receiptVerifyDetail.textContent =
      "Generating browser-local ECDSA P-256 + SHA-256 signature over canonical secret-free audit payload.";
  } else if (!receipt) {
    stateClass = "unsigned";
    els.receiptStatusPill.textContent = "— Unsigned";
    els.receiptVerifyTitle.textContent = workspace.lastError
      ? "Unsigned — Fix contract parse error"
      : "Unsigned — Load or enter contracts";
    els.receiptVerifyDetail.textContent = workspace.lastError
      ? "Valid parsed baseline and candidate contracts are required before issuing a cryptographic receipt."
      : "No active contract diff is loaded to sign.";
  } else if (!ver) {
    stateClass = "pending";
    els.receiptStatusPill.textContent = "⏳ Verifying…";
    els.receiptVerifyTitle.textContent = "Verifying signature…";
    els.receiptVerifyDetail.textContent =
      "Checking envelope metadata, SHA-256 digest, ECDSA P-256 signature, and pinned session key fingerprint.";
  } else if (ver.valid) {
    stateClass = "verified";
    els.receiptStatusPill.textContent = "✓ ECDSA P-256 Signed";
    els.receiptVerifyTitle.textContent = "Verified (ECDSA P-256 + SHA-256)";
    els.receiptVerifyDetail.textContent = ver.reason;
  } else {
    stateClass = "tampered";
    els.receiptStatusPill.textContent = "✕ Tamper Detected";
    els.receiptVerifyTitle.textContent = lastTamperInfo
      ? `Tamper Detected (1 byte modified at offset ${lastTamperInfo.byteOffset})`
      : "Tamper Detected — Verification Failed";
    els.receiptVerifyDetail.textContent =
      ver.reason || "SHA-256 digest or ECDSA P-256 signature failed verification.";
  }

  els.receiptStatusPill.className = `sd-receipt-pill ${stateClass}`;
  els.receiptVerifyBanner.className = `sd-receipt-banner ${stateClass}`;
  if (els.tabReceiptState) {
    els.tabReceiptState.textContent = RECEIPT_TAB_GLYPH[stateClass] || "";
    els.tabReceiptState.className = `sd-tab-state ${stateClass}`;
  }

  els.verifyReceiptBtn.disabled = !receipt || isSigningReceipt;
  els.tamperReceiptBtn.disabled = !hasAuthentic || isSigningReceipt;
  els.copyReceiptBtn.disabled = !receipt || isSigningReceipt;
  els.restoreReceiptBtn.hidden = !lastTamperInfo;
  els.restoreReceiptBtn.disabled = !lastTamperInfo || !hasAuthentic || isSigningReceipt;

  els.receiptAlgorithm.textContent =
    receipt?.algorithm === "ECDSA-P256-SHA256" ? "ECDSA P-256 + SHA-256" : receipt?.algorithm || "ECDSA P-256 + SHA-256";
  els.receiptKeyFp.textContent = receipt?.keyFingerprint || "--";
  els.receiptExpectedHash.textContent = ver?.expectedSha256 || receipt?.payloadSha256 || "--";
  els.receiptComputedHash.textContent = ver?.computedSha256 || "--";
  els.receiptSigPreview.textContent = receipt?.signatureB64Url
    ? `${receipt.signatureB64Url.slice(0, 24)}…${receipt.signatureB64Url.slice(-12)}`
    : "--";
  els.receiptIssuedAt.textContent = receipt?.issuedAt || "--";

  if (lastTamperInfo) {
    els.receiptTamperDiff.hidden = false;
    els.receiptTamperDiff.innerHTML = `
      <div class="sd-tamper-diff-head">
        <strong>1-Byte Tamper Evidence</strong>
        <span>Byte offset <code>${esc(lastTamperInfo.byteOffset)}</code> · <code>${esc(lastTamperInfo.originalByteHex)}</code> → <code>${esc(lastTamperInfo.mutatedByteHex)}</code></span>
      </div>
      <div class="sd-tamper-diff-rows">
        <div class="sd-tamper-before"><span>Signed Original</span><code>${esc(lastTamperInfo.originalSnippet)}</code></div>
        <div class="sd-tamper-after"><span>Tampered Payload</span><code>${esc(lastTamperInfo.mutatedSnippet)}</code></div>
      </div>
    `;
  } else {
    els.receiptTamperDiff.hidden = true;
    els.receiptTamperDiff.innerHTML = "";
  }

  els.receiptJsonPreview.textContent = receipt
    ? JSON.stringify(receipt, null, 2)
    : "// No signed audit receipt available for the current workspace state.";
}

async function refreshCryptoReceipt({ traceSource = "recomputed" } = {}) {
  const reqId = ++receiptSignRequestId;
  if (workspace.lastError || !workspace.diffReport || workspace.diffReport.format === "empty") {
    isSigningReceipt = false;
    displayedReceipt = null;
    lastVerification = null;
    lastTamperInfo = null;
    renderReceiptPanel();
    return;
  }

  isSigningReceipt = true;
  renderReceiptPanel();

  try {
    const receipt = await workspace.signCurrentAuditReceipt();
    if (reqId !== receiptSignRequestId) return;
    isSigningReceipt = false;
    if (!receipt) {
      displayedReceipt = null;
      lastVerification = null;
      lastTamperInfo = null;
      renderReceiptPanel();
      return;
    }
    captureSessionKeyFingerprint(receipt);
    displayedReceipt = receipt;
    lastTamperInfo = null;
    lastVerification = null;
    renderReceiptPanel();

    const verification = await verifyDisplayedReceipt(receipt, {
      extraGuard: () => reqId === receiptSignRequestId,
    });
    if (!verification) return;

    const msg = `Signed ${receipt.payload.presetId} (${receipt.payloadSha256.slice(0, 12)}…) · key ${receipt.keyFingerprint.slice(0, 10)}…`;
    if (traceSource === "specs_updated") {
      clearTimeout(specsTraceTimer);
      specsTraceTimer = setTimeout(() => {
        if (workspace.getLatestReceipt()?.payloadSha256 === receipt.payloadSha256) {
          addTrace("crypto_receipt_signed", msg, "sly");
        }
      }, 380);
    } else {
      addTrace("crypto_receipt_signed", msg, "sly");
    }
  } catch (err) {
    if (reqId !== receiptSignRequestId) return;
    isSigningReceipt = false;
    displayedReceipt = null;
    lastVerification = null;
    lastTamperInfo = null;
    renderReceiptPanel();
    addTrace("crypto_receipt_error", err.message || String(err), "irreversible");
  }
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

  const total = changes.length;
  setText(
    els.findingsCount,
    filtered.length === total
      ? `Showing all ${total} finding${total === 1 ? "" : "s"}`
      : `Showing ${filtered.length} of ${total} findings`
  );

  if (!filtered.length) {
    els.diffList.innerHTML = `<div class="sd-empty-row">${
      total ? "No structural changes match the current filter." : "No structural changes between v1 and v2."
    }</div>`;
    els.diffDetailCard.hidden = true;
    return;
  }

  els.diffList.innerHTML = filtered
    .map((ch) => {
      const isActive = ch.jsonPath === workspace.highlightedJsonPath;
      const shortMsg = String(ch.message || "").replace(/\s+at\s+\$\S.*$/, "") || ch.message;
      const localPath = String(ch.jsonPath || "").replace(/^\$\.paths\['[^']+'\]/, "") || ch.jsonPath;
      const ep = splitEndpoint(ch.endpoint);
      return `
        <button type="button" class="sd-diff-row ${isActive ? "highlighted" : ""}" data-path="${esc(ch.jsonPath)}" data-ep="${esc(ch.endpoint)}" aria-pressed="${isActive}">
          <span class="sd-sev-tag ${esc(ch.severity)}">${esc(SEV_LABEL[ch.severity] || ch.severity)}</span>
          <div class="sd-diff-main">
            <div class="sd-diff-msg">${esc(shortMsg)}</div>
            <div class="sd-diff-path" title="${esc(ch.jsonPath)}">${esc(localPath)}</div>
          </div>
          <span class="sd-diff-ep" title="${esc(ch.endpoint)}">${ep.method ? `<span class="sd-diff-method">${esc(ep.method)}</span>` : ""}${esc(ep.path)}</span>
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

  const selected = workspace.highlightedJsonPath
    ? filtered.find((c) => c.jsonPath === workspace.highlightedJsonPath)
    : null;
  if (selected) {
    els.diffDetailCard.hidden = false;
    els.diffDetailCard.innerHTML = `
      <div class="sd-detail-head">
        <h4><span class="sd-sev-tag ${esc(selected.severity)}">${esc(SEV_LABEL[selected.severity] || selected.severity)}</span> · ${esc(selected.category)}</h4>
        <button type="button" class="sd-detail-close" aria-label="Close finding details">×</button>
      </div>
      <p class="sd-detail-path">${esc(selected.jsonPath)}</p>
      <div class="sd-detail-grid">
        <div><span>Before (v1)</span><code>${esc(JSON.stringify(selected.before))}</code></div>
        <div><span>After (v2)</span><code>${esc(JSON.stringify(selected.after))}</code></div>
      </div>
      <p><strong>Consumer impact</strong>${esc(selected.impact)}</p>
      <p><strong>Remediation</strong>${esc(selected.remediation)}</p>
    `;
    els.diffDetailCard.querySelector(".sd-detail-close")?.addEventListener("click", () => {
      workspace.highlightedJsonPath = null;
      renderDiffList(workspace.diffReport?.changes || []);
    });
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
  els.vaultSummaryNote.textContent = `${totalRedacted} occurrence(s) of ${uniqueSecrets} unique secret(s) held in browser-local sly_data.`;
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
      <div class="sd-vault-row">
        <code class="sd-vault-token" title="${esc(f.token)}">${esc(f.token)}</code>
        <span class="sd-vault-cat">${esc(f.category)}</span>
        <code class="sd-vault-path" title="${esc(f.path)}">${esc(f.path)}</code>
        <code class="sd-vault-mask">${esc(f.preview)}</code>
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
        <h2 id="sd-consent-title" class="sd-modal-danger-title">Egress blocked by oaw-sly-sanitizer</h2>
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
        <dt>Privacy Check</dt><dd><span class="sd-ok">✓ oaw-sly-sanitizer verified (0 secrets detected)</span></dd>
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
          `<button type="button" class="sd-chip" data-query="${esc(q)}" title="${esc(q)}">${esc(chipLabel(q))}</button>`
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
      ? "No API key needed · 4 agents run inside this tab"
      : "Connected to live LLM router — multi-agent OAW network active.";
    els.assistantStatus.classList.add("ready");
    if (needsKey) {
      // The runtime greeting asks for an API key; the zero-key local audit makes that
      // misleading for first-time visitors, so rewrite only the setup sentence.
      const greet = document.querySelector("#ns-msgs > .ns-msg.bot");
      if (greet && /To start, /.test(greet.textContent || "")) {
        greet.textContent = greet.textContent.replace(
          /To start, [\s\S]*$/,
          "No API key needed: press ⚡ Run local 4-agent audit (or a suggested prompt) to run all four agents inside this tab.\nFor free-form chat, connect a model in ⚙ Model settings."
        );
      }
    }
    addTrace("oaw_boot", "4-agent Neuro SAN network + 7 site-actions mounted", "sly");
  } catch (err) {
    els.assistantStatus.textContent =
      "Assistant runtime unavailable in this context; deterministic workbench remains 100% functional.";
    console.error("OAW runtime boot error:", err);
  }
}

function wireUiEvents() {
  workspace.subscribe(({ type }) => {
    if (type === "highlight") {
      renderWorkspace();
      return;
    }
    if (type === "receipt_signed") {
      captureSessionKeyFingerprint(workspace.getLatestReceipt());
      return;
    }
    if (type === "exported") {
      renderWorkspace();
      const latest = workspace.getLatestReceipt();
      if (latest) captureSessionKeyFingerprint(latest);
      if (!lastTamperInfo && latest && displayedReceipt?.payloadSha256 !== latest.payloadSha256) {
        displayedReceipt = latest;
        lastVerification = null;
        renderReceiptPanel();
        void verifyDisplayedReceipt(latest, {
          extraGuard: () => workspace.getLatestReceipt() === latest && !lastTamperInfo,
        });
      }
      return;
    }
    receiptVerifyRequestId += 1;
    lastTamperInfo = null;
    displayedReceipt = null;
    lastVerification = null;
    renderWorkspace();
    void refreshCryptoReceipt({ traceSource: type });
  });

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
      if (approved) {
        workspace.clearWorkspace();
        setContractsOpen(true);
      }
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

  els.receiptStatusPill.addEventListener("click", () => switchTab("receipt"));

  els.verifyReceiptBtn.addEventListener("click", async () => {
    if (!displayedReceipt) return;
    const snapshot = displayedReceipt;
    lastVerification = null;
    renderReceiptPanel();
    const ver = await verifyDisplayedReceipt(snapshot);
    if (!ver) return;
    addTrace(
      ver.valid ? "crypto_receipt_verified" : "crypto_receipt_verify_failed",
      ver.valid
        ? `ECDSA P-256 + SHA-256 verified (${snapshot.payloadSha256.slice(0, 12)}…)`
        : ver.reason,
      ver.valid ? "sly" : "irreversible"
    );
  });

  els.tamperReceiptBtn.addEventListener("click", async () => {
    const authentic = workspace.getLatestReceipt();
    if (!authentic) return;
    captureSessionKeyFingerprint(authentic);
    const tampered = tamperReceiptOneByte(authentic);
    const snapshot = tampered.tamperedReceipt;
    displayedReceipt = snapshot;
    lastTamperInfo = tampered;
    lastVerification = null;
    renderReceiptPanel();
    const ver = await verifyDisplayedReceipt(snapshot, {
      extraGuard: () => workspace.getLatestReceipt() === authentic,
    });
    if (!ver) return;
    addTrace(
      "crypto_receipt_tampered",
      `1-byte flip at offset ${tampered.byteOffset} (${tampered.originalByteHex} -> ${tampered.mutatedByteHex}) · ${ver.valid ? "UNEXPECTED PASS" : "TAMPER DETECTED"}`,
      "irreversible"
    );
  });

  els.restoreReceiptBtn.addEventListener("click", async () => {
    const authentic = workspace.getLatestReceipt();
    if (!authentic) return;
    captureSessionKeyFingerprint(authentic);
    displayedReceipt = authentic;
    lastTamperInfo = null;
    lastVerification = null;
    renderReceiptPanel();
    const ver = await verifyDisplayedReceipt(authentic, {
      extraGuard: () => workspace.getLatestReceipt() === authentic && lastTamperInfo === null,
    });
    if (!ver) return;
    addTrace(
      "crypto_receipt_restored",
      `Restored authentic receipt & re-verified (${authentic.payloadSha256.slice(0, 12)}…)`,
      "sly"
    );
  });

  els.copyReceiptBtn.addEventListener("click", async () => {
    if (!displayedReceipt) return;
    const jsonText = JSON.stringify(displayedReceipt, null, 2);
    try {
      await navigator.clipboard.writeText(jsonText);
      addTrace("copy_crypto_receipt", "Copied signed JSON audit receipt to clipboard", "tool");
    } catch {
      addTrace("copy_crypto_receipt", "Clipboard blocked; select JSON preview directly", "tool");
    }
  });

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

  document.querySelectorAll(".sd-tile").forEach((tile) => {
    tile.addEventListener("click", () => switchTab("diff"));
  });

  els.toggleContractsBtn?.addEventListener("click", () => {
    setContractsOpen(els.contractsSection?.dataset.collapsed === "true");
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
    traceTotal = 0;
    renderTrace();
  });
}

wireUiEvents();
renderWorkspace();
renderTrace();
void refreshCryptoReceipt({ traceSource: "initial" });
void bootOawRuntime();
