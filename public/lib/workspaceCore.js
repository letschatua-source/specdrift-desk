import { sanitizeForPeer, assertNoSecrets } from "./oaw-sly-sanitizer.js";
import { compareContracts } from "./diffEngine.js";
import { CONTRACT_PRESETS } from "./presets.js";
import { signAuditReceipt } from "./cryptoReceipt.js";

/**
 * Shared state store for SpecDrift Desk. Keeps raw credentials/PII strictly inside
 * browser-local `sly_data` while exposing sanitized diffs, endpoints, and actions
 * identically to both the interactive workbench UI and OAW `site-actions.js`.
 */
export class SpecDriftWorkspace {
  constructor() {
    this.activePresetId = "broker-feed-drift";
    this.baselineText = "";
    this.candidateText = "";
    this.extraKeys = [];
    this.extraPatterns = [];
    this.highlightedJsonPath = null;
    this.highlightedEndpoint = null;
    this.severityFilter = "ALL";
    this.lastError = null;
    this.lastAuditExport = null;
    this.diffReport = null;
    this.sanitization = null;
    this.latestReceipt = null;
    this.receiptGeneration = 0;
    this.listeners = new Set();
    this.loadPreset("broker-feed-drift", { notify: false });
  }

  subscribe(fn) {
    this.listeners.add(fn);
    return () => this.listeners.delete(fn);
  }

  emit(eventType = "update") {
    for (const fn of this.listeners) {
      try {
        fn({ type: eventType, workspace: this });
      } catch (err) {
        console.error("Workspace listener error:", err);
      }
    }
  }

  loadPreset(fixtureId, { notify = true } = {}) {
    const preset = CONTRACT_PRESETS[fixtureId];
    if (!preset) {
      return { ok: false, reason: `Unknown preset fixtureId "${fixtureId}".`, field: "fixtureId" };
    }
    this.activePresetId = fixtureId;
    this.baselineText = JSON.stringify(preset.baseline, null, 2);
    this.candidateText = JSON.stringify(preset.candidate, null, 2);
    this.highlightedJsonPath = null;
    this.highlightedEndpoint = null;
    this.recompute({ notify, eventType: "preset_loaded" });
    return {
      ok: true,
      fixtureId,
      title: preset.title,
      summary: this.diffReport?.summary || null,
      redactionStats: this.sanitization?.stats || null,
    };
  }

  setSpecs(baselineText, candidateText, { notify = true } = {}) {
    if (typeof baselineText === "string") this.baselineText = baselineText;
    if (typeof candidateText === "string") this.candidateText = candidateText;
    this.activePresetId = "custom";
    this.recompute({ notify, eventType: "specs_updated" });
  }

  applyRedactionRules({ extraKeys, extraPatterns } = {}, { notify = true } = {}) {
    const nextKeys = Array.isArray(extraKeys)
      ? extraKeys.map((k) => String(k || "").trim()).filter(Boolean)
      : this.extraKeys;
    const nextPatterns = Array.isArray(extraPatterns)
      ? extraPatterns.map((p) => String(p || "").trim()).filter(Boolean)
      : this.extraPatterns;

    for (const pat of nextPatterns) {
      try {
        new RegExp(pat);
      } catch (err) {
        return {
          ok: false,
          reason: `Invalid regex pattern "${pat}": ${err.message}`,
          field: "extraPatterns",
        };
      }
    }

    this.extraKeys = [...new Set(nextKeys)];
    this.extraPatterns = [...new Set(nextPatterns)];
    this.recompute({ notify, eventType: "redaction_updated" });
    return {
      ok: true,
      activeRules: {
        extraKeys: [...this.extraKeys],
        extraPatterns: [...this.extraPatterns],
      },
      stats: this.sanitization?.stats || { totalRedacted: 0, uniqueSecrets: 0, byCategory: {} },
    };
  }

  _sanitizerOptions(schemaAware = false) {
    return {
      schemaAware: Boolean(schemaAware),
      extraKeys: this.extraKeys,
      extraPatterns: this.extraPatterns,
    };
  }

  highlightChange({ endpoint = "", jsonPath } = {}) {
    if (!jsonPath || typeof jsonPath !== "string") {
      return { ok: false, reason: "jsonPath is required.", field: "jsonPath" };
    }
    const changes = this.diffReport?.changes || [];
    const match =
      changes.find(
        (c) =>
          c.jsonPath === jsonPath &&
          (!endpoint || c.endpoint.toLowerCase() === endpoint.toLowerCase())
      ) ||
      changes.find((c) => c.jsonPath.includes(jsonPath)) ||
      null;

    if (!match) {
      return {
        ok: false,
        reason: sanitizeForPeer(
          `No active diff entry matches jsonPath "${jsonPath}".`,
          this._sanitizerOptions(false)
        ).sanitized,
        field: "jsonPath",
      };
    }

    this.highlightedJsonPath = match.jsonPath;
    this.highlightedEndpoint = match.endpoint;
    this.emit("highlight");
    const safeHighlighted = sanitizeForPeer(
      {
        id: match.id,
        severity: match.severity,
        category: match.category,
        endpoint: match.endpoint,
        jsonPath: match.jsonPath,
        message: match.message,
      },
      this._sanitizerOptions(this.diffReport?.format !== "webhook-payload")
    ).sanitized;
    return {
      ok: true,
      highlighted: safeHighlighted,
    };
  }

  recompute({ notify = true, eventType = "recomputed" } = {}) {
    this.lastError = null;
    this.receiptGeneration += 1;
    this.latestReceipt = null;
    if (!this.baselineText.trim() && !this.candidateText.trim()) {
      this.diffReport = {
        format: "empty",
        summary: {
          totalChanges: 0,
          breakingCount: 0,
          highRiskCount: 0,
          compatibleCount: 0,
          riskScore: 0,
          riskGrade: "SAFE",
          endpointCount: 0,
        },
        endpoints: [],
        changes: [],
        migrationChecklist: [],
        jsonPatches: [],
        regressionTests: "",
      };
      this.sanitization = {
        sanitized: { baseline: {}, candidate: {} },
        findings: [],
        vault: {},
        stats: { totalRedacted: 0, uniqueSecrets: 0, byCategory: {} },
      };
      if (notify) this.emit(eventType);
      return;
    }

    try {
      const report = compareContracts(this.baselineText, this.candidateText);
      const schemaAware = report.format === "openapi" || report.format === "json-schema";
      const san = sanitizeForPeer(
        {
          baseline: this.baselineText,
          candidate: this.candidateText,
        },
        {
          schemaAware,
          extraKeys: this.extraKeys,
          extraPatterns: this.extraPatterns,
        }
      );
      this.diffReport = report;
      this.sanitization = san;
    } catch (err) {
      this.lastError = err.message || String(err);
      this.diffReport = null;
      this.sanitization = sanitizeForPeer(
        {
          baseline: this.baselineText,
          candidate: this.candidateText,
        },
        {
          extraKeys: this.extraKeys,
          extraPatterns: this.extraPatterns,
        }
      );
    }
    if (notify) this.emit(eventType);
  }

  getLatestReceipt() {
    return this.latestReceipt;
  }

  async signCurrentAuditReceipt({ issuedAt, origin } = {}) {
    if (this.lastError || !this.diffReport || this.diffReport.format === "empty") {
      this.latestReceipt = null;
      return null;
    }

    const generation = this.receiptGeneration;
    const schemaAware = this.diffReport.format !== "webhook-payload";
    const sanOptions = this._sanitizerOptions(schemaAware);

    const safeDiffReport = sanitizeForPeer(
      {
        format: this.diffReport.format,
        summary: this.diffReport.summary,
        changes: (this.diffReport.changes || []).map((ch) => ({
          id: ch.id,
          severity: ch.severity,
          category: ch.category,
          endpoint: ch.endpoint,
          jsonPath: ch.jsonPath,
        })),
      },
      sanOptions
    ).sanitized;

    const safePresetId = sanitizeForPeer(String(this.activePresetId || "custom"), sanOptions).sanitized;
    const safeSanitization = {
      stats: this.sanitization?.stats || { totalRedacted: 0, uniqueSecrets: 0, byCategory: {} },
      findings: (this.sanitization?.findings || []).map((f) => ({
        id: f.id,
        token: f.token,
        category: f.category,
        path: f.path,
      })),
    };

    const resolvedOrigin =
      typeof origin === "string" && origin
        ? origin
        : typeof location !== "undefined" && location.origin
          ? location.origin
          : "https://specdrift-desk.pages.dev";

    const receipt = await signAuditReceipt({
      diffReport: safeDiffReport,
      sanitization: safeSanitization,
      presetId: safePresetId,
      origin: resolvedOrigin,
      issuedAt,
    });

    if (generation !== this.receiptGeneration) {
      return null;
    }

    this.latestReceipt = receipt;
    this.emit("receipt_signed");
    return receipt;
  }

  getActiveDiff({ includePaths = true } = {}) {
    if (this.lastError) {
      const safeError = sanitizeForPeer(
        `Parse error: ${this.lastError}`,
        this._sanitizerOptions(false)
      ).sanitized;
      return {
        ok: false,
        reason: safeError,
        redactionStats: this.sanitization?.stats || { totalRedacted: 0, uniqueSecrets: 0, byCategory: {} },
      };
    }
    const report = this.diffReport;
    if (!report) {
      return { ok: false, reason: "No contract diff is currently loaded." };
    }
    const safeReport = sanitizeForPeer(
      {
        format: report.format,
        summary: report.summary,
        endpoints: report.endpoints,
        changes: includePaths ? report.changes.slice(0, 60) : [],
        migrationChecklist: report.migrationChecklist.slice(0, 30),
      },
      this._sanitizerOptions(report.format !== "webhook-payload")
    );
    const stats = this.sanitization?.stats || { totalRedacted: 0, uniqueSecrets: 0, byCategory: {} };
    const sanitizedSummary = {
      preset: this.activePresetId,
      format: safeReport.sanitized.format,
      summary: safeReport.sanitized.summary,
      redactionCount: stats.totalRedacted,
      uniqueSecretsHeldInSlyData: stats.uniqueSecrets,
    };
    return {
      ok: true,
      preset: this.activePresetId,
      ...safeReport.sanitized,
      redactionStats: stats,
      peerSiteLink: typeof location !== "undefined" ? location.href : "https://specdrift-desk.pages.dev/",
      // Written strictly to browser-local sly_data by runtime/actions.js (never visible to model)
      sly_data: {
        sly_vault_count: stats.uniqueSecrets,
        sanitized_contract_summary: JSON.stringify(sanitizedSummary),
      },
    };
  }

  listEndpoints({ severityFilter = "ALL" } = {}) {
    if (this.lastError || !this.diffReport) {
      const safeReason = this.lastError
        ? sanitizeForPeer(this.lastError, this._sanitizerOptions(false)).sanitized
        : "No parsed contract available.";
      return {
        ok: false,
        reason: safeReason,
      };
    }
    const all = this.diffReport.endpoints || [];
    const filtered =
      severityFilter === "ALL"
        ? all
        : all.filter((ep) => ep.driftGrade === severityFilter);
    const safeEndpoints = sanitizeForPeer(
      filtered,
      this._sanitizerOptions(this.diffReport.format !== "webhook-payload")
    ).sanitized;
    return {
      ok: true,
      format: this.diffReport.format,
      severityFilter,
      endpointCount: safeEndpoints.length,
      endpoints: safeEndpoints,
    };
  }

  checkExportBundle() {
    if (this.lastError || !this.diffReport) {
      const safeReason = this.lastError
        ? sanitizeForPeer(this.lastError, this._sanitizerOptions(false)).sanitized
        : "Load valid baseline and candidate contracts first.";
      return { ok: false, reason: safeReason };
    }
    if (!this.baselineText.trim() || !this.candidateText.trim()) {
      return { ok: false, reason: "Workspace is empty; nothing to export." };
    }
    return {
      ok: true,
      preset: this.activePresetId,
      riskGrade: this.diffReport.summary.riskGrade,
      riskScore: this.diffReport.summary.riskScore,
      totalChanges: this.diffReport.summary.totalChanges,
      secretsRedacted: this.sanitization?.stats?.totalRedacted || 0,
    };
  }

  async exportSanitizedAuditBundle({ format = "json+md", includeRegressionTests = true } = {}) {
    const check = this.checkExportBundle();
    if (!check.ok) return check;

    const rawBundle = {
      tool: "SpecDrift Desk",
      oawProfile: "0.3",
      generatedAt: new Date().toISOString(),
      preset: this.activePresetId,
      contractFormat: this.diffReport.format,
      summary: this.diffReport.summary,
      redactionStats: this.sanitization.stats,
      endpoints: this.diffReport.endpoints,
      changes: this.diffReport.changes,
      migrationChecklist: this.diffReport.migrationChecklist,
      jsonPatches: this.diffReport.jsonPatches,
      sanitizedContracts: this.sanitization.sanitized,
      ...(includeRegressionTests ? { regressionTests: this.diffReport.regressionTests } : {}),
    };

    const schemaAware = this.diffReport.format !== "webhook-payload";
    const sanOptions = this._sanitizerOptions(schemaAware);
    const { sanitized: cleanBundle } = sanitizeForPeer(rawBundle, sanOptions);
    assertNoSecrets(cleanBundle, sanOptions);

    const cryptoReceipt =
      this.latestReceipt || (await this.signCurrentAuditReceipt({ issuedAt: cleanBundle.generatedAt }));
    if (cryptoReceipt?.payload) {
      assertNoSecrets(cryptoReceipt.payload, sanOptions);
    }

    const outputBundle = {
      ...cleanBundle,
      cryptoReceipt,
    };

    const mdLines = [
      `# SpecDrift Desk — Sanitized Contract Audit Bundle`,
      ``,
      `- **Format:** ${cleanBundle.contractFormat}`,
      `- **Risk Score:** ${cleanBundle.summary.riskScore}/100 (${cleanBundle.summary.riskGrade})`,
      `- **Changes:** ${cleanBundle.summary.breakingCount} BREAKING · ${cleanBundle.summary.highRiskCount} HIGH_RISK · ${cleanBundle.summary.compatibleCount} COMPATIBLE`,
      `- **Privacy Shield (\`sly_data\`):** ${this.sanitization.stats.totalRedacted} secret/PII token(s) scrubbed locally`,
      ...(cryptoReceipt
        ? [
            `- **Crypto Receipt:** \`${cryptoReceipt.algorithm}\` · Payload SHA-256 \`${cryptoReceipt.payloadSha256}\` · Key Fingerprint \`${cryptoReceipt.keyFingerprint}\``,
          ]
        : []),
      ``,
      `## Migration Checklist`,
      ...(cleanBundle.migrationChecklist.length
        ? cleanBundle.migrationChecklist.map(
            (m) => `- **[${m.priority}]** \`${m.endpoint}\` (\`${m.jsonPath}\`): ${m.title} — ${m.action}`
          )
        : ["- No breaking or high-risk migration steps required."]),
    ];
    if (includeRegressionTests && cleanBundle.regressionTests) {
      mdLines.push(``, `## Regression Tests`, ``, "```js", cleanBundle.regressionTests, "```");
    }
    const markdown = mdLines.join("\n");
    const jsonText = JSON.stringify(outputBundle, null, 2);
    const sha256 = await sha256Hex(jsonText);

    this.lastAuditExport = {
      sha256,
      format,
      generatedAt: cleanBundle.generatedAt,
      redactedCount: this.sanitization.stats.totalRedacted,
      bytes: jsonText.length,
      receiptSha256: cryptoReceipt?.payloadSha256 || null,
    };

    // Trigger browser download when running interactively
    if (typeof document !== "undefined" && typeof Blob !== "undefined" && typeof URL?.createObjectURL === "function") {
      if (format === "json" || format === "json+md") {
        triggerDownload("specdrift-audit-sanitized.json", jsonText, "application/json");
      }
      if (format === "markdown" || format === "json+md") {
        triggerDownload("specdrift-audit-sanitized.md", markdown, "text/markdown");
      }
    }

    this.emit("exported");
    return {
      ok: true,
      format,
      sha256,
      redactedCount: this.sanitization.stats.totalRedacted,
      summary: cleanBundle.summary,
      jsonBytes: jsonText.length,
      markdownBytes: markdown.length,
      cryptoReceipt,
      sly_data: {
        audit_bundle_digest: sha256,
      },
    };
  }

  checkClearWorkspace() {
    if (!this.baselineText.trim() && !this.candidateText.trim() && !this.extraKeys.length && !this.extraPatterns.length) {
      return { ok: false, reason: "Workspace is already empty." };
    }
    return {
      ok: true,
      activePreset: this.activePresetId,
      heldSecrets: this.sanitization?.stats?.uniqueSecrets || 0,
      customRules: this.extraKeys.length + this.extraPatterns.length,
    };
  }

  clearWorkspace() {
    this.activePresetId = "custom";
    this.baselineText = "";
    this.candidateText = "";
    this.extraKeys = [];
    this.extraPatterns = [];
    this.highlightedJsonPath = null;
    this.highlightedEndpoint = null;
    this.lastAuditExport = null;
    this.recompute({ notify: true, eventType: "cleared" });
    return {
      ok: true,
      cleared: true,
      sly_data: {
        sly_vault_count: 0,
        sanitized_contract_summary: "",
      },
    };
  }
}

function triggerDownload(filename, content, mime) {
  try {
    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  } catch {
    // Non-DOM or stubbed test document
  }
}

async function sha256Hex(text) {
  try {
    if (globalThis.crypto?.subtle) {
      const buf = new TextEncoder().encode(text);
      const digest = await globalThis.crypto.subtle.digest("SHA-256", buf);
      return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
    }
  } catch {
    // fallback below
  }
  let h = 2166136261;
  for (let i = 0; i < text.length; i++) {
    h ^= text.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  return `fnv1a_${(h >>> 0).toString(16).padStart(8, "0")}`;
}

export function getWorkspace() {
  if (!globalThis.__SPECDRIFT_WORKSPACE__) {
    globalThis.__SPECDRIFT_WORKSPACE__ = new SpecDriftWorkspace();
  }
  return globalThis.__SPECDRIFT_WORKSPACE__;
}
