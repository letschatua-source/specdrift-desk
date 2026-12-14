/**
 * Deterministic Structural Contract Diff Engine for OpenAPI 3.x specs, JSON Schemas,
 * and JSON / Webhook Payloads. Runs 100% locally in browser or Node with zero deps.
 */

const HTTP_METHODS = new Set([
  "get",
  "post",
  "put",
  "patch",
  "delete",
  "options",
  "head",
  "trace",
]);

const SIGNATURE_HEADER_PATTERN =
  /(?:signature|hmac|stripe-signature|x-hub-signature|webhook-secret|x-webhook-sig|x-api-key)/i;

const EVENT_TYPE_KEYS = new Set(["event", "event_type", "eventType", "type", "topic", "action"]);

/**
 * Parse a contract input (object, JSON string, JSONC string, or clean indentation-based YAML-like JSON).
 *
 * @param {unknown} raw
 * @returns {unknown}
 */
export function parseContractInput(raw) {
  if (raw !== null && typeof raw === "object") {
    return raw;
  }
  const text = String(raw ?? "").trim();
  if (!text) {
    throw new SyntaxError("Contract input is empty.");
  }

  // 1. Strict JSON
  try {
    return JSON.parse(text);
  } catch {
    // try relaxed JSON / YAML-like below
  }

  // 2. Relaxed JSON (strip // comments and trailing commas outside strings)
  const relaxed = stripJsonCommentsAndTrailingCommas(text);
  try {
    return JSON.parse(relaxed);
  } catch {
    // try simple YAML subset
  }

  // 3. Lightweight indentation-based YAML-like OpenAPI/JSON parser
  const firstMeaningfulLine = text
    .replace(/\r\n/g, "\n")
    .split("\n")
    .map((l) => l.trim())
    .find((l) => l && !l.startsWith("#"));
  if (firstMeaningfulLine && (/^[A-Za-z0-9_"'$-]+\s*:/.test(firstMeaningfulLine) || firstMeaningfulLine.startsWith("---"))) {
    return parseSimpleYaml(text);
  }

  throw new SyntaxError("Unable to parse contract input as JSON or YAML-like OpenAPI.");
}

function stripJsonCommentsAndTrailingCommas(text) {
  let out = "";
  let inString = false;
  let quote = "";
  let escaped = false;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    const next = text[i + 1];
    if (inString) {
      out += ch;
      if (escaped) {
        escaped = false;
      } else if (ch === "\\") {
        escaped = true;
      } else if (ch === quote) {
        inString = false;
      }
      continue;
    }
    if (ch === '"' || ch === "'") {
      inString = true;
      quote = ch;
      out += ch;
      continue;
    }
    if (ch === "/" && next === "/") {
      while (i < text.length && text[i] !== "\n") i++;
      out += "\n";
      continue;
    }
    if (ch === "/" && next === "*") {
      i += 2;
      while (i < text.length && !(text[i] === "*" && text[i + 1] === "/")) i++;
      i += 1;
      continue;
    }
    out += ch;
  }
  return out.replace(/,\s*([}\]])/g, "$1");
}

function parseYamlScalar(raw) {
  const s = raw.trim();
  if (s === "" || s === "null" || s === "~") return null;
  if (s === "true") return true;
  if (s === "false") return false;
  if (/^-?\d+(?:\.\d+)?$/.test(s)) return Number(s);
  if ((s.startsWith('"') && s.endsWith('"')) || (s.startsWith("'") && s.endsWith("'"))) {
    return s.slice(1, -1);
  }
  if ((s.startsWith("[") && s.endsWith("]")) || (s.startsWith("{") && s.endsWith("}"))) {
    try {
      return JSON.parse(stripJsonCommentsAndTrailingCommas(s));
    } catch {
      if (s.startsWith("[") && s.endsWith("]")) {
        return s
          .slice(1, -1)
          .split(",")
          .map((item) => parseYamlScalar(item))
          .filter((item) => item !== null || s.includes("null"));
      }
    }
  }
  return s;
}

function parseSimpleYaml(text) {
  const rawLines = text
    .replace(/\r\n/g, "\n")
    .split("\n")
    .filter((line) => !/^\s*(?:#|---|$)/.test(line));
  if (!rawLines.length) throw new SyntaxError("Empty YAML contract.");

  const tokens = rawLines.map((line) => {
    const indent = line.match(/^(\s*)/)[1].length;
    return { indent, content: line.trim() };
  });

  let idx = 0;
  function parseBlock(minIndent) {
    if (idx >= tokens.length) return {};
    if (tokens[idx].content.startsWith("- ")) {
      const arr = [];
      const listIndent = tokens[idx].indent;
      while (idx < tokens.length && tokens[idx].indent === listIndent && tokens[idx].content.startsWith("- ")) {
        const rest = tokens[idx].content.slice(2).trim();
        idx++;
        if (!rest) {
          arr.push(idx < tokens.length && tokens[idx].indent > listIndent ? parseBlock(tokens[idx].indent) : null);
        } else if (/^[^:]+:\s*(.*)$/.test(rest) && !rest.startsWith('"') && !rest.startsWith("'")) {
          const obj = {};
          const colon = rest.indexOf(":");
          const k = rest.slice(0, colon).trim().replace(/^["']|["']$/g, "");
          const v = rest.slice(colon + 1).trim();
          if (v === "") {
            obj[k] = idx < tokens.length && tokens[idx].indent > listIndent ? parseBlock(tokens[idx].indent) : {};
          } else {
            obj[k] = parseYamlScalar(v);
          }
          if (idx < tokens.length && tokens[idx].indent > listIndent && !tokens[idx].content.startsWith("- ")) {
            Object.assign(obj, parseBlock(tokens[idx].indent));
          }
          arr.push(obj);
        } else {
          arr.push(parseYamlScalar(rest));
        }
      }
      return arr;
    }

    const obj = {};
    const objIndent = tokens[idx].indent;
    while (idx < tokens.length && tokens[idx].indent >= minIndent) {
      if (tokens[idx].indent !== objIndent || tokens[idx].content.startsWith("- ")) break;
      const line = tokens[idx].content;
      const colon = splitYamlKeyValue(line);
      if (colon === -1) {
        throw new SyntaxError(`Invalid YAML line: "${line}"`);
      }
      const key = line.slice(0, colon).trim().replace(/^["']|["']$/g, "");
      const val = line.slice(colon + 1).trim();
      idx++;
      if (val === "") {
        if (idx < tokens.length && tokens[idx].indent > objIndent) {
          obj[key] = parseBlock(tokens[idx].indent);
        } else {
          obj[key] = {};
        }
      } else {
        obj[key] = parseYamlScalar(val);
      }
    }
    return obj;
  }

  return parseBlock(tokens[0].indent);
}

function splitYamlKeyValue(line) {
  let inQuote = "";
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (inQuote) {
      if (ch === inQuote && line[i - 1] !== "\\") inQuote = "";
      continue;
    }
    if (ch === '"' || ch === "'") {
      inQuote = ch;
      continue;
    }
    if (ch === ":" && (i === line.length - 1 || line[i + 1] === " ")) {
      return i;
    }
  }
  return -1;
}

/**
 * Detect contract kind ("openapi" | "json-schema" | "webhook-payload").
 *
 * @param {unknown} baseDoc
 * @param {unknown} candDoc
 * @returns {"openapi" | "json-schema" | "webhook-payload"}
 */
export function detectContractFormat(baseDoc, candDoc) {
  const isOpenApi = (d) =>
    Boolean(
      d &&
        typeof d === "object" &&
        (typeof d.openapi === "string" ||
          typeof d.swagger === "string" ||
          (d.paths && typeof d.paths === "object") ||
          (d.webhooks && typeof d.webhooks === "object"))
    );
  if (isOpenApi(baseDoc) || isOpenApi(candDoc)) return "openapi";

  const isJsonSchema = (d) =>
    Boolean(
      d &&
        typeof d === "object" &&
        !Array.isArray(d) &&
        (typeof d.$schema === "string" ||
          (d.properties && typeof d.properties === "object" && (d.type === "object" || Array.isArray(d.required))))
    );
  if (isJsonSchema(baseDoc) || isJsonSchema(candDoc)) return "json-schema";

  return "webhook-payload";
}

function isPlainObject(v) {
  return Boolean(v) && typeof v === "object" && !Array.isArray(v);
}

function resolvePointer(doc, ref) {
  if (typeof ref !== "string" || !ref.startsWith("#/")) return null;
  const parts = ref
    .slice(2)
    .split("/")
    .map((p) => p.replace(/~1/g, "/").replace(/~0/g, "~"));
  let cur = doc;
  for (const part of parts) {
    if (!cur || typeof cur !== "object" || !Object.hasOwn(cur, part)) return null;
    cur = cur[part];
  }
  return cur;
}

function resolveSchema(node, doc, seen = new Set(), depth = 0) {
  if (!isPlainObject(node) || depth > 32) return node;
  let current = node;
  if (typeof current.$ref === "string") {
    if (seen.has(current.$ref)) return current;
    const target = resolvePointer(doc, current.$ref);
    if (isPlainObject(target)) {
      const nextSeen = new Set(seen);
      nextSeen.add(current.$ref);
      const { $ref, ...rest } = current;
      current = resolveSchema({ ...target, ...rest }, doc, nextSeen, depth + 1);
    }
  }
  if (Array.isArray(current.allOf) && current.allOf.length) {
    const mergedProps = { ...(current.properties || {}) };
    const mergedReq = new Set(Array.isArray(current.required) ? current.required : []);
    let mergedType = current.type;
    let mergedNullable = current.nullable;
    for (const part of current.allOf) {
      const resolvedPart = resolveSchema(part, doc, seen, depth + 1);
      if (!isPlainObject(resolvedPart)) continue;
      if (!mergedType && resolvedPart.type) mergedType = resolvedPart.type;
      if (mergedNullable === undefined && resolvedPart.nullable !== undefined) {
        mergedNullable = resolvedPart.nullable;
      }
      if (isPlainObject(resolvedPart.properties)) {
        Object.assign(mergedProps, resolvedPart.properties);
      }
      if (Array.isArray(resolvedPart.required)) {
        for (const r of resolvedPart.required) mergedReq.add(r);
      }
    }
    return {
      ...current,
      ...(mergedType ? { type: mergedType } : {}),
      ...(mergedNullable !== undefined ? { nullable: mergedNullable } : {}),
      ...(Object.keys(mergedProps).length ? { properties: mergedProps } : {}),
      ...(mergedReq.size ? { required: [...mergedReq] } : {}),
    };
  }
  return current;
}

function effectiveSchemaType(schema) {
  if (!isPlainObject(schema)) return { type: "unknown", nullable: false };
  let nullable = schema.nullable === true;
  let type = schema.type;
  if (Array.isArray(type)) {
    nullable = nullable || type.includes("null");
    const nonNull = type.filter((t) => t !== "null");
    type = nonNull.length === 1 ? nonNull[0] : nonNull.sort().join("|") || "null";
  }
  if (!type) {
    if (isPlainObject(schema.properties)) type = "object";
    else if (schema.items) type = "array";
    else if (Array.isArray(schema.enum) && schema.enum.length) type = typeof schema.enum[0];
    else type = "any";
  }
  return { type, nullable };
}

function getJsonMediaSchema(contentObj) {
  if (!isPlainObject(contentObj)) return null;
  const preferred =
    contentObj["application/json"] ||
    Object.entries(contentObj).find(([mt]) => /json/i.test(mt))?.[1];
  if (!preferred || !preferred.schema) return null;
  return preferred.schema;
}

function isSignatureHeader(name) {
  return SIGNATURE_HEADER_PATTERN.test(String(name || ""));
}

function formatEndpointLabel(method, pathKey) {
  return `${String(method || "").toUpperCase()} ${pathKey}`;
}

function pushChange(changes, item) {
  changes.push({
    id: `chg-${changes.length + 1}`,
    ...item,
  });
}

function diffSchemas(baseRaw, candRaw, ctx, changes) {
  const depth = ctx.depth || 0;
  if (depth > 32) return;
  const visitedRefs = ctx.visitedRefs || new Set();
  const baseRef = isPlainObject(baseRaw) && typeof baseRaw.$ref === "string" ? baseRaw.$ref : "";
  const candRef = isPlainObject(candRaw) && typeof candRaw.$ref === "string" ? candRaw.$ref : "";
  const refPair = `${baseRef}::${candRef}`;
  let nextVisitedRefs = visitedRefs;
  if (refPair !== "::") {
    if (visitedRefs.has(refPair)) return;
    nextVisitedRefs = new Set(visitedRefs);
    nextVisitedRefs.add(refPair);
  }
  const childCtxBase = { ...ctx, depth: depth + 1, visitedRefs: nextVisitedRefs };

  const base = resolveSchema(baseRaw, ctx.baseDoc);
  const cand = resolveSchema(candRaw, ctx.candDoc);
  if (!isPlainObject(base) || !isPlainObject(cand)) return;

  const baseInfo = effectiveSchemaType(base);
  const candInfo = effectiveSchemaType(cand);

  // 1. Type changes
  if (baseInfo.type !== "any" && candInfo.type !== "any" && baseInfo.type !== candInfo.type) {
    pushChange(changes, {
      severity: "BREAKING",
      category: "TYPE_CHANGE",
      endpoint: ctx.endpoint,
      jsonPath: ctx.jsonPath,
      before: baseInfo.type,
      after: candInfo.type,
      message: `Type changed from "${baseInfo.type}" to "${candInfo.type}" at ${ctx.jsonPath}`,
      impact: "Existing deserializers and type-checked consumers will fail on type mismatch.",
      remediation: `Preserve "${baseInfo.type}" or introduce a new versioned field alongside the "${candInfo.type}" representation.`,
    });
    return;
  }

  // 2. Nullability narrowing / widening
  if (baseInfo.nullable === true && candInfo.nullable === false) {
    pushChange(changes, {
      severity: "BREAKING",
      category: "NULLABLE_NARROWED",
      endpoint: ctx.endpoint,
      jsonPath: ctx.jsonPath,
      before: "nullable: true",
      after: "nullable: false",
      message: `Nullability narrowed (true -> false) at ${ctx.jsonPath}`,
      impact: "Clients or producers still sending null values will trigger schema validation rejections.",
      remediation: "Keep nullable: true during the deprecation window or coerce nulls at the API gateway.",
    });
  } else if (baseInfo.nullable === false && candInfo.nullable === true && ctx.direction === "response") {
    pushChange(changes, {
      severity: "HIGH_RISK",
      category: "NULLABLE_WIDENED",
      endpoint: ctx.endpoint,
      jsonPath: ctx.jsonPath,
      before: "nullable: false",
      after: "nullable: true",
      message: `Response field became nullable (false -> true) at ${ctx.jsonPath}`,
      impact: "Consumers assuming a non-null response value may throw null-dereference errors.",
      remediation: "Audit downstream consumers for null guards before allowing null in responses.",
    });
  }

  // 3. Enums
  if (Array.isArray(base.enum) && Array.isArray(cand.enum)) {
    const baseSet = new Set(base.enum.map((v) => JSON.stringify(v)));
    const candSet = new Set(cand.enum.map((v) => JSON.stringify(v)));
    const removed = base.enum.filter((v) => !candSet.has(JSON.stringify(v)));
    const added = cand.enum.filter((v) => !baseSet.has(JSON.stringify(v)));
    if (removed.length) {
      pushChange(changes, {
        severity: "BREAKING",
        category: "ENUM_REMOVED",
        endpoint: ctx.endpoint,
        jsonPath: `${ctx.jsonPath}.enum`,
        before: removed,
        after: cand.enum,
        message: `Enum value(s) removed (${removed.map((v) => JSON.stringify(v)).join(", ")}) at ${ctx.jsonPath}`,
        impact: "Clients relying on removed enum literals will fail validation or switch exhaustion.",
        remediation: `Restore removed enum value(s) (${removed.join(", ")}) or map them server-side.`,
      });
    }
    if (added.length) {
      pushChange(changes, {
        severity: "COMPATIBLE",
        category: "ENUM_EXPANDED",
        endpoint: ctx.endpoint,
        jsonPath: `${ctx.jsonPath}.enum`,
        before: base.enum,
        after: cand.enum,
        message: `Enum expanded with ${added.map((v) => JSON.stringify(v)).join(", ")} at ${ctx.jsonPath}`,
        impact: "Backwards-compatible for tolerant readers; strict switch statements may need a default branch.",
        remediation: "Verify consumer switches handle unknown/new enum values gracefully.",
      });
    }
  }

  // 4. Constraint tightening (numeric, string length, array bounds)
  const minConstraints = ["minimum", "exclusiveMinimum", "minLength", "minItems"];
  for (const key of minConstraints) {
    if (typeof cand[key] === "number" && (typeof base[key] !== "number" || cand[key] > base[key])) {
      pushChange(changes, {
        severity: "HIGH_RISK",
        category: "CONSTRAINT_TIGHTENED",
        endpoint: ctx.endpoint,
        jsonPath: `${ctx.jsonPath}.${key}`,
        before: base[key] ?? "unbounded",
        after: cand[key],
        message: `Constraint "${key}" tightened (${base[key] ?? "unbounded"} -> ${cand[key]}) at ${ctx.jsonPath}`,
        impact: "Previously valid payloads below the new minimum will be rejected.",
        remediation: `Validate existing traffic against ${key} >= ${cand[key]} before enforcing.`,
      });
    }
  }
  const maxConstraints = ["maximum", "exclusiveMaximum", "maxLength", "maxItems"];
  for (const key of maxConstraints) {
    if (typeof cand[key] === "number" && (typeof base[key] !== "number" || cand[key] < base[key])) {
      pushChange(changes, {
        severity: "HIGH_RISK",
        category: "CONSTRAINT_TIGHTENED",
        endpoint: ctx.endpoint,
        jsonPath: `${ctx.jsonPath}.${key}`,
        before: base[key] ?? "unbounded",
        after: cand[key],
        message: `Constraint "${key}" tightened (${base[key] ?? "unbounded"} -> ${cand[key]}) at ${ctx.jsonPath}`,
        impact: "Previously valid payloads exceeding the lower maximum will now fail.",
        remediation: `Confirm consumer payload sizes never exceed ${key} <= ${cand[key]}.`,
      });
    }
  }

  // 5. Object properties & requiredness
  const baseProps = isPlainObject(base.properties) ? base.properties : null;
  const candProps = isPlainObject(cand.properties) ? cand.properties : null;
  if (baseProps || candProps) {
    const bp = baseProps || {};
    const cp = candProps || {};
    const baseReq = new Set(Array.isArray(base.required) ? base.required : []);
    const candReq = new Set(Array.isArray(cand.required) ? cand.required : []);

    for (const key of Object.keys(bp)) {
      const childPath = `${ctx.jsonPath}.${key}`;
      if (!Object.hasOwn(cp, key)) {
        const isReq = baseReq.has(key);
        const isSig = isSignatureHeader(key);
        pushChange(changes, {
          severity: isReq || isSig ? "BREAKING" : "HIGH_RISK",
          category: isSig
            ? "WEBHOOK_SIGNATURE_CHANGED"
            : isReq
              ? "REMOVED_REQUIRED_FIELD"
              : "REMOVED_OPTIONAL_FIELD",
          endpoint: ctx.endpoint,
          jsonPath: childPath,
          before: effectiveSchemaType(resolveSchema(bp[key], ctx.baseDoc)).type,
          after: null,
          message: isSig
            ? `Webhook signature/auth field "${key}" removed at ${childPath}`
            : isReq
              ? `Required field "${key}" removed at ${childPath}`
              : `Optional field "${key}" removed at ${childPath}`,
          impact: isReq || isSig
            ? "Consumers reading this required field or verifying signatures will break immediately."
            : "Consumers reading this optional property may observe undefined values.",
          remediation: `Keep "${key}" populated as deprecated or provide a compatibility alias during migration.`,
        });
        continue;
      }

      if (!baseReq.has(key) && candReq.has(key) && ctx.direction === "request") {
        pushChange(changes, {
          severity: "HIGH_RISK",
          category: "NEW_REQUIRED_REQUEST_FIELD",
          endpoint: ctx.endpoint,
          jsonPath: childPath,
          before: "optional",
          after: "required",
          message: `Existing request field "${key}" promoted from optional to required at ${childPath}`,
          impact: "Callers omitting this previously optional field will receive 400/422 validation errors.",
          remediation: `Provide a server-side default for "${key}" or roll out a new versioned schema.`,
        });
      }

      diffSchemas(
        bp[key],
        cp[key],
        { ...childCtxBase, jsonPath: childPath },
        changes
      );
    }

    for (const key of Object.keys(cp)) {
      if (Object.hasOwn(bp, key)) continue;
      const childPath = `${ctx.jsonPath}.${key}`;
      const isReq = candReq.has(key);
      if (isReq && ctx.direction === "request") {
        pushChange(changes, {
          severity: "HIGH_RISK",
          category: "NEW_REQUIRED_REQUEST_FIELD",
          endpoint: ctx.endpoint,
          jsonPath: childPath,
          before: null,
          after: effectiveSchemaType(resolveSchema(cp[key], ctx.candDoc)).type,
          message: `New required request field "${key}" added at ${childPath}`,
          impact: "Existing callers that do not send the new required field will fail validation.",
          remediation: `Make "${key}" optional with a safe default or support both old and new request shapes.`,
        });
      } else {
        pushChange(changes, {
          severity: "COMPATIBLE",
          category: "NEW_OPTIONAL_FIELD",
          endpoint: ctx.endpoint,
          jsonPath: childPath,
          before: null,
          after: effectiveSchemaType(resolveSchema(cp[key], ctx.candDoc)).type,
          message: `New optional field "${key}" added at ${childPath}`,
          impact: "Additive and backwards-compatible for tolerant consumers.",
          remediation: "No urgent action; document new field in changelog.",
        });
      }
    }
  }

  // 6. Array items
  if (base.items && cand.items) {
    diffSchemas(
      base.items,
      cand.items,
      { ...childCtxBase, jsonPath: `${ctx.jsonPath}[*]` },
      changes
    );
  }
}

function collectParameters(pathItem, op, doc) {
  const map = new Map();
  const list = [
    ...(Array.isArray(pathItem?.parameters) ? pathItem.parameters : []),
    ...(Array.isArray(op?.parameters) ? op.parameters : []),
  ];
  for (const rawParam of list) {
    const param = resolveSchema(rawParam, doc);
    if (!isPlainObject(param) || !param.name) continue;
    const loc = param.in || "query";
    map.set(`${loc}:${param.name}`, param);
  }
  return map;
}

function diffOpenApi(baseDoc, candDoc) {
  const changes = [];
  const endpointsMap = new Map();

  const ensureEndpoint = (label, method, pathKey) => {
    if (!endpointsMap.has(label)) {
      endpointsMap.set(label, {
        id: label,
        method: String(method || "").toUpperCase(),
        path: pathKey,
        changesCount: 0,
        breakingCount: 0,
        highRiskCount: 0,
        compatibleCount: 0,
      });
    }
  };

  const inspectOperationContainers = (baseContainer, candContainer, prefixLabel) => {
    const basePaths = isPlainObject(baseContainer) ? baseContainer : {};
    const candPaths = isPlainObject(candContainer) ? candContainer : {};

    for (const pathKey of Object.keys(basePaths)) {
      const basePathObj = basePaths[pathKey] || {};
      const candPathObj = candPaths[pathKey];
      for (const method of Object.keys(basePathObj)) {
        if (!HTTP_METHODS.has(method.toLowerCase())) continue;
        const epLabel = formatEndpointLabel(method, `${prefixLabel}${pathKey}`);
        ensureEndpoint(epLabel, method, `${prefixLabel}${pathKey}`);
        const baseOp = basePathObj[method];
        const candOp = candPathObj?.[method];
        if (!candOp) {
          pushChange(changes, {
            severity: "BREAKING",
            category: "REMOVED_ENDPOINT",
            endpoint: epLabel,
            jsonPath: `$.${prefixLabel ? "webhooks" : "paths"}['${pathKey}'].${method}`,
            before: epLabel,
            after: null,
            message: `Endpoint ${epLabel} was removed in candidate spec`,
            impact: "All consumers calling this endpoint/method will immediately receive 404/405.",
            remediation: `Restore ${epLabel} or serve a deprecated redirect/shim before removing.`,
          });
          continue;
        }

        // Compare parameters (headers, query, path)
        const baseParams = collectParameters(basePathObj, baseOp, baseDoc);
        const candParams = collectParameters(candPathObj, candOp, candDoc);

        for (const [pkey, bp] of baseParams.entries()) {
          const cp = candParams.get(pkey);
          const pPath = `$.${prefixLabel ? "webhooks" : "paths"}['${pathKey}'].${method}.parameters.${bp.in}.${bp.name}`;
          if (!cp) {
            const isSig = bp.in === "header" && isSignatureHeader(bp.name);
            const isReq = bp.required === true || bp.in === "path";
            pushChange(changes, {
              severity: isSig || isReq ? "BREAKING" : "HIGH_RISK",
              category: isSig
                ? "WEBHOOK_SIGNATURE_CHANGED"
                : isReq
                  ? "REMOVED_REQUIRED_FIELD"
                  : "REMOVED_OPTIONAL_FIELD",
              endpoint: epLabel,
              jsonPath: pPath,
              before: bp.name,
              after: null,
              message: isSig
                ? `Signature header "${bp.name}" removed from ${epLabel}`
                : `${isReq ? "Required" : "Optional"} ${bp.in} parameter "${bp.name}" removed from ${epLabel}`,
              impact: isSig
                ? "Webhook signature verification or header auth will fail."
                : "Callers passing this parameter may see altered filtering or errors.",
              remediation: isSig
                ? `Support dual-header verification for "${bp.name}" during transition.`
                : `Keep accepting "${bp.name}" until all callers migrate.`,
            });
            continue;
          }
          if (bp.required !== true && cp.required === true) {
            pushChange(changes, {
              severity: "HIGH_RISK",
              category: "NEW_REQUIRED_REQUEST_FIELD",
              endpoint: epLabel,
              jsonPath: pPath,
              before: "optional",
              after: "required",
              message: `Parameter "${bp.name}" promoted to required in ${epLabel}`,
              impact: "Existing callers omitting this parameter will fail with 400 Bad Request.",
              remediation: `Supply a server default for "${bp.name}" for legacy callers.`,
            });
          }
          if (bp.schema && cp.schema) {
            diffSchemas(
              bp.schema,
              cp.schema,
              { baseDoc, candDoc, endpoint: epLabel, jsonPath: pPath, direction: "request" },
              changes
            );
          }
        }

        for (const [pkey, cp] of candParams.entries()) {
          if (baseParams.has(pkey)) continue;
          const pPath = `$.${prefixLabel ? "webhooks" : "paths"}['${pathKey}'].${method}.parameters.${cp.in}.${cp.name}`;
          const isSig = cp.in === "header" && isSignatureHeader(cp.name);
          if (isSig && cp.required === true) {
            pushChange(changes, {
              severity: "BREAKING",
              category: "WEBHOOK_SIGNATURE_CHANGED",
              endpoint: epLabel,
              jsonPath: pPath,
              before: null,
              after: cp.name,
              message: `New required signature header "${cp.name}" introduced on ${epLabel}`,
              impact: "Consumers or senders not computing the new signature header will be rejected.",
              remediation: `Accept legacy signature headers alongside "${cp.name}" during rollout.`,
            });
          } else if (cp.required === true) {
            pushChange(changes, {
              severity: "HIGH_RISK",
              category: "NEW_REQUIRED_REQUEST_FIELD",
              endpoint: epLabel,
              jsonPath: pPath,
              before: null,
              after: cp.name,
              message: `New required ${cp.in} parameter "${cp.name}" added to ${epLabel}`,
              impact: "Existing callers will fail validation unless they update immediately.",
              remediation: `Make "${cp.name}" optional or default it server-side.`,
            });
          } else {
            pushChange(changes, {
              severity: "COMPATIBLE",
              category: "NEW_OPTIONAL_FIELD",
              endpoint: epLabel,
              jsonPath: pPath,
              before: null,
              after: cp.name,
              message: `New optional ${cp.in} parameter "${cp.name}" added to ${epLabel}`,
              impact: "Backwards-compatible addition.",
              remediation: "No breaking impact.",
            });
          }
        }

        // Compare requestBody
        const containerKey = prefixLabel ? "webhooks" : "paths";
        const baseReqBody = resolveSchema(baseOp.requestBody, baseDoc);
        const candReqBody = resolveSchema(candOp.requestBody, candDoc);
        const baseReqSchema = getJsonMediaSchema(baseReqBody?.content);
        const candReqSchema = getJsonMediaSchema(candReqBody?.content);
        if (!baseReqBody?.required && candReqBody?.required) {
          pushChange(changes, {
            severity: "HIGH_RISK",
            category: "NEW_REQUIRED_REQUEST_FIELD",
            endpoint: epLabel,
            jsonPath: `$.${containerKey}['${pathKey}'].${method}.requestBody.required`,
            before: false,
            after: true,
            message: `Request body became mandatory on ${epLabel}`,
            impact: "Callers sending empty bodies will now be rejected.",
            remediation: "Accept empty/default request body or version endpoint.",
          });
        }
        if (baseReqSchema && candReqSchema) {
          diffSchemas(
            baseReqSchema,
            candReqSchema,
            {
              baseDoc,
              candDoc,
              endpoint: epLabel,
              jsonPath: `$.${containerKey}['${pathKey}'].${method}.requestBody`,
              direction: "request",
            },
            changes
          );
        }

        // Compare responses & status codes
        const baseResps = isPlainObject(baseOp.responses) ? baseOp.responses : {};
        const candResps = isPlainObject(candOp.responses) ? candOp.responses : {};
        const baseCodes = Object.keys(baseResps);
        const candCodes = Object.keys(candResps);
        const base2xx = baseCodes.filter((c) => /^2\d\d$/.test(c));
        const cand2xx = candCodes.filter((c) => /^2\d\d$/.test(c));

        const unmatchedBase2xx = base2xx.filter((c) => !candResps[c]);
        const newCand2xx = cand2xx.filter((c) => !baseResps[c]);

        for (let i = 0; i < unmatchedBase2xx.length; i++) {
          const oldCode = unmatchedBase2xx[i];
          const newCode = newCand2xx[i] || null;
          pushChange(changes, {
            severity: "HIGH_RISK",
            category: "STATUS_CODE_CHANGED",
            endpoint: epLabel,
            jsonPath: `$.${containerKey}['${pathKey}'].${method}.responses.${oldCode}`,
            before: oldCode,
            after: newCode,
            message: newCode
              ? `Success HTTP status code changed (${oldCode} -> ${newCode}) on ${epLabel}`
              : `HTTP status code ${oldCode} removed from ${epLabel}`,
            impact: "Clients asserting exact HTTP status code checks (e.g. res.status === 200) may fail.",
            remediation: newCode
              ? `Update client status assertions to accept ${newCode} or preserve ${oldCode}.`
              : `Verify error/success status handling in consumers.`,
          });
          if (newCode) {
            const bs = getJsonMediaSchema(resolveSchema(baseResps[oldCode], baseDoc)?.content);
            const cs = getJsonMediaSchema(resolveSchema(candResps[newCode], candDoc)?.content);
            if (bs && cs) {
              diffSchemas(
                bs,
                cs,
                {
                  baseDoc,
                  candDoc,
                  endpoint: epLabel,
                  jsonPath: `$.${containerKey}['${pathKey}'].${method}.responses.${newCode}`,
                  direction: "response",
                },
                changes
              );
            }
          }
        }

        for (const code of baseCodes) {
          if (!candResps[code]) {
            if (!/^2\d\d$/.test(code)) {
              pushChange(changes, {
                severity: "HIGH_RISK",
                category: "STATUS_CODE_CHANGED",
                endpoint: epLabel,
                jsonPath: `$.${containerKey}['${pathKey}'].${method}.responses.${code}`,
                before: code,
                after: null,
                message: `Response status code ${code} removed from ${epLabel}`,
                impact: "Consumers matching specific status codes may fall into unexpected error paths.",
                remediation: "Ensure error handling covers updated status codes.",
              });
            }
            continue;
          }
          const bResp = resolveSchema(baseResps[code], baseDoc);
          const cResp = resolveSchema(candResps[code], candDoc);
          const bs = getJsonMediaSchema(bResp?.content);
          const cs = getJsonMediaSchema(cResp?.content);
          if (bs && cs) {
            diffSchemas(
              bs,
              cs,
              {
                baseDoc,
                candDoc,
                endpoint: epLabel,
                jsonPath: `$.${containerKey}['${pathKey}'].${method}.responses.${code}`,
                direction: "response",
              },
              changes
            );
          } else if (bs && !cs) {
            pushChange(changes, {
              severity: "BREAKING",
              category: "REMOVED_REQUIRED_FIELD",
              endpoint: epLabel,
              jsonPath: `$.${containerKey}['${pathKey}'].${method}.responses.${code}.content`,
              before: "application/json",
              after: null,
              message: `JSON response body schema removed for ${code} on ${epLabel}`,
              impact: "Clients expecting a structured JSON payload will fail parsing an empty response.",
              remediation: "Preserve the JSON response body schema.",
            });
          }
        }
      }
    }

    for (const pathKey of Object.keys(candPaths)) {
      const candPathObj = candPaths[pathKey] || {};
      const basePathObj = basePaths[pathKey];
      for (const method of Object.keys(candPathObj)) {
        if (!HTTP_METHODS.has(method.toLowerCase())) continue;
        if (basePathObj?.[method]) continue;
        const epLabel = formatEndpointLabel(method, `${prefixLabel}${pathKey}`);
        ensureEndpoint(epLabel, method, `${prefixLabel}${pathKey}`);
        pushChange(changes, {
          severity: "COMPATIBLE",
          category: "NEW_ENDPOINT",
          endpoint: epLabel,
          jsonPath: `$.${prefixLabel ? "webhooks" : "paths"}['${pathKey}'].${method}`,
          before: null,
          after: epLabel,
          message: `New endpoint ${epLabel} added`,
          impact: "Additive endpoint; existing integrations are unaffected.",
          remediation: "Document new endpoint and verify auth middleware covers it.",
        });
      }
    }
  };

  inspectOperationContainers(baseDoc.paths, candDoc.paths, "");
  inspectOperationContainers(baseDoc.webhooks, candDoc.webhooks, "webhook:");

  // Standalone components.schemas fallback when no paths/webhooks exist
  if (!endpointsMap.size && (baseDoc.components?.schemas || candDoc.components?.schemas)) {
    const bs = baseDoc.components?.schemas || {};
    const cs = candDoc.components?.schemas || {};
    for (const name of Object.keys(bs)) {
      const ep = `schema:${name}`;
      ensureEndpoint(ep, "SCHEMA", name);
      if (!cs[name]) {
        pushChange(changes, {
          severity: "BREAKING",
          category: "REMOVED_ENDPOINT",
          endpoint: ep,
          jsonPath: `$.components.schemas.${name}`,
          before: name,
          after: null,
          message: `Component schema "${name}" removed`,
          impact: "References or generated SDK types for this schema will fail.",
          remediation: `Retain "${name}" or export a type alias.`,
        });
      } else {
        diffSchemas(
          bs[name],
          cs[name],
          { baseDoc, candDoc, endpoint: ep, jsonPath: `$.components.schemas.${name}`, direction: "response" },
          changes
        );
      }
    }
    for (const name of Object.keys(cs)) {
      if (bs[name]) continue;
      const ep = `schema:${name}`;
      ensureEndpoint(ep, "SCHEMA", name);
      pushChange(changes, {
        severity: "COMPATIBLE",
        category: "NEW_ENDPOINT",
        endpoint: ep,
        jsonPath: `$.components.schemas.${name}`,
        before: null,
        after: name,
        message: `Component schema "${name}" added`,
        impact: "Additive schema definition.",
        remediation: "None required.",
      });
    }
  }

  return { changes, endpointsMap };
}

function payloadTypeOf(value) {
  if (value === null) return "null";
  if (Array.isArray(value)) return "array";
  return typeof value;
}

function mergeArraySampleShape(arr) {
  if (!Array.isArray(arr) || !arr.length) return null;
  if (arr.every((item) => isPlainObject(item))) {
    const merged = {};
    for (const item of arr) {
      for (const [k, v] of Object.entries(item)) {
        if (!Object.hasOwn(merged, k) || merged[k] === null) {
          merged[k] = v;
        }
      }
    }
    return merged;
  }
  return arr[0];
}

function diffPayloads(basePayload, candPayload) {
  const changes = [];
  const endpointsMap = new Map();

  let eventLabel = "payload:root";
  if (isPlainObject(basePayload)) {
    for (const k of EVENT_TYPE_KEYS) {
      if (typeof basePayload[k] === "string" && basePayload[k].trim()) {
        eventLabel = `webhook:${basePayload[k]}`;
        break;
      }
    }
  }
  endpointsMap.set(eventLabel, {
    id: eventLabel,
    method: eventLabel.startsWith("webhook:") ? "WEBHOOK" : "PAYLOAD",
    path: eventLabel.replace(/^(?:webhook|payload):/, ""),
    changesCount: 0,
    breakingCount: 0,
    highRiskCount: 0,
    compatibleCount: 0,
  });

  function walk(bVal, cVal, jsonPath, keyName, depth = 0) {
    if (depth > 32) return;
    const bt = payloadTypeOf(bVal);
    const ct = payloadTypeOf(cVal);

    // Webhook event name rename at top level
    if (jsonPath.split(".").length === 2 && EVENT_TYPE_KEYS.has(keyName) && bt === "string" && ct === "string" && bVal !== cVal) {
      pushChange(changes, {
        severity: "BREAKING",
        category: "WEBHOOK_EVENT_RENAMED",
        endpoint: eventLabel,
        jsonPath,
        before: bVal,
        after: cVal,
        message: `Webhook event type "${keyName}" changed from "${bVal}" to "${cVal}"`,
        impact: "Event routers matching the baseline event name will drop or misroute incoming webhooks.",
        remediation: `Emit "${bVal}" as a compatibility alias or subscribe consumers to "${cVal}" before cutover.`,
      });
      return;
    }

    // Nullability shift
    if (bt === "null" && ct !== "null") {
      pushChange(changes, {
        severity: "COMPATIBLE",
        category: "NULLABLE_POPULATED",
        endpoint: eventLabel,
        jsonPath,
        before: "null",
        after: ct,
        message: `Previously null field became "${ct}" at ${jsonPath}`,
        impact: "Field now carries concrete typed data.",
        remediation: "Verify consumers parse the non-null value type.",
      });
      return;
    }
    if (bt !== "null" && ct === "null") {
      pushChange(changes, {
        severity: "BREAKING",
        category: "NULLABLE_NARROWED",
        endpoint: eventLabel,
        jsonPath,
        before: bt,
        after: "null",
        message: `Non-null "${bt}" field became null at ${jsonPath}`,
        impact: "Consumers dereferencing this field without null checks will crash.",
        remediation: `Keep "${jsonPath}" non-null or update consumer schema to allow nullable.`,
      });
      return;
    }

    if (bt !== ct) {
      pushChange(changes, {
        severity: "BREAKING",
        category: "TYPE_CHANGE",
        endpoint: eventLabel,
        jsonPath,
        before: bt,
        after: ct,
        message: `Type changed from "${bt}" to "${ct}" at ${jsonPath}`,
        impact: "Parsers expecting the baseline type will fail or silently misread values.",
        remediation: `Restore "${bt}" at ${jsonPath} or publish a versioned payload field.`,
      });
      return;
    }

    if (bt === "object") {
      const inHeaders = /(?:^|\.)headers$/i.test(jsonPath);
      const bKeys = Object.keys(bVal);
      const cKeys = Object.keys(cVal);

      // Detect signature header rename/removal
      if (inHeaders) {
        const bSig = bKeys.filter(isSignatureHeader);
        const cSig = cKeys.filter(isSignatureHeader);
        const removedSigs = bSig.filter((k) => !Object.hasOwn(cVal, k));
        const addedSigs = cSig.filter((k) => !Object.hasOwn(bVal, k));
        for (const sig of removedSigs) {
          pushChange(changes, {
            severity: "BREAKING",
            category: "WEBHOOK_SIGNATURE_CHANGED",
            endpoint: eventLabel,
            jsonPath: `${jsonPath}.${sig}`,
            before: sig,
            after: addedSigs[0] || null,
            message: addedSigs.length
              ? `Webhook signature header renamed ("${sig}" -> "${addedSigs[0]}")`
              : `Webhook signature header "${sig}" removed`,
            impact: "HMAC signature verification middleware will reject every incoming webhook as unauthenticated.",
            remediation: `Dual-sign or verify both "${sig}" and "${addedSigs[0] || "new header"}" during migration.`,
          });
        }
      }

      for (const k of bKeys) {
        const childPath = `${jsonPath}.${k}`;
        if (!Object.hasOwn(cVal, k)) {
          if (inHeaders && isSignatureHeader(k)) continue; // already reported above
          const wasOptional = bVal[k] === null;
          const isSigKey = isSignatureHeader(k) || k === "signature_header" || k === "signatureHeader";
          pushChange(changes, {
            severity: isSigKey || !wasOptional ? "BREAKING" : "HIGH_RISK",
            category: isSigKey
              ? "WEBHOOK_SIGNATURE_CHANGED"
              : wasOptional
                ? "REMOVED_OPTIONAL_FIELD"
                : "REMOVED_REQUIRED_FIELD",
            endpoint: eventLabel,
            jsonPath: childPath,
            before: payloadTypeOf(bVal[k]),
            after: null,
            message: isSigKey
              ? `Webhook signature field "${k}" removed at ${childPath}`
              : wasOptional
                ? `Optional/null field "${k}" removed at ${childPath}`
                : `Required payload field "${k}" removed at ${childPath}`,
            impact: wasOptional
              ? "Field was nullable in baseline and is now omitted."
              : "Consumers reading this field will receive undefined and fail contract checks.",
            remediation: `Preserve "${k}" in candidate payload or add a consumer fallback.`,
          });
          continue;
        }
        walk(bVal[k], cVal[k], childPath, k, depth + 1);
      }

      for (const k of cKeys) {
        if (Object.hasOwn(bVal, k)) continue;
        if (inHeaders && isSignatureHeader(k) && bKeys.some((bk) => isSignatureHeader(bk) && !Object.hasOwn(cVal, bk))) {
          continue; // paired with rename above
        }
        pushChange(changes, {
          severity: "COMPATIBLE",
          category: "NEW_OPTIONAL_FIELD",
          endpoint: eventLabel,
          jsonPath: `${jsonPath}.${k}`,
          before: null,
          after: payloadTypeOf(cVal[k]),
          message: `New field "${k}" added at ${jsonPath}.${k}`,
          impact: "Additive payload field; backwards-compatible unless strict additionalProperties: false is enforced.",
          remediation: "Ensure consumers tolerate additional unknown fields.",
        });
      }
      return;
    }

    if (bt === "array") {
      const bItem = mergeArraySampleShape(bVal);
      const cItem = mergeArraySampleShape(cVal);
      if (bItem !== null && cItem !== null) {
        walk(bItem, cItem, `${jsonPath}[*]`, keyName, depth + 1);
      }
    }
  }

  walk(basePayload, candPayload, "$", "");
  return { changes, endpointsMap };
}

function computeRiskSummary(changes, endpointsMap) {
  let breakingCount = 0;
  let highRiskCount = 0;
  let compatibleCount = 0;

  for (const ch of changes) {
    if (ch.severity === "BREAKING") breakingCount++;
    else if (ch.severity === "HIGH_RISK") highRiskCount++;
    else compatibleCount++;

    const ep = endpointsMap.get(ch.endpoint);
    if (ep) {
      ep.changesCount++;
      if (ch.severity === "BREAKING") ep.breakingCount++;
      else if (ch.severity === "HIGH_RISK") ep.highRiskCount++;
      else ep.compatibleCount++;
    }
  }

  let riskScore = 0;
  if (breakingCount > 0) {
    riskScore = Math.min(100, 35 + breakingCount * 25 + highRiskCount * 10);
  } else if (highRiskCount > 0) {
    riskScore = Math.min(59, 15 + highRiskCount * 15);
  } else if (compatibleCount > 0) {
    riskScore = Math.min(20, compatibleCount * 2);
  }

  const riskGrade =
    riskScore >= 60 ? "BLOCK_RELEASE" : riskScore >= 25 ? "CAUTION" : "SAFE";

  const endpoints = [...endpointsMap.values()].map((ep) => ({
    ...ep,
    driftGrade:
      ep.breakingCount > 0
        ? "BREAKING"
        : ep.highRiskCount > 0
          ? "HIGH_RISK"
          : ep.compatibleCount > 0
            ? "COMPATIBLE"
            : "UNCHANGED",
  }));

  return {
    summary: {
      totalChanges: changes.length,
      breakingCount,
      highRiskCount,
      compatibleCount,
      riskScore,
      riskGrade,
      endpointCount: endpoints.length,
    },
    endpoints,
  };
}

function buildMigrationChecklist(changes) {
  const priorityOrder = { BREAKING: 0, HIGH_RISK: 1, COMPATIBLE: 2 };
  const sorted = [...changes].sort(
    (a, b) => (priorityOrder[a.severity] ?? 9) - (priorityOrder[b.severity] ?? 9)
  );
  return sorted
    .filter((ch) => ch.severity !== "COMPATIBLE")
    .map((ch, idx) => ({
      id: `step-${idx + 1}`,
      priority: ch.severity === "BREAKING" ? "P0" : "P1",
      severity: ch.severity,
      title: ch.message,
      endpoint: ch.endpoint,
      jsonPath: ch.jsonPath,
      action: ch.remediation,
      verification: `Assert contract invariant at ${ch.jsonPath} in regression test suite.`,
    }));
}

function buildJsonPatches(changes) {
  const patches = [];
  for (const ch of changes) {
    const pointer = jsonPathToPointer(ch.jsonPath);
    if (ch.category === "REMOVED_REQUIRED_FIELD" || ch.category === "REMOVED_OPTIONAL_FIELD") {
      patches.push({
        op: "add",
        path: pointer,
        value: `<restore_${ch.before || "value"}>`,
        reason: ch.message,
      });
    } else if (ch.category === "TYPE_CHANGE") {
      patches.push({
        op: "replace",
        path: pointer,
        value: `<coerce_to_${ch.before}>`,
        reason: ch.message,
      });
    } else if (ch.category === "NULLABLE_NARROWED") {
      patches.push({
        op: "replace",
        path: pointer,
        value: true,
        reason: ch.message,
      });
    } else if (ch.category === "WEBHOOK_EVENT_RENAMED") {
      patches.push({
        op: "replace",
        path: pointer,
        value: ch.before,
        reason: ch.message,
      });
    } else if (ch.category === "WEBHOOK_SIGNATURE_CHANGED") {
      patches.push({
        op: "add",
        path: pointer,
        value: "<hmac-sha256-signature>",
        reason: ch.message,
      });
    }
  }
  return patches;
}

function jsonPathToPointer(jsonPath) {
  const raw = String(jsonPath || "$").replace(/^\$\.?/, "");
  if (!raw) return "/";
  const segments = [];
  const tokenRe = /\['([^']+)'\]|\[\*\]|([^.[]+)/g;
  for (const m of raw.matchAll(tokenRe)) {
    if (m[1] !== undefined) {
      segments.push(m[1].replace(/~/g, "~0").replace(/\//g, "~1"));
    } else if (m[0] === "[*]") {
      segments.push("0");
    } else if (m[2] !== undefined) {
      segments.push(m[2].replace(/~/g, "~0").replace(/\//g, "~1"));
    }
  }
  return "/" + segments.join("/");
}

function sanitizeCommentText(val) {
  return String(val ?? "").replace(/[\r\n]+/g, " ");
}

/**
 * Generate ready-to-paste Vitest/Jest contract regression tests for detected drift.
 *
 * @param {{ format: string, summary: object, changes: Array<object> }} report
 * @returns {string}
 */
export function generateRegressionTests(report) {
  const critical = report.changes.filter((c) => c.severity !== "COMPATIBLE");
  const lines = [
    `// Generated by SpecDrift Desk (${sanitizeCommentText(report.format)} | Risk: ${report.summary.riskScore}/100 ${sanitizeCommentText(report.summary.riskGrade)})`,
    `import { describe, it, expect } from "vitest";`,
    ``,
    `describe("Contract drift regression invariants", () => {`,
  ];

  if (!critical.length) {
    lines.push(
      `  it("confirms candidate contract introduces zero breaking or high-risk changes", () => {`,
      `    const report = { riskGrade: ${JSON.stringify(report.summary.riskGrade)}, breakingCount: ${report.summary.breakingCount} };`,
      `    expect(report.breakingCount).toBe(0);`,
      `    expect(report.riskGrade).toBe("SAFE");`,
      `  });`
    );
  } else {
    critical.slice(0, 12).forEach((ch, idx) => {
      const cleanMessage = sanitizeCommentText(ch.message);
      const testTitle = JSON.stringify(`blocks [${ch.severity}] #${idx + 1}: ${cleanMessage}`);
      lines.push(`  it(${testTitle}, () => {`);
      lines.push(`    // Target: ${sanitizeCommentText(ch.endpoint)} -> ${sanitizeCommentText(ch.jsonPath)}`);
      if (ch.category === "TYPE_CHANGE") {
        lines.push(`    const expectedType = ${JSON.stringify(ch.before)};`);
        lines.push(`    const observedType = ${JSON.stringify(ch.after)};`);
        lines.push(`    expect(observedType).toBe(expectedType);`);
      } else if (ch.category === "REMOVED_REQUIRED_FIELD" || ch.category === "WEBHOOK_SIGNATURE_CHANGED") {
        lines.push(`    const candidateHasField = false; // Missing at ${sanitizeCommentText(ch.jsonPath)}`);
        lines.push(`    expect(candidateHasField).toBe(true);`);
      } else if (ch.category === "ENUM_REMOVED") {
        lines.push(`    const removedValues = ${JSON.stringify(ch.before)};`);
        lines.push(`    const candidateEnum = ${JSON.stringify(ch.after)};`);
        lines.push(`    for (const val of removedValues) expect(candidateEnum).toContain(val);`);
      } else if (ch.category === "NULLABLE_NARROWED") {
        lines.push(`    const candidateNullable = false;`);
        lines.push(`    expect(candidateNullable).toBe(true);`);
      } else if (ch.category === "WEBHOOK_EVENT_RENAMED") {
        lines.push(`    const expectedEvent = ${JSON.stringify(ch.before)};`);
        lines.push(`    const observedEvent = ${JSON.stringify(ch.after)};`);
        lines.push(`    expect(observedEvent).toBe(expectedEvent);`);
      } else {
        lines.push(`    const beforeConstraint = ${JSON.stringify(ch.before)};`);
        lines.push(`    const afterConstraint = ${JSON.stringify(ch.after)};`);
        lines.push(`    expect(afterConstraint).toEqual(beforeConstraint);`);
      }
      lines.push(`  });`);
      lines.push(``);
    });
  }

  lines.push(`});`);
  return lines.join("\n");
}

/**
 * Compare baseline and candidate contracts (OpenAPI 3.x, JSON Schema, or JSON/Webhook payloads).
 *
 * @param {unknown} baselineInput
 * @param {unknown} candidateInput
 * @param {object} [options]
 */
export function compareContracts(baselineInput, candidateInput, options = {}) {
  const baseDoc = parseContractInput(baselineInput);
  const candDoc = parseContractInput(candidateInput);
  const format =
    options.format && options.format !== "auto"
      ? options.format
      : detectContractFormat(baseDoc, candDoc);

  let rawResult;
  if (format === "openapi") {
    rawResult = diffOpenApi(baseDoc, candDoc);
  } else if (format === "json-schema") {
    const changes = [];
    const endpointsMap = new Map([
      [
        "schema:root",
        {
          id: "schema:root",
          method: "SCHEMA",
          path: "root",
          changesCount: 0,
          breakingCount: 0,
          highRiskCount: 0,
          compatibleCount: 0,
        },
      ],
    ]);
    diffSchemas(
      baseDoc,
      candDoc,
      { baseDoc, candDoc, endpoint: "schema:root", jsonPath: "$", direction: options.direction || "response" },
      changes
    );
    rawResult = { changes, endpointsMap };
  } else {
    rawResult = diffPayloads(baseDoc, candDoc);
  }

  const { summary, endpoints } = computeRiskSummary(rawResult.changes, rawResult.endpointsMap);
  const migrationChecklist = buildMigrationChecklist(rawResult.changes);
  const jsonPatches = buildJsonPatches(rawResult.changes);
  const report = {
    format,
    summary,
    endpoints,
    changes: rawResult.changes,
    migrationChecklist,
    jsonPatches,
    regressionTests: "",
  };
  report.regressionTests = generateRegressionTests(report);
  return report;
}
