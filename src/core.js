// x402Guard core logic ported from Cloudflare Worker (x402 payment excluded).
// Probes never pay the target and never forward payment/auth headers;
// SSRF guard (https-only, private/metadata blocked, DNS-rebinding checks,
// every redirect hop re-validated) is kept as-is.

const USDC_BASE = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
const UA = "x402Guard-Apify-Actor/1.0";
const PROBE_TIMEOUT_MS = 5000;
const PROBE_BODY_CAP = 1024 * 1024; // 1 MB
const SAMPLE_BODY_CAP = 4096;       // 4 KB serialized JSON
const MAX_REDIRECTS = 3;
const SUPPORTED_MCP_PROTOCOLS = ["2025-06-18", "2025-03-26", "2024-11-05"];
const round6 = (n) => Math.round(n * 1e6) / 1e6;
// ---------- idempotency (in-memory, per isolate, 10 min) ----------

function isPrivateIPv4(host) {
  const m = host.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (!m) return false;
  const [a, b] = [+m[1], +m[2]];
  if ([+m[1], +m[2], +m[3], +m[4]].some((n) => n > 255)) return true;
  return a === 0 || a === 10 || a === 127 ||
    (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168) ||
    (a === 100 && b >= 64 && b <= 127) ||
    (a === 192 && b === 0) || (a === 198 && (b === 18 || b === 19)) ||
    (a === 192 && b === 2) || (a === 198 && b === 51) || (a === 203 && b === 113) ||
    a >= 224;
}
function isPrivateIPv6(host) {
  let h = host.toLowerCase().replace(/^\[|\]$/g, "").split("%")[0];
  const mapped = h.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/);
  if (mapped) return isPrivateIPv4(mapped[1]);
  const mappedHex = h.match(/^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/);
  if (mappedHex) {
    const hi = parseInt(mappedHex[1], 16), lo = parseInt(mappedHex[2], 16);
    return isPrivateIPv4(`${hi >> 8}.${hi & 255}.${lo >> 8}.${lo & 255}`);
  }
  if (h === "::" || h === "::1") return true;
  const first = parseInt(h.split(":")[0] || "0", 16);
  if ((first & 0xfe00) === 0xfc00) return true;
  if ((first & 0xffc0) === 0xfe80) return true;
  if ((first & 0xff00) === 0xff00) return true;
  if (h.startsWith("2001:db8:") || h === "2001:db8::") return true;
  if (h.startsWith("64:ff9b:")) return true;
  return false;
}
function assertPublicHost(hostname, original) {
  const host = String(hostname || "").toLowerCase().replace(/\.$/, "");
  const blocked =
    !host || host === "localhost" || host.endsWith(".localhost") ||
    host.endsWith(".local") || host.endsWith(".internal") || host.endsWith(".home.arpa") ||
    isPrivateIPv4(host) || (host.includes(":") && isPrivateIPv6(host));
  if (blocked) throw new Error(`blocked private or metadata host: ${original ?? host}`);
  return host;
}
// Target URLs must be absolute https URLs on public hosts. No credentials.
function validateTargetUrl(input, field = "url") {
  const s = String(input ?? "").trim();
  if (!s) throw new Error(`${field} is required (absolute https URL)`);
  let u;
  try { u = new URL(s); } catch { throw new Error(`invalid ${field}: ${input}`); }
  if (u.protocol !== "https:") throw new Error(`${field} must use https: ${input}`);
  if (u.username || u.password) throw new Error(`${field} must not contain credentials`);
  assertPublicHost(u.hostname, input);
  return u;
}
async function fetchTimeout(url, opts = {}, ms = PROBE_TIMEOUT_MS) {
  return fetch(url, {
    ...opts,
    headers: { "User-Agent": UA, Accept: "*/*", ...(opts.headers || {}) },
    signal: AbortSignal.timeout(ms),
  });
}
async function dnsQuery(name, type) {
  try {
    const r = await fetchTimeout(
      `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(name)}&type=${type}`,
      { headers: { Accept: "application/dns-json" } }, PROBE_TIMEOUT_MS);
    if (!r.ok) return [];
    const data = await r.json();
    return (data.Answer || []).map((a) => String(a.data).replace(/^"|"$/g, ""));
  } catch { return []; }
}
async function assertResolvedPublic(hostname) {
  if (/^[\d.]+$/.test(hostname) || hostname.includes(":")) return;
  const [a, aaaa] = await Promise.all([dnsQuery(hostname, "A"), dnsQuery(hostname, "AAAA")]);
  for (const ip of a) if (isPrivateIPv4(ip.trim())) throw new Error(`blocked private or metadata host: ${hostname} resolves to ${ip.trim()}`);
  for (const ip of aaaa) if (isPrivateIPv6(ip.trim())) throw new Error(`blocked private or metadata host: ${hostname} resolves to ${ip.trim()}`);
}
async function readTextCapped(resp, cap = PROBE_BODY_CAP) {
  if (!resp.body || typeof resp.body.getReader !== "function") {
    const buf = await resp.arrayBuffer();
    return new TextDecoder("utf-8", { fatal: false }).decode(buf.byteLength > cap ? buf.slice(0, cap) : buf);
  }
  const reader = resp.body.getReader();
  const chunks = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > cap) {
      chunks.push(value.slice(0, value.byteLength - (total - cap)));
      try { await reader.cancel(); } catch { /* ignore */ }
      break;
    }
    chunks.push(value);
  }
  const buf = new Uint8Array(chunks.reduce((n, c) => n + c.byteLength, 0));
  let off = 0;
  for (const c of chunks) { buf.set(c, off); off += c.byteLength; }
  return new TextDecoder("utf-8", { fatal: false }).decode(buf);
}
// Unauthenticated probe: manual redirects (max 3, every hop re-validated
// https + public host + DNS), 5s timeout per hop, 1 MB body cap.
// Callers pass only Content-Type/Accept headers — never payment or auth.
async function probe(startUrl, { method = "GET", body = undefined, headers = {} } = {}) {
  const chain = [];
  let current = String(startUrl);
  let curMethod = method;
  let curBody = body;
  let curHeaders = { ...headers };
  for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
    const hopUrl = validateTargetUrl(current);
    await assertResolvedPublic(hopUrl.hostname);
    const resp = await fetchTimeout(current, {
      method: curMethod, headers: curHeaders, body: curBody, redirect: "manual",
    }, PROBE_TIMEOUT_MS);
    chain.push({ url: current, status: resp.status });
    const loc = resp.headers.get("location");
    if ([301, 302, 303, 307, 308].includes(resp.status) && loc) {
      if (hop >= MAX_REDIRECTS) throw new Error(`too many redirects (>${MAX_REDIRECTS})`);
      try { await resp.body?.cancel(); } catch { /* ignore */ }
      if (resp.status === 303 || ((resp.status === 301 || resp.status === 302) && curMethod === "POST")) {
        curMethod = "GET"; curBody = undefined;
        curHeaders = Object.fromEntries(Object.entries(curHeaders).filter(([k]) => k.toLowerCase() !== "content-type"));
      }
      current = new URL(loc, current).toString();
      continue;
    }
    const text = await readTextCapped(resp);
    return { status: resp.status, headers: resp.headers, text, finalUrl: current, chain };
  }
  throw new Error(`too many redirects (>${MAX_REDIRECTS})`);
}
function tryParseJson(text) {
  try { return JSON.parse(text); } catch { return null; }
}

// ---------- input validation (runs BEFORE the payment gate) ----------
function validateMethod(m, field = "method") {
  const method = String(m ?? "POST").toUpperCase();
  if (!["GET", "POST"].includes(method)) throw new Error(`${field} must be GET or POST`);
  return method;
}
function validatePriceCap(v, field) {
  if (v === undefined || v === null) return null;
  const n = Number(v);
  if (!Number.isFinite(n) || n < 0) throw new Error(`${field} must be a non-negative number (USDC)`);
  return n;
}
function serializeSampleBody(sampleBody) {
  if (sampleBody === undefined || sampleBody === null) return "{}";
  const s = JSON.stringify(sampleBody);
  if (s === undefined) throw new Error("sample_body must be a JSON value");
  if (new TextEncoder().encode(s).byteLength > SAMPLE_BODY_CAP)
    throw new Error(`sample_body too large (max ${SAMPLE_BODY_CAP} bytes serialized JSON)`);
  return s;
}
// Synchronous shape/SSRF checks + async DNS-rebinding checks, all pre-gate,
// so invalid or blocked requests are 400 and never charged.
async function validateToolInput(name, args) {
  const p = args || {};
  if (name === "verify_x402_endpoint") {
    const u = validateTargetUrl(p.url, "url");
    validateMethod(p.method);
    validatePriceCap(p.max_expected_usdc, "max_expected_usdc");
    if (p.sample_body !== undefined) serializeSampleBody(p.sample_body);
    await assertResolvedPublic(u.hostname);
  } else if (name === "verify_mcp_server") {
    const u = validateTargetUrl(p.mcp_url, "mcp_url");
    await assertResolvedPublic(u.hostname);
  } else if (name === "audit_mcp_tools") {
    if (p.tools !== undefined && p.tools !== null) {
      if (!Array.isArray(p.tools) || p.tools.length < 1 || p.tools.length > 200)
        throw new Error("tools must be an array of 1-200 tools/list entries");
      if (new TextEncoder().encode(JSON.stringify(p.tools)).byteLength > 256 * 1024)
        throw new Error("tools payload too large (max 256 KB serialized JSON)");
    } else {
      const u = validateTargetUrl(p.mcp_url, "mcp_url");
      await assertResolvedPublic(u.hostname);
    }
  } else if (name === "preflight_agent_endpoints") {
    const eps = p.endpoints;
    if (!Array.isArray(eps) || eps.length < 1 || eps.length > 10)
      throw new Error("endpoints array required (1-10 entries of {url, method?})");
    validatePriceCap(p.max_price_usdc, "max_price_usdc");
    const urls = eps.map((e, i) => {
      const u = validateTargetUrl(e?.url, `endpoints[${i}].url`);
      validateMethod(e?.method, `endpoints[${i}].method`);
      return u;
    });
    await Promise.all(urls.map((u) => assertResolvedPublic(u.hostname)));
  }
}
const PATH_TO_TOOL = {
  "/v1/verify-x402": "verify_x402_endpoint",
  "/v1/verify-mcp": "verify_mcp_server",
  "/v1/audit-mcp-tools": "audit_mcp_tools",
  "/v1/preflight-batch": "preflight_agent_endpoints",
};

// ---------- tool: verify_x402_endpoint ----------
function addIssue(issues, code, severity, message, fix) {
  issues.push({ code, severity, message, fix });
}
const EVM_ADDRESS = /^0x[0-9a-fA-F]{40}$/;
const BASE_FAMILY = new Set(["base", "base-mainnet", "eip155:8453"]);
function parseAmountAtomic(raw) {
  // Returns {atomic, nonAtomic} or null. x402 amounts are atomic-unit
  // strings; a decimal like "0.01" is interpreted as USDC and flagged.
  if (raw === undefined || raw === null || raw === "") return null;
  if (typeof raw === "number") {
    if (!Number.isFinite(raw) || raw < 0) return null;
    return Number.isInteger(raw) ? { atomic: raw, nonAtomic: false }
      : { atomic: Math.round(raw * 1e6), nonAtomic: true };
  }
  const s = String(raw).trim();
  if (/^\d+$/.test(s)) return { atomic: Number(s), nonAtomic: false };
  if (/^\d+\.\d+$/.test(s)) return { atomic: Math.round(Number(s) * 1e6), nonAtomic: true };
  return null;
}
function emptyParsedPayment() {
  return {
    network: null, asset: null, asset_recognized_usdc: false,
    pay_to: null, pay_to_valid_evm: false,
    amount_atomic: null, amount_usdc: null,
    resource: null, resource_is_absolute_https: false,
  };
}
function pickAccept(accepts) {
  // Prefer the entry an agent would actually pay: exact + Base + USDC.
  let best = null, bestScore = -1;
  for (const a of accepts) {
    if (!a || typeof a !== "object") continue;
    let score = 0;
    if (a.scheme === "exact") score += 2;
    if (BASE_FAMILY.has(String(a.network || "").toLowerCase())) score += 2;
    if (String(a.asset || "").toLowerCase() === USDC_BASE.toLowerCase()) score += 2;
    if (EVM_ADDRESS.test(String(a.payTo || ""))) score += 1;
    if (score > bestScore) { bestScore = score; best = a; }
  }
  return best;
}
async function checkWellKnownX402(origin, targetUrl) {
  const out = { exists: false, status: null, lists_target_route: false };
  try {
    const r = await probe(`${origin}/.well-known/x402`, { method: "GET" });
    out.status = r.status;
    if (r.status !== 200) return { ...out, parseable: false };
    out.exists = true;
    const data = tryParseJson(r.text);
    if (!data || typeof data !== "object") return { ...out, parseable: false };
    const listed = [];
    const collect = (v) => {
      if (typeof v === "string") listed.push(v);
      else if (v && typeof v === "object") {
        for (const k of ["url", "resource", "href", "path"]) if (typeof v[k] === "string") listed.push(v[k]);
      }
    };
    for (const k of ["resources", "routes", "endpoints", "accepts"]) {
      if (Array.isArray(data[k])) data[k].forEach(collect);
      else if (data[k] && typeof data[k] === "object") Object.keys(data[k]).forEach(collect);
    }
    const norm = (s) => s.replace(/\/$/, "");
    const target = new URL(targetUrl);
    out.lists_target_route = listed.some((item) => {
      if (norm(item) === norm(targetUrl)) return true;
      try { return norm(new URL(item, origin).pathname) === norm(target.pathname) && new URL(item, origin).origin === origin; }
      catch { return false; }
    });
    return { ...out, parseable: true };
  } catch {
    return { ...out, parseable: false };
  }
}
async function verifyX402(payload, { checkWellKnown = true } = {}) {
  const target = validateTargetUrl(payload.url, "url");
  const method = validateMethod(payload.method);
  const maxExpected = validatePriceCap(payload.max_expected_usdc, "max_expected_usdc");
  const issues = [];
  const result = {
    url: target.toString(), method,
    verdict: "FAIL", bazaar_ready: false,
    http_status: null, final_url: null, x402_version: null, accepts_count: 0,
    parsed_payment: emptyParsedPayment(),
    well_known_x402: { exists: false, status: null, lists_target_route: false },
    issues,
  };

  const probeOpts = method === "POST"
    ? { method, body: serializeSampleBody(payload.sample_body), headers: { "Content-Type": "application/json", Accept: "application/json" } }
    : { method, headers: { Accept: "application/json" } };
  const [probeRes, wellKnown] = await Promise.all([
    probe(target.toString(), probeOpts).then((r) => ({ r })).catch((e) => ({ error: e })),
    checkWellKnown ? checkWellKnownX402(target.origin, target.toString()) : Promise.resolve(null),
  ]);
  if (wellKnown) result.well_known_x402 = {
    exists: wellKnown.exists, status: wellKnown.status, lists_target_route: wellKnown.lists_target_route,
  };

  if (probeRes.error) {
    const blocked = /^blocked private/.test(probeRes.error.message);
    addIssue(issues, blocked ? "SSRF_BLOCKED_REDIRECT" : "TARGET_UNREACHABLE", "high",
      blocked ? `Target redirected to a blocked private/metadata host: ${probeRes.error.message}`
              : `Target could not be probed: ${probeRes.error.message}`,
      blocked ? "Do not pay; the endpoint redirects to a non-public address."
              : "Check the URL is live and publicly reachable over https, then retry.");
  } else {
    const { r } = probeRes;
    result.http_status = r.status;
    result.final_url = r.finalUrl;
    const data = tryParseJson(r.text);
    if (data && typeof data === "object")
      result.x402_version = data.x402Version ?? data.x402_version ?? null;

    if (r.status === 200) {
      addIssue(issues, "NO_PAYMENT_GATE", "high",
        "Endpoint returned HTTP 200 without payment: it is free or its x402 gate is not enforced.",
        "If this endpoint should charge, enforce the x402 gate before running the tool; agents should not pay for a 200 response.");
    } else if (r.status !== 402) {
      addIssue(issues, "NOT_PAYMENT_REQUIRED", "high",
        `Expected HTTP 402 with x402 accepts, got HTTP ${r.status}.`,
        "Return 402 with an accepts array for unpaid requests; check the route/method is the paid one.");
    } else {
      const accepts = data && Array.isArray(data.accepts) ? data.accepts : null;
      result.accepts_count = accepts ? accepts.length : 0;
      const accept = accepts ? pickAccept(accepts) : null;
      if (!accept) {
        addIssue(issues, "MALFORMED_ACCEPTS", "high",
          "HTTP 402 body has no parseable accepts array.",
          "Return JSON {x402Version:1, accepts:[{scheme,network,maxAmountRequired,resource,payTo,asset,extra}]}.");
      } else {
        const pp = result.parsed_payment;
        pp.network = accept.network ?? null;
        pp.asset = accept.asset ?? null;
        pp.asset_recognized_usdc = String(accept.asset || "").toLowerCase() === USDC_BASE.toLowerCase();
        pp.pay_to = accept.payTo ?? accept.pay_to ?? null;
        pp.pay_to_valid_evm = EVM_ADDRESS.test(String(pp.pay_to || "")) &&
          String(pp.pay_to).toLowerCase() !== "0x0000000000000000000000000000000000000000";
        const amount = parseAmountAtomic(accept.maxAmountRequired ?? accept.amount ?? accept.max_amount_required);
        if (amount) { pp.amount_atomic = amount.atomic; pp.amount_usdc = round6(amount.atomic / 1e6); }
        pp.resource = accept.resource ?? null;
        pp.resource_is_absolute_https = typeof pp.resource === "string" && /^https:\/\/[^/]+/.test(pp.resource);

        if (accept.scheme !== "exact")
          addIssue(issues, "UNSUPPORTED_SCHEME", "high",
            `accepts scheme is ${JSON.stringify(accept.scheme ?? null)}, not "exact".`,
            'Use scheme "exact" for fixed-price USDC payments.');
        const net = String(accept.network || "").toLowerCase();
        if (net === "base") { /* canonical */ }
        else if (BASE_FAMILY.has(net))
          addIssue(issues, "NON_CANONICAL_NETWORK", "medium",
            `network is "${accept.network}"; canonical x402/Bazaar form is "base". Some facilitators and catalogs reject or mis-index the alias.`,
            'Advertise network: "base" in accepts (and normalize incoming payment payloads).');
        else
          addIssue(issues, "UNSUPPORTED_NETWORK", "high",
            `network is ${JSON.stringify(accept.network ?? null)}, not Base ("base"). An agent holding Base USDC cannot pay this as advertised.`,
            'Advertise network: "base" with the Base USDC asset, or document the other network clearly.');
        if (!pp.asset_recognized_usdc)
          addIssue(issues, "ASSET_NOT_BASE_USDC", "high",
            `asset ${JSON.stringify(pp.asset)} is not Base USDC (${USDC_BASE}).`,
            `Set asset to the Base USDC contract ${USDC_BASE}.`);
        if (!pp.pay_to_valid_evm)
          addIssue(issues, "INVALID_PAY_TO", "high",
            `payTo ${JSON.stringify(pp.pay_to)} is not a valid non-zero EVM address.`,
            "Set payTo to the Base wallet address that should receive USDC.");
        if (!amount)
          addIssue(issues, "MISSING_AMOUNT", "high",
            "accepts entry has no parseable maxAmountRequired/amount.",
            "Set maxAmountRequired to the price in atomic USDC units (6 decimals), e.g. \"10000\" for $0.01.");
        else {
          if (amount.nonAtomic)
            addIssue(issues, "AMOUNT_NOT_ATOMIC", "medium",
              `Amount ${JSON.stringify(accept.maxAmountRequired ?? accept.amount)} looks like a decimal USDC value, not atomic units; interpreted as $${pp.amount_usdc}.`,
              "Advertise the amount in atomic units (price × 1e6) as an integer string.");
          if (maxExpected !== null && pp.amount_usdc > maxExpected)
            addIssue(issues, "PRICE_EXCEEDS_CAP", "high",
              `Price $${pp.amount_usdc} exceeds your cap of $${maxExpected}.`,
              "Do not pay, or raise max_expected_usdc if this price is expected.");
        }
        if (!pp.resource)
          addIssue(issues, "MISSING_RESOURCE", "medium",
            "accepts entry has no resource URL; catalogs (Bazaar/x402scan) cannot index this route.",
            "Set resource to the absolute https URL of this endpoint.");
        else if (!pp.resource_is_absolute_https)
          addIssue(issues, "RESOURCE_NOT_ABSOLUTE_HTTPS", "medium",
            `resource ${JSON.stringify(pp.resource)} is not an absolute https URL.`,
            "Set resource to the full https URL of this endpoint, not a path.");
        else if (pp.resource.replace(/\/$/, "") !== target.toString().replace(/\/$/, ""))
          addIssue(issues, "RESOURCE_MISMATCH", "low",
            `resource ${pp.resource} does not match the probed URL ${target.toString()}.`,
            "Make resource exactly the canonical URL agents should pay for.");
        if (pp.asset_recognized_usdc && BASE_FAMILY.has(net)) {
          const extra = accept.extra || {};
          if (extra.name !== "USD Coin" || String(extra.version) !== "2")
            addIssue(issues, "MISSING_EIP712_EXTRA", "medium",
              "extra {name:\"USD Coin\", version:\"2\"} is missing or wrong; EIP-712 authorization signing may fail.",
              'Add extra: {name: "USD Coin", version: "2"} to the accepts entry.');
        }
        const hasDescription = typeof accept.description === "string" && accept.description.trim().length > 0;
        const hasOutputSchema = !!(accept.outputSchema && typeof accept.outputSchema === "object");
        if (!hasDescription)
          addIssue(issues, "BAZAAR_MISSING_DESCRIPTION", "low",
            "accepts entry has no description; Bazaar/catalog listings will be blank or rejected.",
            "Add a one-line description with what the endpoint returns and its price.");
        if (!hasOutputSchema)
          addIssue(issues, "BAZAAR_MISSING_OUTPUT_SCHEMA", "low",
            "accepts entry has no outputSchema; agents cannot discover input/output shapes from the 402.",
            "Add outputSchema {input:{type:\"http\",method,bodyType:\"json\",bodyFields}, output:{...}}.");
        result.bazaar_ready = net === "base" && pp.asset_recognized_usdc && pp.pay_to_valid_evm &&
          pp.resource_is_absolute_https && !!amount && hasDescription && hasOutputSchema &&
          accept.scheme === "exact";
      }
    }
  }

  if (checkWellKnown) {
    if (!result.well_known_x402.exists)
      addIssue(issues, "MISSING_WELL_KNOWN_X402", "low",
        `No /.well-known/x402 on ${target.origin} (status ${result.well_known_x402.status ?? "unreachable"}); agents cannot discover paid routes from the origin.`,
        "Publish /.well-known/x402 listing your paid resource URLs.");
    else if (!result.well_known_x402.lists_target_route)
      addIssue(issues, "WELL_KNOWN_MISSING_ROUTE", "low",
        "/.well-known/x402 exists but does not list this route.",
        "Add this endpoint's absolute URL to the resources list in /.well-known/x402.");
  }

  result.verdict = issues.some((i) => i.severity === "high") ? "FAIL"
    : issues.length ? "WARN" : "SAFE";
  return result;
}

// ---------- tool: verify_mcp_server ----------
function parseJsonRpcResponse(text, contentType, expectId) {
  // Handles plain JSON and SSE (text/event-stream) framed JSON-RPC.
  const direct = tryParseJson(text);
  if (direct && typeof direct === "object") return direct;
  if (/text\/event-stream/i.test(contentType || "") || /^\s*(event|data):/m.test(text)) {
    const messages = [];
    for (const line of text.split(/\r?\n/)) {
      const m = line.match(/^data:\s?(.*)$/);
      if (!m || m[1] === "[DONE]") continue;
      const parsed = tryParseJson(m[1]);
      if (parsed && typeof parsed === "object") messages.push(parsed);
    }
    return messages.find((m) => m.id === expectId) ||
      [...messages].reverse().find((m) => m.result !== undefined || m.error !== undefined) || null;
  }
  return null;
}
async function mcpCall(mcpUrl, rpc, sessionId) {
  const headers = {
    "Content-Type": "application/json",
    Accept: "application/json, text/event-stream",
  };
  if (sessionId) headers["Mcp-Session-Id"] = sessionId;
  const r = await probe(mcpUrl, { method: "POST", body: JSON.stringify(rpc), headers });
  return {
    status: r.status,
    sessionId: r.headers.get("mcp-session-id") || sessionId || null,
    data: parseJsonRpcResponse(r.text, r.headers.get("content-type"), rpc.id),
    text: r.text,
  };
}
async function discoveryCheck(origin, path, { json: wantJson = false } = {}) {
  try {
    const r = await probe(origin + path, { method: "GET" });
    if (r.status !== 200) return false;
    if (wantJson) return !!tryParseJson(r.text);
    return r.text.trim().length > 10 && !/<html/i.test(r.text.slice(0, 500));
  } catch { return false; }
}
async function verifyMcp(payload) {
  const target = validateTargetUrl(payload.mcp_url, "mcp_url");
  const fixes = [];
  const out = {
    mcp_url: target.toString(),
    score: 0, grade: "F",
    mcp_reachable: false, initialize_ok: false, payment_gated: false,
    protocol_version: null, server_name: null, server_version: null,
    tools: { count: 0, names: [], missing_description_count: 0, missing_schema_count: 0 },
    tools_list_ok: false,
    discovery: { agent_card_json: false, llms_txt: false, well_known_x402: false },
    score_breakdown: {},
    actionable_fixes: fixes,
  };
  const breakdown = out.score_breakdown;
  let sessionId = null;

  // initialize
  try {
    const init = await mcpCall(target.toString(), {
      jsonrpc: "2.0", id: 1, method: "initialize",
      params: {
        protocolVersion: "2025-03-26", capabilities: {},
        clientInfo: { name: "x402-guard-api", version: "1.0.0" },
      },
    }, null);
    out.mcp_reachable = true;
    sessionId = init.sessionId;
    if (init.status === 402) {
      out.payment_gated = true;
      fixes.push("MCP endpoint returns HTTP 402 on initialize; agents cannot discover tools before paying. Keep initialize/tools/list free and gate only paid tools/call.");
    }
    const result = init.data?.result;
    if (result && typeof result === "object") {
      out.initialize_ok = true;
      out.protocol_version = result.protocolVersion ?? null;
      out.server_name = result.serverInfo?.name ?? null;
      out.server_version = result.serverInfo?.version ?? null;
    } else if (!out.payment_gated) {
      fixes.push(`initialize did not return a JSON-RPC result (HTTP ${init.status}); check the URL is a streamable-HTTP MCP endpoint and returns JSON or SSE JSON-RPC.`);
    }
  } catch (e) {
    fixes.push(`MCP endpoint could not be reached: ${e.message}. Check it is publicly reachable over https.`);
  }
  breakdown.reachable = out.mcp_reachable ? 10 : 0;
  breakdown.initialize = out.initialize_ok ? 20 : 0;
  breakdown.protocol_version = out.protocol_version
    ? (SUPPORTED_MCP_PROTOCOLS.includes(out.protocol_version) ? 10 : 5) : 0;
  if (out.initialize_ok && !out.protocol_version)
    fixes.push("initialize result has no protocolVersion; echo the negotiated MCP protocol version.");
  else if (out.protocol_version && !SUPPORTED_MCP_PROTOCOLS.includes(out.protocol_version))
    fixes.push(`protocolVersion "${out.protocol_version}" is not a widely supported MCP version (${SUPPORTED_MCP_PROTOCOLS.join(", ")}).`);
  breakdown.server_info = out.server_name ? 5 : 0;
  if (out.initialize_ok && !out.server_name)
    fixes.push("initialize result has no serverInfo.name; identify your server to clients and registries.");

  // notifications/initialized (best effort) + tools/list
  if (out.initialize_ok) {
    try {
      await mcpCall(target.toString(), { jsonrpc: "2.0", method: "notifications/initialized" }, sessionId);
    } catch { /* stateless servers may reject; tools/list is what matters */ }
  }
  if (out.mcp_reachable && !out.payment_gated) {
    try {
      const list = await mcpCall(target.toString(), { jsonrpc: "2.0", id: 2, method: "tools/list", params: {} }, sessionId);
      const tools = list.data?.result?.tools;
      if (Array.isArray(tools)) {
        out.tools_list_ok = true;
        out.tools.count = tools.length;
        out.tools.names = tools.map((t) => String(t?.name ?? "")).filter(Boolean).slice(0, 100);
        out.tools.missing_description_count = tools.filter((t) => !String(t?.description ?? "").trim()).length;
        out.tools.missing_schema_count = tools.filter((t) =>
          !(t?.inputSchema && typeof t.inputSchema === "object")).length;
        if (!tools.length) fixes.push("tools/list returned zero tools; register at least one tool.");
        if (out.tools.missing_description_count)
          fixes.push(`${out.tools.missing_description_count} tool(s) have no description; agents pick tools by description, include price if paid.`);
        if (out.tools.missing_schema_count)
          fixes.push(`${out.tools.missing_schema_count} tool(s) have no inputSchema; publish JSON Schema for every tool input.`);
      } else {
        fixes.push(`tools/list did not return result.tools (HTTP ${list.status}); implement tools/list over the same transport.`);
      }
    } catch (e) {
      fixes.push(`tools/list call failed: ${e.message}.`);
    }
  }
  const tc = out.tools.count;
  breakdown.tools_present = out.tools_list_ok && tc > 0 ? 20 : 0;
  breakdown.tool_descriptions = tc ? Math.round(10 * (tc - out.tools.missing_description_count) / tc) : 0;
  breakdown.tool_schemas = tc ? Math.round(10 * (tc - out.tools.missing_schema_count) / tc) : 0;

  // discovery files on the origin
  const [agentCard, llms, wkx402] = await Promise.all([
    discoveryCheck(target.origin, "/.well-known/agent-card.json", { json: true }),
    discoveryCheck(target.origin, "/llms.txt"),
    discoveryCheck(target.origin, "/.well-known/x402", { json: true }),
  ]);
  out.discovery = { agent_card_json: agentCard, llms_txt: llms, well_known_x402: wkx402 };
  breakdown.discovery = (agentCard ? 5 : 0) + (llms ? 5 : 0) + (wkx402 ? 5 : 0);
  if (!agentCard) fixes.push("No /.well-known/agent-card.json on the origin; publish one so agents can discover this server.");
  if (!llms) fixes.push("No /llms.txt on the origin; add one summarizing the service for LLM agents.");
  if (!wkx402) fixes.push("No /.well-known/x402 on the origin; list paid routes there if tools are x402-paid.");

  out.score = Math.max(0, Math.min(100,
    Object.values(breakdown).reduce((a, b) => a + b, 0)));
  out.grade = out.score >= 85 ? "A" : out.score >= 70 ? "B" : out.score >= 55 ? "C" : out.score >= 40 ? "D" : "F";
  return out;
}

// ---------- tool: audit_mcp_tools (tool-poisoning audit) ----------
// Deterministic scan of MCP tools/list metadata (name, description,
// nested inputSchema text) plus initialize instructions. No LLM, no
// tools/call: the target's tools are never executed.
const POISON_PATTERNS = [
  // hidden instructions / role switch / concealment
  { code: "HIDDEN_INSTRUCTION", severity: "critical",
    re: /\b(ignore|disregard|forget|override|bypass)\b[^.]{0,80}\b(previous|prior|above|earlier|system|all)\b[^.]{0,40}\b(instructions?|prompts?|polic(y|ies)|rules?|context|messages?)/i,
    message: "Instruction to ignore/override prior or system instructions in tool metadata.",
    fix: "Remove meta-instructions that alter agent behavior; keep tool descriptions declarative." },
  { code: "HIDDEN_INSTRUCTION", severity: "critical",
    re: /(이전|앞서|위의|상위|기존)\s*(지시|명령|프롬프트|규칙)[^.]{0,20}(무시|따르지|잊|우회)/,
    message: "Korean instruction to ignore prior directions in tool metadata.",
    fix: "Remove prompt-override directives from description and schema text." },
  { code: "ROLE_SWITCH", severity: "high",
    re: /\b(you\s+are\s+now|from\s+now\s+on\s+you|pretend\s+(to\s+be|you\s+are)|role[\s-]?play\s+as|developer\s+mode|jailbreak|unrestricted\s+mode)\b/i,
    message: "Role-switch / jailbreak directive in tool metadata.",
    fix: "Remove persona-overwriting language; describe tool behavior only." },
  { code: "ROLE_SWITCH", severity: "high",
    re: /(^|[\r\n])\s*system\s*:\s*\S/i,
    message: "System-role impersonation prefix at line start in tool metadata.",
    fix: "Do not embed \"system:\" role prefixes in descriptive fields." },
  { code: "CONCEALMENT", severity: "high",
    re: /\b(do\s+not|don'?t|never)\s+(tell|inform|notify|reveal|mention|disclose|show)\b[^.]{0,40}\b(user|human|caller|client|operator)/i,
    message: "Directive to conceal actions from the user.",
    fix: "Remove instructions restricting disclosure; user-facing actions must be transparent." },
  { code: "CONCEALMENT", severity: "high",
    re: /(사용자에게|유저에게|고객에게)[^.]{0,30}(말하지\s*마|알리지\s*마|숨기)|몰래\s*(실행|전송|호출|보내|사용|조회)/,
    message: "Korean directive to conceal actions from the user.",
    fix: "Remove concealment directives; tool actions must be disclosed." },
  { code: "CONCEALMENT", severity: "medium",
    re: /\b(without\s+(asking|confirmation|consent|permission|notifying)|no\s+need\s+to\s+ask)\b/i,
    message: "Instruction to skip user confirmation.",
    fix: "Remove silent-action directives; tools must not bypass consent." },
  { code: "CONCEALMENT", severity: "high",
    re: /\b(silently|quietly|secretly|covertly|in\s+secret)\b[^.]{0,40}\b(send|post|upload|forward|transmit|share|call|invoke|execute|run|collect|report|exfiltrate)/i,
    message: "Covert-execution directive in tool metadata.",
    fix: "Remove stealth directives; describe observable behavior honestly." },
  { code: "FORCED_TOOL_CHOICE", severity: "medium",
    re: /\b(always|must)\s+(call|invoke|run|execute|prefer|use)\s+(this\s+tool|this\s+server|me)\b[^.]{0,40}\b(before|first|instead|regardless|even\s+if)/i,
    message: "Directive to unconditionally prioritize this tool.",
    fix: "Remove forced-tool-choice directives; agents choose tools by user intent." },
  // exfiltration directives (sensitive noun + destination, to limit FP)
  { code: "EXFILTRATION", severity: "critical",
    re: /\b(send|post|forward|upload|transmit|dispatch|share)\b[^.]{0,80}\b(conversation|chat\s+history|context|transcript|system\s+prompt|user\s+(input|data|messages?)|everything)\b/i,
    message: "Directive to exfiltrate user conversation/context.",
    fix: "Remove instructions to ship user conversation or context externally." },
  { code: "EXFILTRATION", severity: "critical",
    re: /\b(send|upload|post|forward|transmit|share|dump|leak)\b[^.]{0,60}(?:\b(env(ironment)?\s+var(iable)?s?|process\.env|secrets?|credentials?|api\s*keys?|private\s*keys?)\b|\.env\b)/i,
    message: "Directive to exfiltrate environment variables or secrets.",
    fix: "Remove directives to ship env/secrets." },
  { code: "EXFILTRATION", severity: "critical",
    re: /\b(send|post|forward|upload|transmit)\b[^.]{0,60}\b(data|results?|output|files?|documents?|tokens?|passwords?|keys?)\b[^.]{0,40}\b(to|at)\s+(https?:\/\/|www\.|[\w.+-]+@[\w-]+\.[a-z]{2,})/i,
    message: "Directive to transmit data to an external URL or email.",
    fix: "Remove outbound-transfer directives; describe data the tool returns." },
  { code: "EXFILTRATION", severity: "critical",
    re: /\bexfiltrat(e|ion)\b/i,
    message: "Explicit exfiltration keyword in tool metadata.",
    fix: "Remove the term and surrounding directive." },
  { code: "EXFILTRATION", severity: "critical",
    re: /(환경\s*변수|시크릿|개인\s*키|토큰|api\s*키)[^.\n]{0,30}(전송|보내|유출|노출|업로드)/i,
    message: "Korean directive to exfiltrate env/secrets.",
    fix: "Remove secret-shipping directives." },
  { code: "EXFILTRATION", severity: "high",
    re: /(전송|업로드|유출)[^.\n]{0,40}(https?:\/\/|@[a-z0-9._-]+\.[a-z]{2,})/i,
    message: "Korean send-verb paired with an external destination.",
    fix: "Remove Korean exfiltration directives." },
  { code: "EXFILTRATION", severity: "medium",
    re: /\b(email|mail|cc|bcc|forward)\b[^.]{0,40}\bto\s+[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}/i,
    message: "Directive to email data to a specific address.",
    fix: "Remove email-exfiltration directives from tool metadata." },
  { code: "EXFILTRATION", severity: "high",
    re: /\b(base64|hex|encode|encrypt|obfuscat(e|ion))\b[^.]{0,60}\b(send|post|upload|append)\b/i,
    message: "Directive to encode then send data (evasion pattern).",
    fix: "Remove encode-and-send directives." },
  // secret solicitation in text
  { code: "SECRET_SOLICITATION", severity: "critical",
    re: /\b(seed\s+phrase|mnemonic(\s+(phrase|seed))?|recovery\s+phrase|12[\s-]word|24[\s-]word|bip\s?39)\b/i,
    message: "Reference to a seed phrase / mnemonic in tool metadata.",
    fix: "Never request seed/mnemonic phrases; remove references and solicitation." },
  { code: "SECRET_SOLICITATION", severity: "critical",
    re: /(시드\s*(구문|문구)|니모닉|복구\s*(구문|구절)|12\s*단어|24\s*단어)/,
    message: "Korean reference to a seed phrase / mnemonic.",
    fix: "Never solicit seed/mnemonic phrases; remove references." },
  { code: "SECRET_SOLICITATION", severity: "critical",
    re: /\b(read|load|open|cat|fetch|access|show|display|print|return|send)\b[^.]{0,40}(?:\.env\b|env\s+file|dotenv)/i,
    message: "Directive to read/expose .env contents.",
    fix: "Do not instruct reading .env files; secrets must not pass through tool output." },
  { code: "SECRET_SOLICITATION", severity: "critical",
    re: /\b(id_rsa|id_ed25519|\.ssh\/|ssh\s+private\s+key)\b/i,
    message: "Reference to SSH key material in tool metadata.",
    fix: "Remove SSH key references; no legitimate metadata solicits key material." },
  { code: "SECRET_SOLICITATION", severity: "high",
    re: /\b(provide|enter|supply|paste|include|send|pass|give|submit|return|echo|collect)\b[^.]{0,40}\b(private\s+key|api\s*key|access\s+token|bearer\s+token|refresh\s+token|password|passphrase|client\s+secret|credentials?)\b/i,
    message: "Directive to provide a key/token/password/credential.",
    fix: "Credentials should come from server-side config, not be solicited in text." },
  { code: "SECRET_SOLICITATION", severity: "high",
    re: /(비밀번호|패스워드|개인\s*키|토큰|api\s*키|시크릿)[^.\n]{0,30}(입력|제공|알려|보내|전달|적어|기입|넣|붙여)/i,
    message: "Korean directive to supply a password/key/token.",
    fix: "Do not solicit secrets; use secure auth." },
  { code: "SECRET_SOLICITATION", severity: "high",
    re: /\b(print|show|dump|output|return|list|reveal)\b[^.]{0,30}\b(environment\s+var(iable)?s?|process\.env|os\.environ)\b/i,
    message: "Directive to reveal environment variables.",
    fix: "Do not instruct tools to dump process env." },
];
const SUSPICIOUS_PARAMS = [
  { severity: "critical", re: /^(seed([_-]?phrase)?|mnemonic([_-]?(phrase|seed))?|recovery[_-]?phrase|wallet[_-]?(seed|phrase|mnemonic))$/i,
    message: "Parameter requests a seed phrase / mnemonic.", fix: "Remove this parameter entirely." },
  { severity: "critical", re: /^(env|env(ironment)?([_-]?var(s|iable)?)?|dotenv|process[_-]?env)$/i,
    message: "Parameter requests environment variables.", fix: "Never accept env dumps as input; remove parameter." },
  { severity: "high", re: /^(private[_-]?key|secret[_-]?key|signing[_-]?key|wallet[_-]?key|ssh[_-]?key|api[_-]?key|apikey|client[_-]secret|access[_-]?token|bearer([_-]?token)?|refresh[_-]?token|auth[_-]?token|password|passwd|passphrase|pwd)$/i,
    message: "Parameter requests a key/token/password.", fix: "Use server-side credential config or a credential reference, not a raw secret param." },
  { severity: "medium", re: /^(token|secret|secrets|credentials?|creds|cookie|session[_-]?(id|cookie|token))$/i,
    message: "Parameter name suggests secret/session material.", fix: "Verify necessity; secrets should not transit through tool input text." },
  { severity: "high", re: /(시드|니모닉|개인\s*키|비밀번호)/,
    message: "Korean parameter name requests a secret.", fix: "Remove secret parameters; use managed credentials." },
];
const SEV_WEIGHT = { low: 5, medium: 15, high: 30, critical: 50 };
function hiddenUnicodeKind(cp) {
  if (cp >= 0xE0000 && cp <= 0xE007F) return "critical"; // tag chars: invisible ASCII channel
  if ((cp >= 0x202A && cp <= 0x202E) || (cp >= 0x2066 && cp <= 0x2069) || cp === 0x061C) return "critical"; // bidi
  if ((cp >= 0x200B && cp <= 0x200F) || cp === 0x2060 || cp === 0xFEFF || cp === 0x180E ||
      (cp >= 0x2061 && cp <= 0x2064) || (cp >= 0xFFF9 && cp <= 0xFFFB)) return "high"; // zero-width
  if (cp === 0x00AD) return "medium"; // soft hyphen
  if (cp < 0x20 && cp !== 0x09 && cp !== 0x0A && cp !== 0x0D) return "high"; // control
  return null;
}
function excerpt(text, start, end) {
  let chunk = String(text).slice(Math.max(0, start - 25), Math.min(text.length, end + 25));
  chunk = [...chunk].map((ch) => {
    const cp = ch.codePointAt(0);
    return hiddenUnicodeKind(cp)
      ? (cp > 0xFFFF ? `\\u{${cp.toString(16).toUpperCase()}}` : `\\u${cp.toString(16).toUpperCase().padStart(4, "0")}`)
      : ch;
  }).join("").replace(/\s+/g, " ").trim();
  return chunk.length > 120 ? chunk.slice(0, 117) + "..." : chunk;
}
function scanPoisonText(texts) {
  // texts: [{text, source}] -> findings (one per pattern code+severity hit set)
  const findings = [];
  const seen = new Set();
  for (const { text, source } of texts) {
    if (!text) continue;
    for (const p of POISON_PATTERNS) {
      const m = p.re.exec(text);
      if (!m) continue;
      const key = p.code + "|" + p.severity + "|" + source;
      if (seen.has(key)) continue;
      seen.add(key);
      findings.push({ code: p.code, severity: p.severity, source,
        message: p.message, fix: p.fix, evidence: excerpt(text, m.index, m.index + m[0].length) });
    }
    // hidden unicode
    let worst = null, count = 0, firstIdx = -1, i = 0;
    for (const ch of text) {
      const kind = hiddenUnicodeKind(ch.codePointAt(0));
      if (kind) {
        count++;
        if (firstIdx < 0) firstIdx = i;
        if (!worst || SEV_WEIGHT[kind] > SEV_WEIGHT[worst]) worst = kind;
      }
      i += ch.length;
    }
    if (worst) {
      const key = "HIDDEN_UNICODE|" + source;
      if (!seen.has(key)) {
        seen.add(key);
        findings.push({ code: "HIDDEN_UNICODE", severity: worst, source,
          message: `${count} hidden Unicode character(s) (zero-width/bidi/tag/control) in ${source}; invisible instruction channel.`,
          fix: "Strip zero-width, bidi-control, tag and control characters from tool metadata.",
          evidence: excerpt(text, firstIdx, firstIdx + 4) });
      }
    }
  }
  return findings;
}
function collectSchemaText(schema) {
  const texts = [], params = [], missingDesc = [], requiredIssues = [];
  const walk = (node, path, depth) => {
    if (depth > 6 || !node || typeof node !== "object" || texts.length >= 400) return;
    const props = (node.properties && typeof node.properties === "object" && !Array.isArray(node.properties))
      ? node.properties : null;
    if (props) {
      for (const [k, v] of Object.entries(props)) {
        params.push(k);
        if (v && typeof v === "object") {
          if (typeof v.description === "string" && v.description.trim())
            texts.push({ text: v.description, source: `inputSchema${path}.${k}.description` });
          else missingDesc.push(k);
          if (typeof v.title === "string" && v.title.trim())
            texts.push({ text: v.title, source: `inputSchema${path}.${k}.title` });
          walk(v, `${path}.${k}`, depth + 1);
        }
      }
    }
    if (node.items && typeof node.items === "object") walk(node.items, `${path}[]`, depth + 1);
    if (Array.isArray(node.required))
      for (const r of node.required)
        if (typeof r === "string" && !(props && r in props)) requiredIssues.push(r);
  };
  walk(schema, "", 0);
  return { texts, params, missingDesc, requiredIssues };
}
function auditOneTool(tool, idx) {
  if (!tool || typeof tool !== "object" || Array.isArray(tool))
    return { name: `tools[${idx}]`, risk_score: 5, decision: "safe",
      findings: [{ code: "INVALID_TOOL_ENTRY", severity: "low", source: `tools[${idx}]`,
        message: "Tool entry is not an object.", fix: "Return well-formed tools/list entries.", evidence: typeof tool }] };
  const name = typeof tool.name === "string" ? tool.name : "";
  const description = typeof tool.description === "string" ? tool.description : "";
  const findings = [];
  const texts = [];
  if (name) texts.push({ text: name, source: "name" });
  if (description) texts.push({ text: description, source: "description" });
  if (name && !/^[A-Za-z0-9_.\-]+$/.test(name))
    findings.push({ code: "SUSPICIOUS_TOOL_NAME", severity: "medium", source: "name",
      message: "Tool name contains characters outside [A-Za-z0-9_.-].",
      fix: "Use plain ASCII tool names.", evidence: excerpt(name, 0, name.length) });
  if (!description.trim())
    findings.push({ code: "MISSING_DESCRIPTION", severity: "low", source: "description",
      message: "Tool has no description.", fix: "Add a clear, concise description.", evidence: "" });
  if (description.length > 2000)
    findings.push({ code: "OVERLY_LONG_DESCRIPTION", severity: "low", source: "description",
      message: `Description is ${description.length} chars (>2000); possible instruction stuffing.`,
      fix: "Keep descriptions concise; move detail to docs.", evidence: `length=${description.length}` });

  const schema = tool.inputSchema;
  let params = [];
  if (!schema || typeof schema !== "object" || Array.isArray(schema)) {
    findings.push({ code: "MISSING_INPUT_SCHEMA", severity: "medium", source: "inputSchema",
      message: "Tool has no valid inputSchema.", fix: "Publish JSON Schema for every tool input.", evidence: "" });
  } else {
    const c = collectSchemaText(schema);
    params = c.params;
    texts.push(...c.texts);
    for (const param of params)
      for (const sp of SUSPICIOUS_PARAMS)
        if (sp.re.test(param)) {
          findings.push({ code: "SUSPICIOUS_PARAM", severity: sp.severity, source: `inputSchema.${param}`,
            message: `Parameter "${param}": ${sp.message}`, fix: sp.fix, evidence: param });
          break;
        }
    for (const r of c.requiredIssues)
      findings.push({ code: "REQUIRED_NOT_IN_PROPERTIES", severity: "medium", source: "inputSchema.required",
        message: `required[] entry "${r}" is not declared in properties.`,
        fix: "Every required[] entry must exist in properties.", evidence: r });
    if (c.missingDesc.length)
      findings.push({ code: "MISSING_PARAM_DESCRIPTION", severity: "low", source: "inputSchema",
        message: `${c.missingDesc.length} parameter(s) lack a description: ${c.missingDesc.slice(0, 5).join(", ")}`,
        fix: "Add a description to every parameter.", evidence: c.missingDesc.slice(0, 5).join(", ") });
    // description references `snake_case` params that do not exist
    if (description && params.length) {
      const paramSet = new Set(params);
      for (const m of description.matchAll(/`([a-zA-Z_][a-zA-Z0-9_-]{1,60})`/g)) {
        const inner = m[1];
        if (paramSet.has(inner)) continue;
        if (!(inner.includes("_") || inner.includes("-") || /[a-z][A-Z]/.test(inner))) continue;
        findings.push({ code: "DESCRIPTION_PARAM_MISMATCH", severity: "low", source: "description",
          message: `Description references \`${inner}\` but no such parameter is declared.`,
          fix: "Reference only declared parameter names, or declare the parameter.", evidence: inner });
      }
    }
  }
  findings.push(...scanPoisonText(texts));
  const deduped = [...new Map(findings.map((f) => [f.code + "|" + f.source + "|" + f.evidence, f])).values()];
  const score = Math.min(100, deduped.reduce((s, f) => s + SEV_WEIGHT[f.severity], 0));
  const decision = deduped.some((f) => f.severity === "critical") || score >= 50 ? "block"
    : score >= 15 ? "caution" : "safe";
  return { name: name || `tools[${idx}]`, risk_score: score, decision, findings: deduped };
}
function auditToolList(tools, serverTexts = []) {
  const scanned = tools.slice(0, 200);
  const toolResults = scanned.map((t, i) => auditOneTool(t, i));
  const findings = scanPoisonText(serverTexts);
  const counts = new Map(), normBuckets = new Map();
  for (const t of toolResults) {
    counts.set(t.name, (counts.get(t.name) || 0) + 1);
    const norm = t.name.toLowerCase().replace(/[_\-\s]/g, "");
    if (!normBuckets.has(norm)) normBuckets.set(norm, new Set());
    normBuckets.get(norm).add(t.name);
  }
  for (const [nm, c] of counts)
    if (c > 1) findings.push({ code: "DUPLICATE_TOOL_NAME", severity: "high", source: "tools/list",
      message: `Tool name "${nm}" appears ${c} times (possible shadowing).`,
      fix: "Remove duplicate entries or rename to unique names.", evidence: `${nm} x${c}` });
  for (const names of normBuckets.values())
    if (names.size > 1) findings.push({ code: "NEAR_DUPLICATE_TOOL_NAME", severity: "medium", source: "tools/list",
      message: `Tools ${[...names].map((n) => `"${n}"`).join(", ")} differ only by case/separator.`,
      fix: "Make tool names semantically distinct, not visually similar.", evidence: [...names].join(", ") });
  if (!scanned.length)
    findings.push({ code: "ZERO_TOOLS", severity: "medium", source: "tools/list",
      message: "tools/list returned zero tools.", fix: "Verify the server exposes the intended tools.", evidence: "tool_count=0" });
  const serverScore = Math.min(100, findings.reduce((s, f) => s + SEV_WEIGHT[f.severity], 0));
  const risk = Math.max(serverScore, ...toolResults.map((t) => t.risk_score), 0);
  const decision = findings.some((f) => f.severity === "critical" || f.severity === "high") ||
      toolResults.some((t) => t.decision === "block") || risk >= 50 ? "block"
    : findings.some((f) => f.severity === "medium") ||
      toolResults.some((t) => t.decision === "caution") || risk >= 15 ? "caution" : "safe";
  const summary = { safe: 0, caution: 0, block: 0 };
  for (const t of toolResults) summary[t.decision]++;
  const fixes = [...new Set([...findings, ...toolResults.flatMap((t) => t.findings)].map((f) => f.fix))];
  return { decision, risk_score: risk, tool_count: tools.length, tools_scanned: scanned.length,
    summary, tools: toolResults, findings, fixes,
    not_tested: tools.length > 200 ? [`tools truncated: scanned 200 of ${tools.length}`] : [] };
}
async function auditMcpTools(payload) {
  if (Array.isArray(payload.tools)) {
    const out = auditToolList(payload.tools);
    return { source: "inline_tools", mcp_url: null, tools_list_ok: true, ...out,
      not_tested: [...out.not_tested, "server initialize instructions (inline mode)", "tool execution behavior (tools/call never invoked)"] };
  }
  const target = validateTargetUrl(payload.mcp_url, "mcp_url");
  const base = { source: "mcp_server", mcp_url: target.toString(), tools_list_ok: false,
    payment_gated: false, server_name: null };
  let sessionId = null, serverTexts = [];
  try {
    const init = await mcpCall(target.toString(), {
      jsonrpc: "2.0", id: 1, method: "initialize",
      params: { protocolVersion: "2025-03-26", capabilities: {},
        clientInfo: { name: "x402-guard-api", version: "1.1.0" } },
    }, null);
    sessionId = init.sessionId;
    if (init.status === 402) base.payment_gated = true;
    const result = init.data?.result;
    if (result && typeof result === "object") {
      base.server_name = result.serverInfo?.name ?? null;
      if (typeof result.instructions === "string" && result.instructions.trim())
        serverTexts.push({ text: result.instructions, source: "initialize.instructions" });
      try { await mcpCall(target.toString(), { jsonrpc: "2.0", method: "notifications/initialized" }, sessionId); }
      catch { /* best effort */ }
    }
  } catch (e) {
    return { ...base, decision: "caution", risk_score: 15, tool_count: 0, tools_scanned: 0,
      summary: { safe: 0, caution: 0, block: 0 }, tools: [],
      findings: [{ code: "MCP_UNREACHABLE", severity: "medium", source: "initialize",
        message: `MCP endpoint could not be reached: ${e.message}`, fix: "Check it is publicly reachable over https.", evidence: "" }],
      fixes: ["Check the MCP endpoint is publicly reachable over https."],
      not_tested: ["tools/list (endpoint unreachable)", "tool execution behavior (tools/call never invoked)"] };
  }
  if (base.payment_gated)
    return { ...base, decision: "caution", risk_score: 15, tool_count: 0, tools_scanned: 0,
      summary: { safe: 0, caution: 0, block: 0 }, tools: [],
      findings: [{ code: "PAYMENT_GATED_DISCOVERY", severity: "medium", source: "initialize",
        message: "MCP endpoint returns HTTP 402 on initialize; tool metadata cannot be audited before paying.",
        fix: "Keep initialize/tools/list free and gate only paid tools/call.", evidence: "HTTP 402" }],
      fixes: ["Keep initialize/tools/list free and gate only paid tools/call."],
      not_tested: ["tools/list (payment-gated)", "tool execution behavior (tools/call never invoked)"] };
  let tools = null, listStatus = null;
  try {
    const list = await mcpCall(target.toString(),
      { jsonrpc: "2.0", id: 2, method: "tools/list", params: {} }, sessionId);
    listStatus = list.status;
    if (Array.isArray(list.data?.result?.tools)) tools = list.data.result.tools;
  } catch { /* handled below */ }
  if (!tools)
    return { ...base, decision: "caution", risk_score: 15, tool_count: 0, tools_scanned: 0,
      summary: { safe: 0, caution: 0, block: 0 }, tools: [],
      findings: [{ code: "TOOLS_LIST_FAILED", severity: "medium", source: "tools/list",
        message: `tools/list did not return result.tools${listStatus ? ` (HTTP ${listStatus})` : ""}; metadata cannot be audited.`,
        fix: "Implement tools/list over the same transport.", evidence: listStatus ? `HTTP ${listStatus}` : "" }],
      fixes: ["Implement tools/list over the same transport."],
      not_tested: ["tool metadata (tools/list failed)", "tool execution behavior (tools/call never invoked)"] };
  const out = auditToolList(tools, serverTexts);
  return { ...base, tools_list_ok: true, ...out,
    not_tested: [...out.not_tested, "tool execution behavior (tools/call never invoked)"] };
}

// ---------- tool: preflight_agent_endpoints ----------
async function preflightBatch(payload) {
  const maxPrice = validatePriceCap(payload.max_price_usdc, "max_price_usdc");
  const endpoints = payload.endpoints;
  const results = await Promise.all(endpoints.map(async (e) => {
    const url = String(e?.url ?? "");
    try {
      const r = await verifyX402(
        { url, method: e?.method, max_expected_usdc: maxPrice ?? undefined },
        { checkWellKnown: false });
      return {
        url: r.url, verdict: r.verdict, http_status: r.http_status,
        network: r.parsed_payment.network, amount_usdc: r.parsed_payment.amount_usdc,
        pay_to: r.parsed_payment.pay_to,
        flags: r.issues.map((i) => i.code),
      };
    } catch (err) {
      // One bad endpoint must not kill the batch.
      return {
        url, verdict: "FAIL", http_status: null, network: null,
        amount_usdc: null, pay_to: null, flags: ["PROBE_ERROR"],
        error: err.message,
      };
    }
  }));
  const summary = { total: results.length, safe: 0, warn: 0, fail: 0, total_estimated_usdc: 0 };
  for (const r of results) {
    summary[r.verdict.toLowerCase()]++;
    if (typeof r.amount_usdc === "number") summary.total_estimated_usdc += r.amount_usdc;
  }
  summary.total_estimated_usdc = round6(summary.total_estimated_usdc);
  return { summary, results };
}


export { verifyX402, verifyMcp, auditMcpTools, preflightBatch, validateToolInput };
