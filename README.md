# x402Guard — Verify x402 Endpoints & MCP Servers Before Paying

**Verify before you pay.** AI agents are about to pay unknown x402 endpoints
with real USDC. x402Guard probes the endpoint first — unpaid, without
forwarding any payment headers — and returns a deterministic
`SAFE` / `WARN` / `FAIL` verdict: Is the network canonical `base` (not
`base-mainnet`)? Is the asset really Base USDC? Is `payTo` a valid wallet?
Is the price within your cap? Is `resource` an absolute https URL? Is it
Bazaar-ready?

## Modes

### `verify-x402` — `verify_x402_endpoint`
Input: `{ "mode": "verify-x402", "url": "https://api.example.com/v1/tool", "method": "POST", "sample_body": {}, "max_expected_usdc": 0.05 }`

Sends one unpaid probe and validates the HTTP 402 challenge: scheme,
network, asset, `payTo`, amount vs. your cap, `resource`, description,
output schema, and `/.well-known/x402` discovery. Every issue carries a
`code`, `severity`, `message`, and a concrete `fix`. Only pay on `SAFE`
(or `WARN` within your risk tolerance).

### `verify-mcp` — `verify_mcp_server`
Input: `{ "mode": "verify-mcp", "mcp_url": "https://api.example.com/mcp" }`

Audits an MCP server: initialize handshake, `tools/list` quality (count,
descriptions, input schemas), and discovery files — rolled into a 0–100
score with grade and actionable fixes.

### `audit-mcp-tools` — `audit_mcp_tools`
Input: `{ "mode": "audit-mcp-tools", "mcp_url": "https://api.example.com/mcp" }`
or inline: `{ "mode": "audit-mcp-tools", "tools": [{ "name": "get_weather", "description": "...", "inputSchema": { "type": "object", "properties": {} } }] }` (1–200 entries)

Scans MCP tool metadata for tool poisoning before you connect: hidden
instructions, secret solicitation, exfiltration directives, hidden Unicode,
suspicious parameters, and tool shadowing. With `mcp_url` it runs
`initialize` + `tools/list` (and scans server instructions); with inline
`tools` it scans the list you pass. `tools/call` is never executed. Returns
a `safe` / `caution` / `block` decision with a 0–100 risk score and
per-tool findings. Only connect on `safe` (or `caution` within your risk
tolerance), never on `block`.

### `preflight-batch` — `preflight_agent_endpoints`
Input: `{ "mode": "preflight-batch", "max_price_usdc": 0.05, "endpoints": [{ "url": "https://api.example.com/v1/tool" }] }`

Preflights 1–10 paid endpoints in one call: `SAFE` / `WARN` / `FAIL` per
endpoint, parsed price and `payTo`, issue flags, and the total estimated
cost of paying all of them.

## Output
Results are pushed to the dataset and saved as `OUTPUT` in the key-value store.

## Safety
Probes are https-only and SSRF-guarded: private, loopback, link-local, and
cloud-metadata hosts are blocked, resolved A/AAAA records are checked
(DNS-rebinding), and every redirect hop (max 3) is re-validated. Probes are
capped at 5 s and 1 MB, and payment or credential headers are never
forwarded to the target. This Actor never pays the endpoint it checks and
never executes `tools/call` on an MCP server it audits.

## Notes
- Also available as an x402/MCP API for AI agents:
  https://x402-guard.carisdevil.workers.dev

## Pricing (pay per event)

Charged only on success: `Actor.charge()` is called after the result is stored. Input errors (including SSRF-blocked targets) and failed runs are never charged. A completed probe that returns a `WARN` or `FAIL` verdict — or a completed tool audit returning `caution` or `block` — is a successful result and is charged, same as the API.

Define these events in Apify Console (Publication > Monetization > Pay per event) with prices matching the event names used in code:

| Event | Trigger | Suggested price |
| --- | --- | --- |
| `verify-x402` | Successful x402 endpoint verification | $0.01 |
| `verify-mcp` | Successful MCP server audit | $0.015 |
| `audit-mcp-tools` | Successful MCP tool-poisoning audit (any safe/caution/block decision) | $0.015 |
| `preflight-batch` | Successful endpoint batch preflight | $0.02 |
