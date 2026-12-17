import { Actor } from 'apify';
import { verifyX402, verifyMcp, auditMcpTools, preflightBatch, validateToolInput } from './core.js';

// Pay-per-event: charge ONLY after a successful result has been stored.
// Input errors (including SSRF-blocked targets) and any thrown failure
// (4xx/5xx equivalent) exit before this point, so Actor.charge() is
// never called for them. A completed probe that returns a FAIL/WARN
// verdict is a successful result and is charged, same as the API.
// Likewise a completed audit-mcp-tools run is charged on any decision
// (safe/caution/block): the scan ran and produced a result.
// Event names must match the pricing events defined in Apify Console
// (Publication > Monetization > Pay per event).
const CHARGE_EVENTS = {
    'verify-x402': 'verify-x402',
    'verify-mcp': 'verify-mcp',
    'audit-mcp-tools': 'audit-mcp-tools',
    'preflight-batch': 'preflight-batch',
};

// Accept the MCP tool names as aliases for the hyphenated modes.
const MODE_ALIASES = {
    verify_x402_endpoint: 'verify-x402',
    verify_mcp_server: 'verify-mcp',
    audit_mcp_tools: 'audit-mcp-tools',
    preflight_agent_endpoints: 'preflight-batch',
};

const TOOLS = {
    'verify-x402': { tool: 'verify_x402_endpoint', run: verifyX402 },
    'verify-mcp': { tool: 'verify_mcp_server', run: verifyMcp },
    'audit-mcp-tools': { tool: 'audit_mcp_tools', run: auditMcpTools },
    'preflight-batch': { tool: 'preflight_agent_endpoints', run: preflightBatch },
};

async function chargeOnSuccess(mode) {
    const eventName = CHARGE_EVENTS[mode];
    if (!eventName) return;
    const pricing = Actor.getChargingManager?.().getPricingInfo?.();
    if (pricing && !pricing.isPayPerEvent) {
        console.log(`Skipping charge for ${eventName}: pay-per-event pricing is not active.`);
        return;
    }
    const { eventChargeLimitReached } = await Actor.charge({ eventName, count: 1 });
    if (eventChargeLimitReached) {
        console.log(`Charge limit reached for ${eventName}.`);
    }
}

await Actor.init();

try {
    const input = (await Actor.getInput()) ?? {};
    const mode = MODE_ALIASES[input.mode] ?? input.mode ?? 'verify-x402';
    const entry = TOOLS[mode];
    if (!entry) {
        throw new Error(`unknown mode: ${mode} (expected verify-x402, verify-mcp, audit-mcp-tools, or preflight-batch)`);
    }

    // Validation (shape + SSRF/DNS checks) throws on bad input before
    // any probing (and before charging).
    await validateToolInput(entry.tool, input);
    const result = await entry.run(input);

    // Store the result first, then charge: a crash before this point
    // must never bill the user.
    await Actor.pushData({ mode, ...result });
    await Actor.setValue('OUTPUT', { mode, ...result });
    await chargeOnSuccess(mode);
    console.log(`x402Guard ${mode} done.`);
} catch (error) {
    // No charge on failure: rethrow so the run is marked failed.
    console.error(`x402Guard run failed (not charged): ${error.message}`);
    throw error;
}

await Actor.exit();
