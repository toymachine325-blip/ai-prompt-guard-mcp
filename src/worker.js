/**
 * src/worker.js
 * AI Prompt Guard & PII Redactor MCP Server — Cloudflare Workers Entry Point
 * Zero-dependency Web Standard ES Module (MCP Streamable HTTP + Google A2A Agent Card + x402 v2)
 */

import { GUARD_RULESET, scanPromptInjection, redactPiiAndSecrets } from './guard_engine.js';
import {
  TOOL_PRICES,
  getX402Config,
  encodeBase64Json,
  decodeBase64Json,
  sha256Hex,
  extractPaymentSignature,
  buildPaymentRequirements,
  buildPaymentRequiredEnvelope,
  createReplayGuard,
  verifyWithFacilitator,
  settleWithFacilitator
} from './x402.js';

const SUPPORTED_PROTOCOL_VERSIONS = new Set(['2024-11-05', '2025-03-26', '2025-06-18']);
const MAX_BODY_BYTES = 1024 * 1024;

const CORS_HEADERS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET, POST, DELETE, OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type, Authorization, x-api-key, PAYMENT-SIGNATURE, X-PAYMENT',
  'Access-Control-Expose-Headers': 'PAYMENT-REQUIRED, PAYMENT-RESPONSE, Retry-After'
};

const TOOL_GET_RULESET = {
  name: 'get_guard_ruleset',
  description: '[Free / 0 USDC] Get the complete list of OWASP LLM01 prompt-injection detectors, invisible Unicode smuggling rules, and global/JP PII & secret redaction detectors.',
  inputSchema: { type: 'object', properties: {} }
};

const TOOL_SCAN_INJECTION = {
  name: 'scan_prompt_injection',
  description: '[$0.02 USDC via x402 or API Key] Zero-LLM 1ms firewall scan for EN/JA prompt injections, role/delimiter spoofing, invisible Unicode Tag/Bidi/Zero-Width smuggling, Markdown data exfiltration, and Base64-hidden instructions. Returns SAFE|WARN|BLOCK, riskScore, findings, and sanitizedText.',
  inputSchema: {
    type: 'object',
    properties: {
      text: { type: 'string', description: 'Untrusted text/webpage/tool output to scan.' },
      context: { type: 'string', enum: ['untrusted_web', 'user_input', 'tool_output'] },
      returnSanitized: { type: 'boolean', description: 'Include stripped sanitizedText (default true).' },
      apiKey: { type: 'string' }
    },
    required: ['text']
  }
};

const TOOL_REDACT_PII = {
  name: 'redact_pii_and_secrets',
  description: '[$0.02 USDC via x402 or API Key] Deterministically redact API keys (OpenAI/Anthropic/Google/GitHub/AWS/Stripe), PEM keys, JWTs, Luhn-verified credit cards, Japan MyNumber (official Mod-11), emails, JP phone numbers, and IPv4s without ever echoing raw secrets.',
  inputSchema: {
    type: 'object',
    properties: {
      text: { type: 'string', description: 'Text to scan and redact.' },
      mode: { type: 'string', enum: ['placeholder', 'mask'], description: 'Default placeholder.' },
      includeJpPii: { type: 'boolean', description: 'Include Japan MyNumber & phone numbers (default true).' },
      apiKey: { type: 'string' }
    },
    required: ['text']
  }
};

const ALL_TOOLS = [TOOL_GET_RULESET, TOOL_SCAN_INJECTION, TOOL_REDACT_PII];

function jsonResponse(data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data, null, 2), {
    status,
    headers: { 'Content-Type': 'application/json; charset=utf-8', ...CORS_HEADERS, ...extraHeaders }
  });
}

function getApiKeyFromHeaders(headers, bodyArgs = null) {
  const xKey = headers.get('x-api-key');
  if (xKey && xKey.trim()) return xKey.trim();
  const auth = headers.get('authorization') || '';
  const m = auth.match(/^Bearer\s+(.+)$/i);
  if (m && m[1].trim()) return m[1].trim();
  if (bodyArgs && typeof bodyArgs.apiKey === 'string' && bodyArgs.apiKey.trim()) return bodyArgs.apiKey.trim();
  return null;
}

function parseConfiguredApiKeys(env) {
  const raw = typeof env?.API_KEYS === 'string' ? env.API_KEYS : '';
  return new Set(raw.split(',').map((s) => s.trim()).filter(Boolean));
}

function isFreeBeta(env) {
  return String(env?.FREE_BETA || '').toLowerCase() === 'true';
}

function getBaseUrl(request) {
  const url = new URL(request.url);
  const proto = request.headers.get('x-forwarded-proto') || url.protocol.replace(':', '');
  const host = request.headers.get('host') || url.host;
  return `${proto}://${host}`.replace(/\/+$/, '');
}

function buildMcpMetadata(baseUrl, env) {
  return {
    $schema: 'https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json',
    name: 'io.github.toymachine325-blip/ai-prompt-guard-mcp',
    title: 'AI Prompt Guard & PII Redactor MCP',
    description: 'Zero-LLM 1ms Prompt-Injection, Invisible Unicode Firewall & Global/JP PII Secret Redactor (x402).',
    version: env?.SERVICE_VERSION || '1.0.0',
    homepage: baseUrl,
    remotes: [{ type: 'streamable-http', url: `${baseUrl}/mcp` }]
  };
}

function buildAgentCard(baseUrl, env) {
  const x402Cfg = getX402Config(env);
  return {
    name: 'AI Prompt Guard & PII Redactor',
    description: 'Deterministic zero-LLM firewall for prompt-injection attacks (EN/JA, OWASP LLM01) and secret/PII redaction including Luhn cards and Japan MyNumber Mod-11.',
    url: `${baseUrl}/mcp`,
    version: env?.SERVICE_VERSION || '1.0.0',
    provider: { organization: '創音知能 (Souon Chinou)', url: baseUrl },
    capabilities: { streaming: false, pushNotifications: false, stateTransitionHistory: false },
    defaultInputModes: ['application/json', 'text/plain'],
    defaultOutputModes: ['application/json'],
    authentication: { schemes: ['x402', 'bearer', 'apiKey'] },
    skills: [
      { id: 'get_guard_ruleset', name: 'Guard Ruleset Reference', description: 'Free list of all prompt-injection and PII/secret detectors.', tags: ['security', 'owasp', 'free'], pricing: { amountUsdc: '0.00' } },
      { id: 'scan_prompt_injection', name: 'Scan Prompt Injection', description: 'EN/JA override, role spoofing, Unicode Tag/Bidi smuggling, Markdown exfiltration & Base64 decode.', tags: ['prompt-injection', 'firewall', 'security'], pricing: { amountUsdc: TOOL_PRICES.scan_prompt_injection.displayUsdc } },
      { id: 'redact_pii_and_secrets', name: 'Redact PII & Secrets', description: 'Zero-echo redaction of API keys, PEM, JWT, Luhn cards, MyNumber Mod-11, emails & JP phones.', tags: ['pii', 'redaction', 'secrets', 'mynumber'], pricing: { amountUsdc: TOOL_PRICES.redact_pii_and_secrets.displayUsdc } }
    ],
    extensions: {
      mcp: `${baseUrl}/mcp`,
      llmsTxt: `${baseUrl}/llms.txt`,
      x402: { enabled: x402Cfg.enabled, version: 2, network: x402Cfg.network, facilitator: x402Cfg.facilitatorUrl }
    }
  };
}

function buildLlmsTxt(baseUrl, env) {
  const x402Cfg = getX402Config(env);
  return `# AI Prompt Guard & PII Redactor MCP

Deterministic zero-LLM 1ms prompt-injection firewall and secret/PII redactor.

## Endpoints
- MCP Streamable HTTP: ${baseUrl}/mcp
- A2A Agent Card: ${baseUrl}/.well-known/agent.json
- MCP Metadata: ${baseUrl}/.well-known/mcp.json
- Health: ${baseUrl}/health

## Tools
1. get_guard_ruleset — FREE (0 USDC). Full ruleset & detector list.
2. scan_prompt_injection — $0.02 USDC (x402 v2 or API key). OWASP LLM01 scanner (EN/JA, Unicode smuggling, Base64 decode).
3. redact_pii_and_secrets — $0.02 USDC (x402 v2 or API key). Zero-echo secret & Luhn/MyNumber Mod-11 PII redactor.

## Payment
- x402 v2 enabled: ${x402Cfg.enabled}
- Network: ${x402Cfg.network}
- Facilitator: ${x402Cfg.facilitatorUrl}
`;
}

function buildLandingHtml(baseUrl, env) {
  const x402Cfg = getX402Config(env);
  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>AI Prompt Guard & PII Redactor MCP</title>
  <style>
    body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; background: #0f172a; color: #e2e8f0; margin: 0; padding: 20px; line-height: 1.6; }
    .card { max-width: 680px; margin: 0 auto 16px; background: #1e293b; border: 1px solid #334155; border-radius: 14px; padding: 20px; }
    h1 { margin: 0 0 8px; font-size: 1.45rem; color: #34d399; }
    .badge { display: inline-block; padding: 3px 10px; border-radius: 999px; font-size: 0.78rem; background: #10b98122; color: #6ee7b7; border: 1px solid #34d39944; margin-right: 6px; }
    code { background: #0f172a; padding: 2px 6px; border-radius: 6px; font-size: 0.9em; color: #f8fafc; word-break: break-all; }
    a { color: #34d399; }
    ul { padding-left: 20px; }
  </style>
</head>
<body>
  <div class="card">
    <h1>AI Prompt Guard & PII Redactor MCP</h1>
    <p><span class="badge">Zero-LLM 1ms</span><span class="badge">A2A Agent Card</span><span class="badge">x402 v2 (${x402Cfg.network})</span></p>
    <p>Protect autonomous AI agents from prompt-injection attacks (EN/JA, invisible Unicode, Base64 smuggling) and strip leaked API keys, Luhn credit cards, and Japan MyNumber (Mod-11) before calling external tools.</p>
    <p><strong>MCP Endpoint:</strong><br/><code>${baseUrl}/mcp</code></p>
  </div>
  <div class="card">
    <h2>Tools</h2>
    <ul>
      <li><code>get_guard_ruleset</code> — <strong>FREE</strong> (OWASP LLM01 + PII ruleset)</li>
      <li><code>scan_prompt_injection</code> — <strong>$0.02 USDC</strong> (SAFE / WARN / BLOCK + sanitizedText)</li>
      <li><code>redact_pii_and_secrets</code> — <strong>$0.02 USDC</strong> (zero raw-secret echo)</li>
    </ul>
  </div>
  <div class="card">
    <h2>Discovery</h2>
    <ul>
      <li><a href="${baseUrl}/llms.txt">/llms.txt</a></li>
      <li><a href="${baseUrl}/.well-known/agent.json">/.well-known/agent.json</a></li>
      <li><a href="${baseUrl}/.well-known/mcp.json">/.well-known/mcp.json</a></li>
      <li><a href="${baseUrl}/health">/health</a></li>
    </ul>
  </div>
</body>
</html>`;
}

export function createWorkerHandler({ fetchFn = fetch } = {}) {
  const replayGuard = createReplayGuard();

  return {
    async fetch(request, env = {}) {
      const url = new URL(request.url);
      const path = url.pathname;
      const method = request.method.toUpperCase();
      const baseUrl = getBaseUrl(request);

      if (method === 'OPTIONS') return new Response(null, { status: 204, headers: CORS_HEADERS });

      if (method === 'GET' && path === '/') {
        return new Response(buildLandingHtml(baseUrl, env), {
          status: 200, headers: { 'Content-Type': 'text/html; charset=utf-8', ...CORS_HEADERS }
        });
      }

      if (method === 'GET' && path === '/health') {
        const x402Cfg = getX402Config(env);
        return jsonResponse({
          status: 'ok',
          service: env?.SERVICE_NAME || 'ai-prompt-guard-mcp',
          version: env?.SERVICE_VERSION || '1.0.0',
          runtime: 'cloudflare-workers',
          toolsCount: ALL_TOOLS.length,
          free_beta: isFreeBeta(env),
          x402: { enabled: x402Cfg.enabled, network: x402Cfg.network, facilitator: x402Cfg.facilitatorUrl },
          timestamp: new Date().toISOString()
        });
      }

      if (method === 'GET' && path === '/llms.txt') {
        return new Response(buildLlmsTxt(baseUrl, env), {
          status: 200, headers: { 'Content-Type': 'text/plain; charset=utf-8', ...CORS_HEADERS }
        });
      }

      if (method === 'GET' && (path === '/.well-known/mcp.json' || path === '/server.json')) {
        return jsonResponse(buildMcpMetadata(baseUrl, env));
      }

      if (method === 'GET' && path === '/.well-known/agent.json') {
        return jsonResponse(buildAgentCard(baseUrl, env));
      }

      if (path === '/mcp') {
        if (method === 'DELETE') return new Response(null, { status: 204, headers: CORS_HEADERS });
        if (method === 'GET') {
          return jsonResponse({ error: 'Method Not Allowed. Use POST /mcp for MCP JSON-RPC 2.0.' }, 405, { Allow: 'POST, DELETE, OPTIONS' });
        }
        if (method !== 'POST') return jsonResponse({ error: 'Method Not Allowed' }, 405);

        const rawText = await request.text();
        if (rawText.length > MAX_BODY_BYTES) {
          return jsonResponse({ jsonrpc: '2.0', id: null, error: { code: -32600, message: 'Payload too large' } }, 413);
        }

        let body;
        try { body = JSON.parse(rawText); } catch (_) {
          return jsonResponse({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } }, 400);
        }

        const { id = null, method: rpcMethod, params = {} } = body || {};
        if (!rpcMethod || typeof rpcMethod !== 'string') {
          return jsonResponse({ jsonrpc: '2.0', id, error: { code: -32600, message: 'Invalid Request' } }, 400);
        }

        if (rpcMethod.startsWith('notifications/')) return new Response(null, { status: 204, headers: CORS_HEADERS });
        if (rpcMethod === 'ping') return jsonResponse({ jsonrpc: '2.0', id, result: {} });
        if (rpcMethod === 'initialize') {
          const reqVer = params?.protocolVersion;
          const negotiated = SUPPORTED_PROTOCOL_VERSIONS.has(reqVer) ? reqVer : '2025-03-26';
          return jsonResponse({
            jsonrpc: '2.0', id,
            result: {
              protocolVersion: negotiated,
              capabilities: { tools: {} },
              serverInfo: { name: env?.SERVICE_NAME || 'ai-prompt-guard-mcp', version: env?.SERVICE_VERSION || '1.0.0' }
            }
          });
        }
        if (rpcMethod === 'resources/list') return jsonResponse({ jsonrpc: '2.0', id, result: { resources: [] } });
        if (rpcMethod === 'resources/templates/list') return jsonResponse({ jsonrpc: '2.0', id, result: { resourceTemplates: [] } });
        if (rpcMethod === 'prompts/list') return jsonResponse({ jsonrpc: '2.0', id, result: { prompts: [] } });
        if (rpcMethod === 'tools/list') return jsonResponse({ jsonrpc: '2.0', id, result: { tools: ALL_TOOLS } });

        if (rpcMethod === 'tools/call') {
          const toolName = params?.name;
          const args = params?.arguments || {};

          if (toolName === 'get_guard_ruleset') {
            return jsonResponse({
              jsonrpc: '2.0', id,
              result: { content: [{ type: 'text', text: JSON.stringify(GUARD_RULESET, null, 2) }] }
            });
          }

          if (!TOOL_PRICES[toolName]) {
            return jsonResponse({ jsonrpc: '2.0', id, error: { code: -32601, message: `Unknown tool: ${toolName}` } }, 404);
          }

          const freeMode = isFreeBeta(env);
          const apiKey = getApiKeyFromHeaders(request.headers, args);
          const apiKeyOk = Boolean(apiKey && parseConfiguredApiKeys(env).has(apiKey));
          const x402Cfg = getX402Config(env);
          let verifiedX402 = null;

          if (!freeMode && !apiKeyOk) {
            if (!x402Cfg.enabled) {
              return jsonResponse({ jsonrpc: '2.0', id, error: { code: -32001, message: 'Authentication required.' } }, 401);
            }
            const sig = extractPaymentSignature(request.headers);
            const resourceUrl = `${baseUrl}/mcp`;
            if (!sig) {
              const envelope = buildPaymentRequiredEnvelope({ toolName, resourceUrl, config: x402Cfg });
              return jsonResponse({
                jsonrpc: '2.0', id,
                error: { code: -32002, message: envelope.error, data: { code: 'PAYMENT_REQUIRED', x402: envelope } }
              }, 402, { 'PAYMENT-REQUIRED': encodeBase64Json(envelope) });
            }

            const decoded = decodeBase64Json(sig.raw);
            if (!decoded.ok) {
              const envelope = buildPaymentRequiredEnvelope({ toolName, resourceUrl, config: x402Cfg, errorMessage: decoded.message });
              return jsonResponse({
                jsonrpc: '2.0', id,
                error: { code: -32002, message: decoded.message, data: { code: decoded.error, x402: envelope } }
              }, 402, { 'PAYMENT-REQUIRED': encodeBase64Json(envelope) });
            }

            const sigHash = await sha256Hex(sig.raw);
            if (replayGuard.has(sigHash)) {
              const envelope = buildPaymentRequiredEnvelope({ toolName, resourceUrl, config: x402Cfg, errorMessage: 'Payment signature already used.' });
              return jsonResponse({
                jsonrpc: '2.0', id,
                error: { code: -32002, message: 'Payment signature already used.', data: { code: 'PAYMENT_REPLAY_DETECTED', x402: envelope } }
              }, 402, { 'PAYMENT-REQUIRED': encodeBase64Json(envelope) });
            }

            const paymentRequirements = buildPaymentRequirements({ toolName, resourceUrl, config: x402Cfg });
            const ver = await verifyWithFacilitator({ config: x402Cfg, paymentPayload: decoded.payload, paymentRequirements, fetchFn });
            if (!ver.isValid) {
              const msg = `Payment verification failed: ${ver.invalidReason}`;
              const envelope = buildPaymentRequiredEnvelope({ toolName, resourceUrl, config: x402Cfg, errorMessage: msg });
              return jsonResponse({
                jsonrpc: '2.0', id,
                error: { code: -32002, message: msg, data: { code: 'PAYMENT_VERIFICATION_FAILED', x402: envelope } }
              }, 402, { 'PAYMENT-REQUIRED': encodeBase64Json(envelope) });
            }
            verifiedX402 = { paymentPayload: decoded.payload, paymentRequirements, sigHash, resourceUrl };
          }

          let toolResult;
          try {
            if (toolName === 'scan_prompt_injection') toolResult = scanPromptInjection(args);
            else toolResult = redactPiiAndSecrets(args);
          } catch (err) {
            return jsonResponse({ jsonrpc: '2.0', id, error: { code: -32602, message: `Invalid input: ${err.message}` } }, 400);
          }

          const extraHeaders = {};
          if (verifiedX402) {
            const settlement = await settleWithFacilitator({
              config: x402Cfg, paymentPayload: verifiedX402.paymentPayload, paymentRequirements: verifiedX402.paymentRequirements, fetchFn
            });
            if (!settlement.success) {
              const msg = `Payment settlement failed: ${settlement.errorReason}`;
              const envelope = buildPaymentRequiredEnvelope({ toolName, resourceUrl: verifiedX402.resourceUrl, config: x402Cfg, errorMessage: msg });
              return jsonResponse({
                jsonrpc: '2.0', id,
                error: { code: -32002, message: msg, data: { code: 'PAYMENT_SETTLEMENT_FAILED', x402: envelope } }
              }, 402, { 'PAYMENT-REQUIRED': encodeBase64Json(envelope) });
            }
            replayGuard.add(verifiedX402.sigHash);
            extraHeaders['PAYMENT-RESPONSE'] = encodeBase64Json(settlement);
          }

          return jsonResponse({
            jsonrpc: '2.0', id,
            result: { content: [{ type: 'text', text: JSON.stringify(toolResult, null, 2) }] }
          }, 200, extraHeaders);
        }

        return jsonResponse({ jsonrpc: '2.0', id, error: { code: -32601, message: `Method not found: ${rpcMethod}` } }, 404);
      }

      return jsonResponse({ error: 'Not Found' }, 404);
    }
  };
}

export default createWorkerHandler();
