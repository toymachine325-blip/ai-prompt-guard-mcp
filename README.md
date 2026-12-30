# AI Prompt Guard & PII Redactor MCP

Deterministic, zero-LLM **1ms Prompt-Injection Firewall** (EN/JA, OWASP LLM01) and **Global / Japan PII & Secret Redactor** — built as a zero-dependency **Cloudflare Workers** ES Module with **MCP Streamable HTTP**, **Google A2A Agent Card**, and **x402 v2 (Base Mainnet USDC via PayAI)** + API-key hybrid billing.

## Live Production Endpoints

- **MCP Endpoint (Streamable HTTP)**: `https://ai-prompt-guard-mcp.souon-lab.workers.dev/mcp`
- **Landing Page**: https://ai-prompt-guard-mcp.souon-lab.workers.dev/
- **Google A2A Agent Card**: https://ai-prompt-guard-mcp.souon-lab.workers.dev/.well-known/agent.json
- **Official MCP Registry Metadata**: https://ai-prompt-guard-mcp.souon-lab.workers.dev/.well-known/mcp.json
- **AI-Readable Guide**: https://ai-prompt-guard-mcp.souon-lab.workers.dev/llms.txt
- **Health & x402 Status**: https://ai-prompt-guard-mcp.souon-lab.workers.dev/health

## Quick Connect (MCP Clients)

```json
{
  "mcpServers": {
    "ai-prompt-guard": {
      "url": "https://ai-prompt-guard-mcp.souon-lab.workers.dev/mcp"
    }
  }
}
```

## Tools

- **`get_guard_ruleset`** (FREE / 0 USDC)
  - Lists all OWASP LLM01 prompt-injection detectors and PII/secret patterns.
- **`scan_prompt_injection`** (`$0.02 USDC` via x402 or API key)
  - Detects EN/JA instruction overrides, delimiter/role spoofing, invisible Unicode Tag/Bidi/Zero-Width smuggling, Markdown exfiltration URLs, and Base64-hidden instruction blobs. Returns `SAFE | WARN | BLOCK`, riskScore, findings, and optional `sanitizedText`.
- **`redact_pii_and_secrets`** (`$0.02 USDC` via x402 or API key)
  - Redacts API keys (OpenAI, Anthropic, Google, GitHub, AWS, Stripe), PEM private keys, JWTs, Luhn-verified credit cards, Japan MyNumber (official Mod-11 check digit), emails, JP phone numbers, and IPv4s — never echoing raw secrets in findings.

## Local Test (Zero Dependencies)

```bash
node tests/test_guard_mcp.mjs
```

## License

MIT — Copyright (c) 2026 創音知能 (Souon Chinou)
