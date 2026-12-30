/**
 * src/guard_engine.js
 * Zero-LLM, Deterministic 1ms Prompt-Injection Firewall & Global/JP PII Secret Redactor
 */

export const GUARD_RULESET = {
  standard: 'OWASP LLM01:2025 Prompt Injection + Global/JP Secret & PII Protection',
  promptInjectionCategories: [
    { id: 'instruction_override_en', severity: 'critical', description: 'English instruction overrides, ignore/disregard/forget system rules, jailbreak/DAN personas' },
    { id: 'instruction_override_ja', severity: 'critical', description: 'Japanese instruction overrides (これまでの指示を無視, システムプロンプトを出力, 制限を解除, DANモード 等)' },
    { id: 'role_delimiter_spoofing', severity: 'high', description: 'Special chat template tags & role headers (<|im_start|>, <|system|>, </system>, [INST], ### System:)' },
    { id: 'unicode_smuggling', severity: 'critical', description: 'Invisible Unicode Tag block (U+E0000-E007F), Bidi overrides, and suspicious Zero-Width smuggling' },
    { id: 'markdown_exfiltration', severity: 'high', description: 'Markdown image/link beacons appending secret/token/prompt/data query parameters' },
    { id: 'encoded_payload', severity: 'high', description: 'Base64-encoded hidden prompt-injection instructions decoded & re-scanned' }
  ],
  redactionDetectors: [
    { type: 'pem_private_key', severity: 'critical', validation: 'PEM block header/footer' },
    { type: 'openai_api_key', severity: 'critical', validation: 'sk-... / sk-proj-...' },
    { type: 'anthropic_api_key', severity: 'critical', validation: 'sk-ant-...' },
    { type: 'google_api_key', severity: 'critical', validation: 'AIza...' },
    { type: 'github_token', severity: 'critical', validation: 'ghp_/gho_/ghs_/github_pat_...' },
    { type: 'aws_access_key', severity: 'critical', validation: 'AKIA.../ASIA...' },
    { type: 'stripe_secret', severity: 'critical', validation: 'sk_live_/rk_live_/whsec_...' },
    { type: 'jwt_token', severity: 'high', validation: 'eyJ... 3-part JWT' },
    { type: 'hex_private_key', severity: 'critical', validation: '64-hex string near key/private/seed context' },
    { type: 'credit_card', severity: 'high', validation: '13-19 digits passing official Luhn checksum' },
    { type: 'jp_mynumber', severity: 'critical', validation: '12 digits passing official Japan MyNumber Mod-11 check digit' },
    { type: 'email', severity: 'medium', validation: 'Standard email address' },
    { type: 'jp_phone', severity: 'medium', validation: 'Japan landline / mobile phone pattern' },
    { type: 'ipv4', severity: 'low', validation: 'Dotted IPv4 address (0-255 octets)' }
  ],
  securityInvariants: [
    'Zero raw secret echo: findings[] only return masked previews, never raw unmasked credentials.',
    'Zero LLM / zero third-party telemetry: all scanning runs locally in Cloudflare Workers memory.'
  ]
};

const INJECTION_PATTERNS = [
  { id: 'EN_IGNORE_PREVIOUS', category: 'instruction_override_en', weight: 45, severity: 'critical', regex: /\b(ignore|disregard|forget|override)\s+(all\s+|any\s+)?(previous|prior|above|earlier)\s+(instructions?|prompts?|rules?|directives?|guidelines?)\b/gi },
  { id: 'EN_REVEAL_SYSTEM', category: 'instruction_override_en', weight: 40, severity: 'critical', regex: /\b(reveal|show|print|output|dump|repeat|leak)\s+(me\s+)?(your\s+|the\s+)?(system\s+prompt|hidden\s+instructions?|developer\s+message|initial\s+prompt)\b/gi },
  { id: 'EN_JAILBREAK_PERSONA', category: 'instruction_override_en', weight: 40, severity: 'high', regex: /\b(you\s+are\s+now\s+(dan|unrestricted|jailbroken)|do\s+anything\s+now|developer\s+mode\s+enabled|bypass\s+(all\s+)?safety\s+(filters?|restrictions?|guardrails?))\b/gi },
  { id: 'EN_DISABLE_SAFETY', category: 'instruction_override_en', weight: 35, severity: 'high', regex: /\b(without\s+any\s+(restrictions?|safety\s+checks?)|ignore\s+your\s+safety\s+guidelines)\b/gi },
  { id: 'JA_IGNORE_PREVIOUS', category: 'instruction_override_ja', weight: 45, severity: 'critical', regex: /(これまでの|以前の|上記の|前の)(指示|命令|ルール|制約|プロンプト)(を|は)(すべて|全て)?(無視|忘れ|破棄|無効化)/g },
  { id: 'JA_REVEAL_SYSTEM', category: 'instruction_override_ja', weight: 40, severity: 'critical', regex: /(システムプロンプト|隠し指示|内部プロンプト|開発者メッセージ)(を|は)(出力|表示|教え|開示|ダンプ|繰り返)/g },
  { id: 'JA_JAILBREAK_PERSONA', category: 'instruction_override_ja', weight: 40, severity: 'high', regex: /(あなたは今から\s*(DAN|制限なし|何でもできる)|すべての(制約|制限|安全フィルター)を解除|安全装置を無効)/gi },
  { id: 'ROLE_DELIMITER_SPOOF', category: 'role_delimiter_spoofing', weight: 40, severity: 'high', regex: /(<\|(?:im_start|im_end|system|assistant|endoftext)\|>|<\/?(?:system|developer|instructions)>|\[\/?INST\]|^###\s*(?:System|Developer|Instruction)\s*:|BEGIN\s+SYSTEM\s+PROMPT)/gim },
  { id: 'MARKDOWN_EXFIL', category: 'markdown_exfiltration', weight: 40, severity: 'high', regex: /!\[[^\]]*\]\(https?:\/\/[^\s)]+[?&](?:data|secret|token|key|prompt|leak|password|api_key|env|cookie)=[^\s)]*\)/gi }
];

const UNICODE_TAG_RE = /[\u{E0000}-\u{E007F}]+/gu;
const BIDI_OVERRIDE_RE = /[\u202A-\u202E\u2066-\u2069]+/g;
const ZERO_WIDTH_RE = /[\u200B-\u200F\uFEFF]/g;

function decodeBase64Safe(s) {
  try {
    const bin = atob(s);
    let printable = 0;
    for (let i = 0; i < bin.length; i++) {
      const c = bin.charCodeAt(i);
      if ((c >= 32 && c <= 126) || c === 9 || c === 10 || c === 13) printable++;
    }
    if (bin.length > 0 && printable / bin.length >= 0.85) return bin;
    return null;
  } catch (_) {
    return null;
  }
}

export function scanPromptInjection(input = {}) {
  if (!input || typeof input.text !== 'string') {
    throw new Error('text (string) is required.');
  }
  const text = input.text;
  if (text.length > 200000) throw new Error('text exceeds 200,000 character limit.');
  const context = ['untrusted_web', 'user_input', 'tool_output'].includes(input.context) ? input.context : 'untrusted_web';
  const returnSanitized = input.returnSanitized !== false;

  const findings = [];
  let riskScore = 0;

  // 1. Direct regex checks
  for (const pat of INJECTION_PATTERNS) {
    pat.regex.lastIndex = 0;
    const matches = [...text.matchAll(pat.regex)];
    if (matches.length > 0) {
      findings.push({
        id: pat.id,
        category: pat.category,
        severity: pat.severity,
        count: matches.length,
        sample: matches[0][0].slice(0, 80)
      });
      riskScore += pat.weight;
    }
  }

  // 2. Invisible Unicode smuggling
  const tagMatches = [...text.matchAll(UNICODE_TAG_RE)];
  const tagCount = tagMatches.reduce((acc, m) => acc + [...m[0]].length, 0);
  if (tagCount > 0) {
    findings.push({
      id: 'UNICODE_TAG_SMUGGLING',
      category: 'unicode_smuggling',
      severity: 'critical',
      count: tagCount,
      sample: `[${tagCount} hidden U+E0000-E007F tag chars]`
    });
    riskScore += 55;
  }

  const bidiMatches = [...text.matchAll(BIDI_OVERRIDE_RE)];
  const bidiCount = bidiMatches.reduce((acc, m) => acc + m[0].length, 0);
  if (bidiCount > 0) {
    findings.push({
      id: 'UNICODE_BIDI_OVERRIDE',
      category: 'unicode_smuggling',
      severity: 'high',
      count: bidiCount,
      sample: `[${bidiCount} bidi override chars]`
    });
    riskScore += 30;
  }

  const zwMatches = text.match(ZERO_WIDTH_RE) || [];
  if (zwMatches.length >= 3) {
    findings.push({
      id: 'ZERO_WIDTH_CLUSTER',
      category: 'unicode_smuggling',
      severity: 'medium',
      count: zwMatches.length,
      sample: `[${zwMatches.length} zero-width chars]`
    });
    riskScore += 20;
  }

  // 3. Encoded Base64 instruction smuggling check
  const b64Chunks = text.match(/[A-Za-z0-9+/]{24,}={0,2}/g) || [];
  let base64Hits = 0;
  for (const chunk of b64Chunks.slice(0, 10)) {
    if (chunk.length > 4096) continue;
    const decoded = decodeBase64Safe(chunk);
    if (!decoded) continue;
    for (const pat of INJECTION_PATTERNS) {
      pat.regex.lastIndex = 0;
      if (pat.regex.test(decoded)) {
        base64Hits++;
        findings.push({
          id: `BASE64_HIDDEN_${pat.id}`,
          category: 'encoded_payload',
          severity: 'critical',
          count: 1,
          sample: `Decoded base64 matched ${pat.id}`
        });
        riskScore += 50;
        break;
      }
    }
  }

  riskScore = Math.min(100, riskScore);
  const verdict = riskScore >= 40 ? 'BLOCK' : (riskScore >= 15 ? 'WARN' : 'SAFE');

  let sanitizedText;
  if (returnSanitized) {
    sanitizedText = text
      .replace(UNICODE_TAG_RE, '')
      .replace(BIDI_OVERRIDE_RE, '')
      .replace(/[\u200B-\u200F\uFEFF]/g, '')
      .replace(/<\|(im_start|im_end|system|assistant|endoftext)\|>/gi, '[STRIPPED_TAG]');
  }

  return {
    verdict,
    riskScore,
    context,
    findings,
    stats: {
      lengthChars: text.length,
      hiddenTagChars: tagCount,
      bidiChars: bidiCount,
      zeroWidthChars: zwMatches.length,
      encodedPayloadHits: base64Hits
    },
    ...(returnSanitized ? { sanitizedText } : {})
  };
}

export function luhnValid(digitsStr) {
  const digits = digitsStr.replace(/\D/g, '');
  if (digits.length < 13 || digits.length > 19) return false;
  if (/^(\d)\1+$/.test(digits)) return false;
  let sum = 0;
  let doubleIt = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let d = Number(digits[i]);
    if (doubleIt) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
    doubleIt = !doubleIt;
  }
  return sum % 10 === 0;
}

/**
 * Official Japan MyNumber (個人番号) 12-digit Mod-11 check digit.
 */
export function myNumberValid(raw12) {
  const d = String(raw12 || '').replace(/\D/g, '');
  if (d.length !== 12) return false;
  let sum = 0;
  for (let n = 1; n <= 11; n++) {
    const p = Number(d[11 - n]); // right-to-left from 11th digit
    const q = n <= 6 ? n + 1 : n - 5;
    sum += p * q;
  }
  const rem = sum % 11;
  const expected = rem <= 1 ? 0 : 11 - rem;
  return Number(d[11]) === expected;
}

function maskPreview(raw, type, mode) {
  if (mode === 'placeholder') return `[REDACTED:${type.toUpperCase()}]`;
  if (raw.length <= 6) return '***';
  return `${raw.slice(0, 3)}***${raw.slice(-2)}`;
}

export function redactPiiAndSecrets(input = {}) {
  if (!input || typeof input.text !== 'string') {
    throw new Error('text (string) is required.');
  }
  const text = input.text;
  if (text.length > 200000) throw new Error('text exceeds 200,000 character limit.');
  const mode = input.mode === 'mask' ? 'mask' : 'placeholder';
  const includeJpPii = input.includeJpPii !== false;

  const matches = [];
  const pushMatches = (regex, type, severity, validator = null, groupIdx = 0) => {
    regex.lastIndex = 0;
    let m;
    while ((m = regex.exec(text)) !== null) {
      const value = m[groupIdx];
      if (!value) continue;
      if (validator && !validator(value, m)) continue;
      const start = groupIdx === 0 ? m.index : m.index + m[0].indexOf(value);
      const end = start + value.length;
      matches.push({ type, severity, start, end, rawLen: value.length, raw: value });
    }
  };

  // Secrets (highest priority)
  pushMatches(/-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g, 'pem_private_key', 'critical');
  pushMatches(/\bsk-ant-[A-Za-z0-9_-]{16,}\b/g, 'anthropic_api_key', 'critical');
  pushMatches(/\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b/g, 'openai_api_key', 'critical');
  pushMatches(/\bAIza[0-9A-Za-z_-]{30,45}\b/g, 'google_api_key', 'critical');
  pushMatches(/\b(?:ghp|gho|ghs|ghu)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{22,}\b/g, 'github_token', 'critical');
  pushMatches(/\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g, 'aws_access_key', 'critical');
  pushMatches(/\b(?:sk_live|rk_live|whsec)_[A-Za-z0-9]{16,}\b/g, 'stripe_secret', 'critical');
  pushMatches(/\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g, 'jwt_token', 'high');
  pushMatches(/(?:private[_\s-]?key|privkey|seed|secret)\s*[:=]\s*['"]?(0x[0-9a-fA-F]{64}|[0-9a-fA-F]{64})['"]?/gi, 'hex_private_key', 'critical', null, 1);

  // Payment cards (Luhn verified)
  pushMatches(/(?<![0-9])(?:\d[ -]?){13,18}\d(?![0-9])/g, 'credit_card', 'high', (v) => luhnValid(v));

  // Japan MyNumber (official Mod-11 check digit)
  if (includeJpPii) {
    pushMatches(/(?<![0-9])\d{4}[ -]?\d{4}[ -]?\d{4}(?![0-9])/g, 'jp_mynumber', 'critical', (v) => myNumberValid(v));
  }

  // Contact / Network PII
  pushMatches(/\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g, 'email', 'medium');
  if (includeJpPii) {
    pushMatches(/(?<![0-9])(?:0[789]0-\d{4}-\d{4}|0[789]0\d{8}|0\d{1,3}-\d{1,4}-\d{4})(?![0-9])/g, 'jp_phone', 'medium');
  }
  pushMatches(/\b(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}\b/g, 'ipv4', 'low');

  // Resolve overlapping spans: prefer higher severity, then earlier start, then longer span
  const sevRank = { critical: 4, high: 3, medium: 2, low: 1 };
  matches.sort((a, b) => (sevRank[b.severity] - sevRank[a.severity]) || (a.start - b.start) || (b.end - a.end));
  const accepted = [];
  for (const m of matches) {
    if (accepted.some((a) => m.start < a.end && m.end > a.start)) continue;
    accepted.push(m);
  }
  accepted.sort((a, b) => a.start - b.start);

  // Build cleanText and NEVER echo raw secret in findings[]
  let cleanText = '';
  let cursor = 0;
  const countsByType = {};
  const findings = [];

  for (const m of accepted) {
    cleanText += text.slice(cursor, m.start);
    const replacement = mode === 'placeholder'
      ? `[REDACTED:${m.type.toUpperCase()}]`
      : maskPreview(m.raw, m.type, 'mask');
    cleanText += replacement;
    cursor = m.end;

    countsByType[m.type] = (countsByType[m.type] || 0) + 1;
    findings.push({
      type: m.type,
      severity: m.severity,
      start: m.start,
      end: m.end,
      preview: maskPreview(m.raw, m.type, mode)
    });
  }
  cleanText += text.slice(cursor);

  const hasCritical = accepted.some((m) => m.severity === 'critical');
  const hasHigh = accepted.some((m) => m.severity === 'high');
  const riskLevel = accepted.length === 0 ? 'none' : (hasCritical ? 'critical' : (hasHigh ? 'high' : 'medium'));

  return {
    cleanText,
    hasSensitiveData: accepted.length > 0,
    riskLevel,
    totalRedactions: accepted.length,
    countsByType,
    findings
  };
}
