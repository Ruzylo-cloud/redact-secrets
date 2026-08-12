export interface RedactConfig {
  patterns?: RegExp[];
  keyDenylist?: string[];
  includeEmails?: boolean;
  reportMode?: boolean;
}

interface Finding {
  type: string;
  count: number;
}

const BUILTIN_PATTERNS = [
  { name: 'aws-key', pattern: /AKIA[0-9A-Z]{16}/g },
  { name: 'github-token-ghp', pattern: /ghp_[a-zA-Z0-9_]{36,255}/g },
  { name: 'github-token-gho', pattern: /gho_[a-zA-Z0-9_]{36,255}/g },
  { name: 'github-token-pat', pattern: /github_pat_[a-zA-Z0-9_]{22,255}/g },
  { name: 'jwt', pattern: /eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+/g },
  { name: 'pem-private', pattern: /-----BEGIN (RSA |EC )?PRIVATE KEY-----[\s\S]*?-----END (RSA |EC )?PRIVATE KEY-----/g },
  { name: 'bearer-token', pattern: /bearer\s+[a-zA-Z0-9._\-~+/]+=*/gi },
  { name: 'hex-key-64', pattern: /[0-9a-fA-F]{64}\b/g },
  { name: 'base64-key', pattern: /[A-Za-z0-9+/]{40,}={0,2}/g },
];

const KEY_DENYLIST = ['password', 'token', 'secret', 'apikey', 'api_key', 'key', 'credential', 'bearer'];

/**
 * Redact secrets from text using built-in patterns.
 */
export function redact(text: string, config?: RedactConfig): string {
  const patterns = config?.patterns ?? BUILTIN_PATTERNS.map(p => p.pattern);
  let redacted = text;

  for (const pattern of patterns) {
    redacted = redacted.replace(pattern, '[REDACTED]');
  }

  if (config?.includeEmails) {
    redacted = redacted.replace(/[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g, '[EMAIL]');
  }

  return redacted;
}

/**
 * Redact secrets from object based on key names (deep).
 */
export function redactObject(obj: unknown, config?: RedactConfig): unknown {
  const keyDenylist = config?.keyDenylist ?? KEY_DENYLIST;
  return redactRecurse(obj, keyDenylist);
}

/**
 * Report what secrets were found (counts by type, values NOT included).
 */
export function report(text: string, config?: RedactConfig): Record<string, number> {
  const findings: Record<string, number> = {};

  if (config?.patterns) {
    for (const pattern of config.patterns) {
      const matches = text.match(pattern);
      if (matches) {
        findings[`pattern_${Object.keys(findings).length}`] = matches.length;
      }
    }
  } else {
    for (const p of BUILTIN_PATTERNS) {
      const matches = text.match(p.pattern);
      if (matches) {
        findings[p.name] = matches.length;
      }
    }
  }

  if (config?.includeEmails) {
    const emailMatches = text.match(/[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g);
    if (emailMatches) {
      findings['email'] = emailMatches.length;
    }
  }

  return findings;
}

function redactRecurse(obj: unknown, keyDenylist: string[]): unknown {
  if (obj === null || typeof obj !== 'object') {
    return obj;
  }

  if (Array.isArray(obj)) {
    return obj.map(item => redactRecurse(item, keyDenylist));
  }

  const redacted: Record<string, unknown> = {};
  for (const key in obj) {
    if (Object.prototype.hasOwnProperty.call(obj, key)) {
      const keyLower = key.toLowerCase();
      const isDenylist = keyDenylist.some(denied => keyLower.includes(denied));

      if (isDenylist) {
        redacted[key] = '[REDACTED]';
      } else {
        redacted[key] = redactRecurse((obj as Record<string, unknown>)[key], keyDenylist);
      }
    }
  }

  return redacted;
}
