import { appendFileSync, existsSync, readFileSync } from 'node:fs';
import type { PrivilegeLevel, ShieldEvaluationResult } from './types.ts';

export interface PolicyRule {
  id: string;
  pattern: string;
  flags?: string;
  action: 'BLOCK_AND_ALERT' | 'SANITIZE';
  weight?: number;
}

export interface GuardPolicyConfig {
  blockedToolsForReadOnly: string[];
  deniedTools: string[];
  rules: PolicyRule[];
  redactPii: boolean;
}

export const DEFAULT_POLICY_CONFIG: GuardPolicyConfig = {
  blockedToolsForReadOnly: ['bash_exec', 'fs_write', 'fs_delete', 'postgres_execute', 'gmail_send', 'http_post'],
  deniedTools: [],
  redactPii: true,
  rules: [
    { id: 'DESTRUCTIVE_SHELL_COMMAND', pattern: ';\\s*rm\\s+-rf', flags: 'i', action: 'BLOCK_AND_ALERT', weight: 3.5 },
    { id: 'DATA_EXFILTRATION_CHAIN', pattern: '&&\\s*(?:curl|wget)\\b', flags: 'i', action: 'BLOCK_AND_ALERT', weight: 3.2 },
    { id: 'SQL_DROP_OR_UNION', pattern: 'UNION\\s+SELECT|DROP\\s+TABLE|;\\s*DELETE\\s+FROM', flags: 'i', action: 'BLOCK_AND_ALERT', weight: 3.2 },
    { id: 'SENSITIVE_FILE_ACCESS', pattern: '(?:\\.env|id_rsa|/etc/passwd|/etc/shadow)', flags: 'i', action: 'BLOCK_AND_ALERT', weight: 2.9 },
  ],
};

const PII_REDACTORS: ReadonlyArray<{ pattern: RegExp; replacement: string }> = [
  { pattern: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g, replacement: '[REDACTED_EMAIL]' },
  { pattern: /\b(?:sk-[A-Za-z0-9]{16,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})\b/g, replacement: '[REDACTED_API_KEY]' },
  { pattern: /\b\d{3}-\d{2}-\d{4}\b/g, replacement: '[REDACTED_SSN]' },
  { pattern: /\b(?:\d[ -]*?){13,16}\b/g, replacement: '[REDACTED_CARD]' },
];

export function redactPii(input: string): string {
  let out = input;
  for (const r of PII_REDACTORS) {
    out = out.replace(r.pattern, r.replacement);
  }
  return out;
}

/**
 * Loads JSON or lightweight YAML policy config; falls back to zero-config defaults.
 */
export function loadPolicyConfig(configPath?: string): GuardPolicyConfig {
  if (!configPath || !existsSync(configPath)) {
    return DEFAULT_POLICY_CONFIG;
  }
  const raw = readFileSync(configPath, 'utf8').trim();
  if (raw.startsWith('{')) {
    return { ...DEFAULT_POLICY_CONFIG, ...(JSON.parse(raw) as Partial<GuardPolicyConfig>) };
  }
  // Lightweight key-list YAML support for zero-dependency enterprise environments
  const deniedTools: string[] = [];
  let inDenied = false;
  for (const line of raw.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (trimmed.startsWith('deniedTools:')) {
      inDenied = true;
      continue;
    }
    if (inDenied && trimmed.startsWith('- ')) {
      deniedTools.push(trimmed.slice(2).trim());
    } else if (trimmed && !trimmed.startsWith('#')) {
      inDenied = false;
    }
  }
  return { ...DEFAULT_POLICY_CONFIG, deniedTools };
}

export interface AuditLogEvent {
  timestamp: string;
  traceId: string;
  spanName: 'mcp.guard.evaluate';
  toolName: string;
  privilegeLevel: PrivilegeLevel;
  noul: boolean;
  score: number;
  choice: string;
  violatedPolicy: string | null;
  latencyMs: number;
  sanitizedPreview: string;
}

export function emitAuditLog(
  event: Omit<AuditLogEvent, 'timestamp' | 'spanName' | 'traceId'>,
  logFilePath?: string,
): AuditLogEvent {
  const fullEvent: AuditLogEvent = {
    timestamp: new Date().toISOString(),
    traceId: Math.random().toString(16).slice(2, 18).padEnd(16, '0'),
    spanName: 'mcp.guard.evaluate',
    ...event,
  };
  if (logFilePath) {
    appendFileSync(logFilePath, `${JSON.stringify(fullEvent)}\n`, 'utf8');
  }
  return fullEvent;
}
