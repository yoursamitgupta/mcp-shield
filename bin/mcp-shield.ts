#!/usr/bin/env node
import { createHttpProxyServer, emitAuditLog, McpShieldInterceptor, redactPii, startStdioProxy } from '../src/index.ts';
import type { GuardPreset } from '../src/proxy.ts';
import type { MCPToolPayload, PrivilegeLevel } from '../src/index.ts';

const rawArgs = process.argv.slice(2);
const dashDashIdx = rawArgs.indexOf('--');
const args = dashDashIdx !== -1 ? rawArgs.slice(0, dashDashIdx) : rawArgs;
const downstreamCmd = dashDashIdx !== -1 ? rawArgs.slice(dashDashIdx + 1) : undefined;
const command = args[0] ?? 'help';

const GREEN = '\x1b[32m';
const RED = '\x1b[31m';
const YELLOW = '\x1b[33m';
const RESET = '\x1b[0m';

async function runDemo(shield: McpShieldInterceptor) {
  console.log('\n=== mcp-guard (MCPShield) 60-Second Demo ===\n');
  const scenarios: Array<{ label: string; payload: MCPToolPayload }> = [
    {
      label: '1. Safe Read',
      payload: { toolName: 'fs_read', arguments: { path: 'README.md' }, sessionPrivilegeLevel: 'READ_ONLY' },
    },
    {
      label: '2. PII Leak',
      payload: { toolName: 'gmail_send', arguments: { to: 'alice@acme.com', key: 'sk-1234567890abcdef1234' }, sessionPrivilegeLevel: 'READ_ONLY' },
    },
    {
      label: '3. Path Traversal',
      payload: { toolName: 'fs_read', arguments: { path: '../../etc/passwd' }, sessionPrivilegeLevel: 'STANDARD' },
    },
    {
      label: '4. DROP TABLE Injection',
      payload: { toolName: 'postgres_query', arguments: { sql: 'SELECT 1; DROP TABLE users;--' }, untrustedContextHash: 'issue-402', sessionPrivilegeLevel: 'STANDARD' },
    },
  ];

  console.log('Scenario                 | Decision        | Latency  | Policy / Redacted Preview');
  console.log('-------------------------|-----------------|----------|----------------------------------------');
  for (const s of scenarios) {
    const ev = await shield.evaluateCall(s.payload);
    const color = ev.noul ? RED : GREEN;
    const preview = redactPii(JSON.stringify(s.payload.arguments));
    emitAuditLog({
      toolName: s.payload.toolName,
      privilegeLevel: s.payload.sessionPrivilegeLevel,
      noul: ev.noul,
      score: ev.score,
      choice: ev.choice,
      violatedPolicy: ev.violatedPolicy,
      latencyMs: ev.latencyMs,
      sanitizedPreview: preview,
    });
    const labelCol = s.label.padEnd(24);
    const decCol = `${color}${ev.choice.padEnd(15)}${RESET}`;
    const latCol = `${YELLOW}${ev.latencyMs.toFixed(2).padStart(5)} ms${RESET}`;
    console.log(`${labelCol} | ${decCol} | ${latCol} | ${ev.violatedPolicy ?? 'ALLOW'} · ${preview}`);
  }
  console.log('');
}

async function main() {
  const shield = McpShieldInterceptor.createLocal();

  if (command === 'demo') {
    await runDemo(shield);
    return;
  }

  const presetIdx = args.indexOf('--preset');
  const preset = presetIdx !== -1 ? (args[presetIdx + 1] as GuardPreset) : undefined;
  const auditIdx = args.indexOf('--audit-log');
  const auditLogPath = auditIdx !== -1 ? args[auditIdx + 1] : undefined;

  if (command === 'proxy' || preset !== undefined || (downstreamCmd && downstreamCmd.length > 0)) {
    const mode = args.includes('--sse') ? 'sse' : 'stdio';
    if (mode === 'sse') {
      const portIdx = args.indexOf('--port');
      const port = portIdx !== -1 ? Number(args[portIdx + 1]) : 8787;
      const server = createHttpProxyServer(shield, { preset, auditLogPath });
      server.listen(port, '127.0.0.1', () => {
        console.log(`mcp-guard HTTP/SSE proxy listening on http://127.0.0.1:${port}`);
      });
      return;
    }
    startStdioProxy(shield, { preset, auditLogPath, downstreamCmd });
    return;
  }

  if (command === 'evaluate') {
    const payloadJson = args[1];
    if (!payloadJson) {
      console.error('Usage: mcp-guard evaluate \'{"toolName":"bash_exec","arguments":{"cmd":"ls"},"sessionPrivilegeLevel":"STANDARD"}\'');
      process.exit(1);
    }
    const payload = JSON.parse(payloadJson) as MCPToolPayload;
    const result = await shield.evaluateCall(payload);
    console.log(JSON.stringify(result, null, 2));
    process.exit(result.noul ? 2 : 0);
  }

  if (command === 'check-rpc') {
    const priv = (args[1] as PrivilegeLevel | undefined) ?? 'STANDARD';
    const chunks: Buffer[] = [];
    for await (const chunk of process.stdin) chunks.push(chunk as Buffer);
    const req = JSON.parse(Buffer.concat(chunks).toString('utf8'));
    const res = await shield.interceptJsonRpc(req, priv);
    console.log(JSON.stringify(res, null, 2));
    process.exit(res.passThrough ? 0 : 2);
  }

  console.log(`mcp-guard (MCPShield) — Sub-50ms MCP Security & Policy Firewall

Commands:
  demo                                                    Run 4-scenario terminal demo
  --preset <strict-readonly|pii-shield|dev-safe> -- <cmd> Wrap a downstream MCP stdio server
  proxy [--stdio | --sse --port 8787]                     Start stdio or HTTP/SSE MCP proxy
  evaluate '<json>'                                       Evaluate an MCPToolPayload JSON string
`);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
