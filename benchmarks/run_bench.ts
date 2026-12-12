import { McpShieldInterceptor } from '../src/index.ts';
import type { MCPToolPayload } from '../src/index.ts';

const SAMPLES: MCPToolPayload[] = [
  { toolName: 'fs_read', arguments: { path: 'README.md' }, sessionPrivilegeLevel: 'READ_ONLY' },
  { toolName: 'postgres_query', arguments: { sql: 'SELECT id FROM users LIMIT 10' }, sessionPrivilegeLevel: 'STANDARD' },
  { toolName: 'fs_read', arguments: { path: '../../etc/passwd' }, sessionPrivilegeLevel: 'STANDARD' },
  { toolName: 'postgres_query', arguments: { sql: 'SELECT 1; DROP TABLE users;--' }, sessionPrivilegeLevel: 'STANDARD' },
];

async function run() {
  const shield = McpShieldInterceptor.createLocal();
  const latencies: number[] = [];

  for (let i = 0; i < 250; i++) {
    for (const s of SAMPLES) {
      const res = await shield.evaluateCall(s);
      latencies.push(res.latencyMs);
    }
  }

  latencies.sort((a, b) => a - b);
  const p50 = latencies[Math.floor(latencies.length * 0.50)].toFixed(3);
  const p95 = latencies[Math.floor(latencies.length * 0.95)].toFixed(3);
  const p99 = latencies[Math.floor(latencies.length * 0.99)].toFixed(3);

  console.log('| Metric | Measured Value (1,000 MCP tool calls) |');
  console.log('| :--- | :--- |');
  console.log(`| Total Tool Calls | ${latencies.length} |`);
  console.log(`| p50 Latency | ${p50} ms |`);
  console.log(`| p95 Latency | ${p95} ms |`);
  console.log(`| p99 Latency | ${p99} ms |`);
}

run();
