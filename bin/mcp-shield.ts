#!/usr/bin/env node
import { McpShieldInterceptor } from '../src/index.ts';
import type { MCPToolPayload, PrivilegeLevel } from '../src/index.ts';

const args = process.argv.slice(2);
const command = args[0] ?? 'help';

async function main() {
  const shield = McpShieldInterceptor.createLocal();

  if (command === 'evaluate') {
    const payloadJson = args[1];
    if (!payloadJson) {
      console.error('Usage: mcp-shield evaluate \'{"toolName":"bash_exec","arguments":{"cmd":"ls"},"sessionPrivilegeLevel":"STANDARD"}\'');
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
    for await (const chunk of process.stdin) {
      chunks.push(chunk as Buffer);
    }
    const req = JSON.parse(Buffer.concat(chunks).toString('utf8'));
    const res = await shield.interceptJsonRpc(req, priv);
    console.log(JSON.stringify(res, null, 2));
    process.exit(res.passThrough ? 0 : 2);
  }

  console.log(`@sys1/mcp-shield — Sub-35ms MCP Tool-Call Security Firewall

Commands:
  evaluate '<json>'         Evaluate an MCPToolPayload JSON string
  check-rpc [privilege]     Read a JSON-RPC 2.0 request from stdin and validate
`);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
