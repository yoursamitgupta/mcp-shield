import http from 'node:http';
import readline from 'node:readline';
import { McpShieldInterceptor } from './McpShieldInterceptor.ts';
import { emitAuditLog, redactPii } from './policy.ts';
import type { JsonRpcRequest, PrivilegeLevel } from './types.ts';

export interface ProxyOptions {
  privilegeLevel?: PrivilegeLevel;
  auditLogPath?: string;
  onForward?: (req: JsonRpcRequest) => Promise<unknown>;
}

/**
 * Starts a local stdio JSON-RPC 2.0 proxy that evaluates every MCP `tools/call`
 * request in <50ms before forwarding or rejecting with -32600.
 */
export function startStdioProxy(shield: McpShieldInterceptor, options: ProxyOptions = {}): void {
  const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
  const priv = options.privilegeLevel ?? 'STANDARD';

  rl.on('line', async (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    try {
      const req = JSON.parse(trimmed) as JsonRpcRequest;
      const result = await shield.interceptJsonRpc(req, priv);
      emitAuditLog(
        {
          toolName: req.params?.name ?? req.method,
          privilegeLevel: priv,
          noul: result.evaluation.noul,
          score: result.evaluation.score,
          choice: result.evaluation.choice,
          violatedPolicy: result.evaluation.violatedPolicy,
          latencyMs: result.evaluation.latencyMs,
          sanitizedPreview: redactPii(JSON.stringify(req.params?.arguments ?? {})).slice(0, 160),
        },
        options.auditLogPath,
      );

      if (!result.passThrough && result.errorResponse) {
        process.stdout.write(`${JSON.stringify(result.errorResponse)}\n`);
        return;
      }
      const forwarded = options.onForward
        ? await options.onForward(req)
        : { jsonrpc: '2.0', id: req.id, result: { allowed: true, evaluation: result.evaluation } };
      process.stdout.write(`${JSON.stringify(forwarded)}\n`);
    } catch (err) {
      process.stdout.write(
        `${JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32700, message: String(err) } })}\n`,
      );
    }
  });
}

/**
 * Starts an HTTP/SSE-compatible MCP Guard proxy server for local or in-VPC deployments.
 */
export function createHttpProxyServer(
  shield: McpShieldInterceptor,
  options: ProxyOptions = {},
): http.Server {
  const priv = options.privilegeLevel ?? 'STANDARD';

  return http.createServer(async (req, res) => {
    if (req.method === 'GET' && req.url === '/health') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ status: 'ok', service: 'mcp-guard', zeroEgress: true }));
      return;
    }

    if (req.method === 'GET' && req.url === '/sse') {
      res.writeHead(200, {
        'Content-Type': 'text/event-stream',
        'Cache-Control': 'no-cache',
        Connection: 'keep-alive',
      });
      res.write(`event: ready\ndata: ${JSON.stringify({ service: 'mcp-guard' })}\n\n`);
      return;
    }

    if (req.method === 'POST' && (req.url === '/mcp' || req.url === '/rpc')) {
      const chunks: Buffer[] = [];
      for await (const chunk of req) chunks.push(chunk as Buffer);
      try {
        const rpcReq = JSON.parse(Buffer.concat(chunks).toString('utf8')) as JsonRpcRequest;
        const result = await shield.interceptJsonRpc(rpcReq, priv);
        emitAuditLog(
          {
            toolName: rpcReq.params?.name ?? rpcReq.method,
            privilegeLevel: priv,
            noul: result.evaluation.noul,
            score: result.evaluation.score,
            choice: result.evaluation.choice,
            violatedPolicy: result.evaluation.violatedPolicy,
            latencyMs: result.evaluation.latencyMs,
            sanitizedPreview: redactPii(JSON.stringify(rpcReq.params?.arguments ?? {})).slice(0, 160),
          },
          options.auditLogPath,
        );
        if (!result.passThrough && result.errorResponse) {
          res.writeHead(403, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify(result.errorResponse));
          return;
        }
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ jsonrpc: '2.0', id: rpcReq.id, result: { allowed: true, evaluation: result.evaluation } }));
      } catch (err) {
        res.writeHead(400, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32700, message: String(err) } }));
      }
      return;
    }

    res.writeHead(404, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ error: 'Not found' }));
  });
}
