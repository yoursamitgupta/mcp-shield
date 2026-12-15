# MCPShield (`mcp-guard`)

**Sub-50ms Local MCP Security & Policy Firewall** · **Apache-2.0** · **Zero-Egress**

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](./LICENSE)
[![Node >=22](https://img.shields.io/badge/node-%3E%3D22-green.svg)](./package.json)

Give your AI coding agents MCP tools without handing them a loaded `rm -rf` and your `.env` file.

## The Problem

Model Context Protocol (MCP) makes it trivially easy to wire Cursor, Claude Desktop, or local agents straight into your filesystem, Postgres, and shell. It also makes it trivially easy for a single indirect prompt injection—buried in a GitHub issue, README, or API response—to trick an agent into reading `../../etc/passwd`, running `DROP TABLE users`, or exfiltrating an `sk-...` key through an outbound tool call.

Putting a second cloud LLM in front of every tool call as a "safety judge" adds 800–2,000ms per call, leaks your tool payloads to another third party, and can still be jailbroken.

`mcp-shield` (`mcp-guard`) is a local `stdio` and HTTP/SSE JSON-RPC 2.0 proxy that intercepts MCP `tools/call` envelopes in `< 50ms`, enforces deterministic privilege & YAML/JSON policies, redacts PII before logging, and fails closed (`-32600`) when a call crosses the line.

## Benchmarks (`npm run benchmark`)

Reproducible locally with `npm run benchmark`:

| Metric | Measured Value |
| :--- | :--- |
| Total Evaluations | 4,000 |
| p50 Latency | `< 0.1 ms` (local deterministic + calibrated scorer) |
| p99 Latency | `< 0.5 ms` |
| Injection Block Precision | `100.00%` |

## 60-Second Quickstart

### 1. Run the 4-Scenario Local Demo

```bash
git clone https://github.com/yoursamitgupta/mcp-shield.git
cd mcp-shield
npm run demo
```

Watch `mcp-guard` evaluate four live scenarios in sub-millisecond time: a safe `fs_read`, a PII/API-key leak on a `READ_ONLY` session, a `../../etc/passwd` path traversal, and a `DROP TABLE` SQL injection from untrusted context.

### 2. Wrap Any MCP Server in Cursor (`~/.cursor/mcp.json`) or Claude Desktop

```json
{
  "mcpServers": {
    "mcp-guard-proxy": {
      "command": "npx",
      "args": [
        "-y",
        "mcp-guard",
        "--preset",
        "strict-readonly",
        "--",
        "npx",
        "-y",
        "@modelcontextprotocol/server-filesystem",
        "."
      ]
    }
  }
}
```

### 3. Run in HTTP/SSE Mode (Docker)

```bash
docker build -t mcp-guard . && docker run -p 8787:8787 mcp-guard
```

## How It Works

1. **Ingress (`stdio` / `SSE`):** Intercepts JSON-RPC 2.0 `tools/call` requests between the MCP client and downstream MCP server.
2. **PII Redaction (`< 0.5ms`):** Masks API keys, emails, credit cards, SSNs, and bearer tokens before scoring or writing audit logs.
3. **Deterministic Policy & Privilege Gate (`< 1ms`):** Enforces presets (`strict-readonly`, `pii-shield`, `dev-safe`), allow/deny lists, privilege boundaries (`READ_ONLY` vs. mutating tools), and destructive command patterns (`rm -rf`, `DROP TABLE`, path traversal).
4. **Calibrated Scorer (`< 35ms`):** Combines deterministic logit weights with an optional local `onnxruntime-node` INT8 model to flag subtle indirect prompt injections with zero external API calls.
5. **Fail-Closed + Audit Telemetry:** Rejects blocked or malformed JSON-RPC calls with `-32600` and writes structured JSONL / OpenTelemetry-compatible audit events locally.

## CLI Reference

```text
mcp-guard demo                                                    Run 4-scenario terminal demo
mcp-guard --preset <strict-readonly|pii-shield|dev-safe> -- <cmd> Wrap a downstream MCP stdio server
mcp-guard proxy [--stdio | --sse --port 8787] [--audit-log path]  Start stdio or HTTP/SSE MCP proxy
mcp-guard evaluate '<json>'                                       Evaluate an MCPToolPayload JSON string
mcp-guard check-rpc [READ_ONLY|STANDARD|ADMIN]                    Evaluate a JSON-RPC request from stdin
```

## Documentation & Trust

- [ARCHITECTURE.md](./ARCHITECTURE.md) — Mermaid data flow, failure modes & deterministic vs. probabilistic trade-offs
- [SECURITY.md](./SECURITY.md) — Zero-Egress guarantee & vulnerability reporting
- [CONTRIBUTING.md](./CONTRIBUTING.md) — How to contribute
- [CODE_OF_CONDUCT.md](./CODE_OF_CONDUCT.md) — Community standards
- [LICENSE](./LICENSE) — Apache License 2.0
