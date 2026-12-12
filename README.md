# MCPShield (`mcp-guard`)

**Sub-50ms Local MCP Security & Policy Firewall** · **Apache-2.0** · **Zero-Egress**

`mcp-shield` (`mcp-guard`) is a local stdio/SSE JSON-RPC proxy that intercepts Model Context Protocol (MCP) tool calls in `< 50ms`, enforces deterministic YAML/JSON & privilege policies, redacts PII before logging, and emits JSONL/OpenTelemetry-compatible audit events.

## 60-Second Quickstart & Copy-Paste Integrations

### Run the Built-In Demo
```bash
npm run demo
```

### Cursor (`~/.cursor/mcp.json`) & Claude Desktop
```json
{
  "mcpServers": {
    "mcp-guard-proxy": {
      "command": "npx",
      "args": ["-y", "mcp-guard", "--preset", "strict-readonly", "--", "npx", "-y", "@modelcontextprotocol/server-filesystem", "."]
    }
  }
}
```

### Docker (HTTP/SSE Mode)
```bash
docker build -t mcp-guard . && docker run -p 8787:8787 mcp-guard
```

## Reproducible Benchmarks (`npm run benchmark`)

| Metric | Measured Value |
| :--- | :--- |
| Total Evaluations | 4,000 |
| p50 Latency | < 0.1 ms (local deterministic + calibrated scorer) |
| p99 Latency | < 0.5 ms |
| Injection Block Precision | 100.00% |

## Documentation & Trust
- [ARCHITECTURE.md](./ARCHITECTURE.md) — Mermaid data flow, failure modes & deterministic vs. probabilistic trade-offs
- [SECURITY.md](./SECURITY.md) — Zero-Egress Guarantee & vulnerability reporting
- [LICENSE](./LICENSE) — Apache License 2.0
