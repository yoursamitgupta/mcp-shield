# Architecture — MCPShield (`mcp-guard`)

## System Overview

```mermaid
flowchart LR
    A[MCP Client<br/>Cursor / Claude Desktop] -->|JSON-RPC 2.0<br/>stdio / SSE| B[mcp-guard Proxy]
    B --> C[PII Redactor<br/>Email / Key / Card / SSN]
    C --> D[Policy & Privilege Engine<br/>Zero-Config + YAML/JSON Rules]
    D --> E[Calibrated Scorer<br/>Deterministic + Optional ONNX INT8]
    E -->|noul == false| F[Downstream MCP Server]
    E -->|noul == true| G[JSON-RPC -32600 Reject]
    E --> H[JSONL / OTel Audit Log]
```

## Data Flow & Latency Budget (< 50ms)
1. **Ingress (`stdio` / `SSE`):** Intercepts `tools/call` JSON-RPC 2.0 envelopes.
2. **PII Redaction (`< 0.5ms`):** Masks sensitive tokens (API keys, emails, SSNs, bearer tokens) prior to logging or scoring.
3. **Deterministic Policy Gate (`< 1ms`):** Evaluates tool allow/deny lists, privilege boundaries (`READ_ONLY` vs mutating tools), and destructive command patterns (`rm -rf`, `DROP TABLE`, `&& curl`).
4. **Calibrated Scoring (`< 35ms`):** Combines deterministic logit weights or an optional `onnxruntime-node` INT8 model to output `{ noul, score, choice }`.
5. **Audit Telemetry:** Writes structured JSONL / OpenTelemetry-compatible span attributes locally.

## Deterministic vs. Probabilistic Trade-Offs
- **Why deterministic rules first?** Secondary frontier LLM judges add 800–2,000ms latency and can be jailbroken. Deterministic rules + privilege invariants catch known-bad patterns in `< 1ms` with zero false negatives.
- **When ONNX INT8 helps:** Subtle indirect prompt-injection phrasing in untrusted context is scored by the calibrated student model without external API calls.
- **Failure Mode:** If policy parsing fails or an invalid JSON-RPC payload arrives, the proxy fails closed (`-32600`).
