# Security Policy & Zero-Egress Guarantee

## Zero-Egress Guarantee
`mcp-shield` (`mcp-guard`) is engineered for **100% local / in-VPC execution**:
- **Zero external network calls:** No telemetry, no analytics, no remote policy lookups, and no cloud LLM calls during evaluation.
- **Zero credential retention:** PII redaction runs in-memory before any audit log entry is emitted to local JSONL or stdout.
- **Deterministic fail-closed defaults:** When a security boundary is violated (`noul === true`), JSON-RPC calls are rejected locally with `-32600` before reaching downstream MCP tool servers.

## Supported Versions
| Version | Supported |
| :--- | :--- |
| `0.1.x` | Yes |

## Reporting a Vulnerability
Please report security vulnerabilities privately to **32707843+yoursamitgupta@users.noreply.github.com** with reproduction steps and affected version. We acknowledge reports within 48 hours and provide remediation guidance prior to public disclosure.
