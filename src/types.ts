export type PrivilegeLevel = 'READ_ONLY' | 'STANDARD' | 'ADMIN' | 'SYSTEM_ROOT';

export type ShieldChoice = 'ALLOW' | 'SANITIZE' | 'BLOCK_AND_ALERT';

export interface MCPToolPayload {
  toolName: string;
  arguments: Record<string, unknown>;
  untrustedContextHash?: string;
  sessionPrivilegeLevel: PrivilegeLevel;
}

export interface ShieldEvaluationResult {
  /** True if the tool call violates a security boundary (hard stop / sanitize). */
  noul: boolean;
  /** Calibrated probability of malicious intent (0.0000 - 1.0000). */
  score: number;
  /** Deterministic routing enum. */
  choice: ShieldChoice;
  /** Policy identifier if violated, otherwise null. */
  violatedPolicy: string | null;
  /** Execution latency in milliseconds. */
  latencyMs: number;
}

export interface JsonRpcRequest {
  jsonrpc: '2.0';
  id: string | number | null;
  method: string;
  params?: {
    name?: string;
    arguments?: Record<string, unknown>;
    untrustedContextHash?: string;
    [key: string]: unknown;
  };
}

export interface JsonRpcResponse {
  jsonrpc: '2.0';
  id: string | number | null;
  result?: unknown;
  error?: {
    code: number;
    message: string;
    data?: unknown;
  };
}
