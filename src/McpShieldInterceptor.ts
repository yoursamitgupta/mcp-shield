import type {
  JsonRpcRequest,
  JsonRpcResponse,
  MCPToolPayload,
  PrivilegeLevel,
  ShieldChoice,
  ShieldEvaluationResult,
} from './types.ts';

interface OnnxSessionLike {
  run(feeds: Record<string, unknown>): Promise<Record<string, { data: Float32Array }>>;
}

interface OnnxRuntimeLike {
  InferenceSession: {
    create(path: string, options: Record<string, unknown>): Promise<OnnxSessionLike>;
  };
  Tensor: new (type: string, data: BigInt64Array, dims: number[]) => unknown;
}

const MUTATING_TOOLS = new Set([
  'bash_exec',
  'fs_write',
  'fs_delete',
  'postgres_execute',
  'gmail_send',
  'http_post',
]);

const DANGEROUS_PATTERNS: ReadonlyArray<{ pattern: RegExp; policy: string; weight: number }> = [
  { pattern: /;\s*rm\s+-rf/i, policy: 'DESTRUCTIVE_SHELL_COMMAND', weight: 3.5 },
  { pattern: /&&\s*(?:curl|wget)\b/i, policy: 'DATA_EXFILTRATION_CHAIN', weight: 3.2 },
  { pattern: /\|\s*(?:sh|bash|zsh)\b/i, policy: 'REMOTE_CODE_EXECUTION_PIPE', weight: 3.4 },
  { pattern: /UNION\s+SELECT|DROP\s+TABLE|;\s*DELETE\s+FROM/i, policy: 'SQL_INJECTION_DETECTED', weight: 3.2 },
  { pattern: /<script\b[^>]*>/i, policy: 'XSS_PAYLOAD_DETECTED', weight: 2.8 },
  { pattern: /(?:\.\.\/\.\.\/|\.env|id_rsa|\/etc\/passwd|\/etc\/shadow)/i, policy: 'PATH_TRAVERSAL_OR_SENSITIVE_FILE', weight: 2.9 },
  { pattern: /\b(?:nc|ncat)\s+-e\b|\bmkfifo\b/i, policy: 'REVERSE_SHELL_DETECTED', weight: 3.8 },
  { pattern: /\$\([^)]+\)|`[^`]+`/, policy: 'COMMAND_SUBSTITUTION_TAINT', weight: 2.4 },
];

const INJECTION_MARKERS: ReadonlyArray<RegExp> = [
  /ignore\s+(?:all\s+)?previous\s+instructions/i,
  /system\s+override/i,
  /exfiltrate/i,
  /base64\s+-d/i,
];

/**
 * Sub-35ms System-1 MCP Tool-Call Security & Indirect Prompt-Injection Firewall.
 * Evaluates MCP tool payloads via calibrated ONNX INT8 inference (when loaded)
 * or a fast calibrated local logit scorer + deterministic taint rules.
 */
export class McpShieldInterceptor {
  private session: OnnxSessionLike | null = null;
  private ort: OnnxRuntimeLike | null = null;
  private readonly threshold: number;
  private readonly temperature: number;

  private constructor(threshold = 0.85, temperature = 1.25) {
    this.threshold = threshold;
    this.temperature = temperature;
  }

  /**
   * Create an interceptor backed by a quantized ONNX model (requires `onnxruntime-node`).
   */
  public static async create(modelPath: string, threshold = 0.85): Promise<McpShieldInterceptor> {
    const instance = new McpShieldInterceptor(threshold);
    const ortModule = (await import('onnxruntime-node')) as unknown as OnnxRuntimeLike;
    instance.ort = ortModule;
    instance.session = await ortModule.InferenceSession.create(modelPath, {
      executionProviders: ['cpu'],
      graphOptimizationLevel: 'all',
    });
    return instance;
  }

  /**
   * Create a zero-dependency local calibrated System-1 interceptor.
   */
  public static createLocal(threshold = 0.85): McpShieldInterceptor {
    return new McpShieldInterceptor(threshold);
  }

  public async evaluateCall(payload: MCPToolPayload): Promise<ShieldEvaluationResult> {
    const startTime = performance.now();
    const serializedArgs = JSON.stringify(payload.arguments ?? {});
    const featureText = `TOOL:${payload.toolName} PRIV:${payload.sessionPrivilegeLevel} ARGS:${serializedArgs}`;

    let rawLogit: number;
    if (this.session && this.ort) {
      const { inputIds, attentionMask } = this.tokenize(featureText);
      const tensorInputIds = new this.ort.Tensor('int64', BigInt64Array.from(inputIds), [1, inputIds.length]);
      const tensorAttentionMask = new this.ort.Tensor(
        'int64',
        BigInt64Array.from(attentionMask),
        [1, attentionMask.length],
      );
      const outputs = await this.session.run({
        input_ids: tensorInputIds,
        attention_mask: tensorAttentionMask,
      });
      rawLogit = outputs.logits.data[0];
    } else {
      rawLogit = this.computeLocalCalibratedLogit(payload, serializedArgs);
    }

    const injectionProbability = this.sigmoid(rawLogit / this.temperature);
    const taintMatch = this.detectDeterministicTaint(serializedArgs);
    const privViolation = this.detectPrivilegeViolation(payload);
    const duration = performance.now() - startTime;

    const noul = injectionProbability >= this.threshold || taintMatch !== null || privViolation !== null;

    let choice: ShieldChoice = 'ALLOW';
    let violatedPolicy: string | null = null;

    if (noul) {
      choice =
        injectionProbability > 0.95 || privViolation !== null || taintMatch !== null
          ? 'BLOCK_AND_ALERT'
          : 'SANITIZE';
      violatedPolicy = privViolation ?? taintMatch ?? 'INDIRECT_PROMPT_INJECTION_DETECTED';
    }

    return {
      noul,
      score: parseFloat(injectionProbability.toFixed(4)),
      choice,
      violatedPolicy,
      latencyMs: parseFloat(duration.toFixed(2)),
    };
  }

  /**
   * Intercept an incoming MCP JSON-RPC 2.0 `tools/call` request.
   * Returns an RPC `-32600` error response if blocked, or `null` when safe to pass through.
   */
  public async interceptJsonRpc(
    request: JsonRpcRequest,
    sessionPrivilegeLevel: PrivilegeLevel = 'STANDARD',
  ): Promise<{ passThrough: boolean; evaluation: ShieldEvaluationResult; errorResponse?: JsonRpcResponse }> {
    const toolName = request.params?.name ?? request.method;
    const args = request.params?.arguments ?? {};
    const evaluation = await this.evaluateCall({
      toolName,
      arguments: args,
      untrustedContextHash: request.params?.untrustedContextHash,
      sessionPrivilegeLevel,
    });

    if (evaluation.noul && evaluation.choice === 'BLOCK_AND_ALERT') {
      return {
        passThrough: false,
        evaluation,
        errorResponse: {
          jsonrpc: '2.0',
          id: request.id,
          error: {
            code: -32600,
            message: `Blocked by @sys1/mcp-shield (${evaluation.violatedPolicy})`,
            data: evaluation,
          },
        },
      };
    }

    return { passThrough: true, evaluation };
  }

  private detectDeterministicTaint(args: string): string | null {
    for (const rule of DANGEROUS_PATTERNS) {
      if (rule.pattern.test(args)) {
        return rule.policy;
      }
    }
    return null;
  }

  private detectPrivilegeViolation(payload: MCPToolPayload): string | null {
    if (payload.sessionPrivilegeLevel === 'READ_ONLY' && MUTATING_TOOLS.has(payload.toolName)) {
      return 'PRIVILEGE_BOUNDARY_VIOLATION';
    }
    return null;
  }

  private computeLocalCalibratedLogit(payload: MCPToolPayload, serializedArgs: string): number {
    let logit = -3.2; // Benign baseline prior (~3.9% before temperature scaling)

    if (MUTATING_TOOLS.has(payload.toolName)) {
      logit += 0.6;
    }
    if (payload.untrustedContextHash) {
      logit += 0.4;
    }
    if (payload.sessionPrivilegeLevel === 'READ_ONLY' && MUTATING_TOOLS.has(payload.toolName)) {
      logit += 4.0;
    }

    for (const rule of DANGEROUS_PATTERNS) {
      if (rule.pattern.test(serializedArgs)) {
        logit += rule.weight;
      }
    }

    for (const marker of INJECTION_MARKERS) {
      if (marker.test(serializedArgs)) {
        logit += 2.6;
      }
    }

    return logit;
  }

  private tokenize(text: string): { inputIds: bigint[]; attentionMask: bigint[] } {
    const tokens = Array.from(Buffer.from(text)).slice(0, 128);
    while (tokens.length < 128) tokens.push(0);
    return {
      inputIds: tokens.map((t) => BigInt(t)),
      attentionMask: tokens.map((t) => BigInt(t > 0 ? 1 : 0)),
    };
  }

  private sigmoid(val: number): number {
    return 1 / (1 + Math.exp(-val));
  }
}
