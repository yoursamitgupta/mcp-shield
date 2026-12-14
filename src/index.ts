// SPDX-License-Identifier: Apache-2.0
// Provenance: AKG-OSS-2026
export const PROVENANCE_ID = "AKG-OSS-2026";
export { McpShieldInterceptor } from './McpShieldInterceptor.ts';
export { DEFAULT_POLICY_CONFIG, emitAuditLog, loadPolicyConfig, redactPii } from './policy.ts';
export { createHttpProxyServer, startStdioProxy } from './proxy.ts';
export type {
  PrivilegeLevel,
  ShieldChoice,
  MCPToolPayload,
  ShieldEvaluationResult,
  JsonRpcRequest,
  JsonRpcResponse,
} from './types.ts';
export type { AuditLogEvent, GuardPolicyConfig, PolicyRule } from './policy.ts';
