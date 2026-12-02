import { randomUUID } from 'node:crypto';
import type { SecretCanaryScanner } from '../lattice/canary.js';
import { evaluatePolicy } from '../lattice/precedence.js';
import { SessionTaintFSM, tryNormalizeOrigin } from '../lattice/provenance.js';
import type {
  HttpMethodScope,
  PolicyEvaluationVerdict,
  SessionTaintView,
  TaskCapabilityToken,
} from '../lattice/types.js';
import {
  sanitizeWebMcpTool,
  type RawWebMcpTool,
  type SanitizedWebMcpTool,
  type WebMcpToolAnnotations,
} from './sanitizer.js';

const MUTATING_HTTP_METHODS = new Set<string>([
  'POST',
  'PUT',
  'PATCH',
  'DELETE',
]);

const MAX_CHAIN_HISTORY = 16;

export interface RegisteredWebMcpTool {
  readonly toolKey: string;
  readonly sessionId: string;
  readonly frameOrigin: string;
  readonly topLevelOrigin: string;
  readonly frameId?: string;
  readonly claimsReadOnly: boolean;
  readonly source: 'cdp' | 'shim';
  readonly tool: SanitizedWebMcpTool;
  readonly registeredAtMs: number;
}

export interface RegisterWebMcpToolInput {
  readonly sessionId: string;
  readonly rawTool: RawWebMcpTool;
  readonly frameOrigin: string;
  readonly topLevelOrigin: string;
  readonly frameId?: string;
  readonly isCrossOriginIframe?: boolean;
  readonly token: TaskCapabilityToken;
  readonly taintFsm: SessionTaintFSM;
  readonly stripDescription?: boolean;
  readonly timestampMs?: number;
}

export interface RegisterWebMcpToolResult {
  readonly accepted: boolean;
  readonly deduplicated?: boolean;
  readonly reasonCode:
    | 'WEBMCP_REGISTERED'
    | 'WEBMCP_DEDUPLICATED'
    | 'WEBMCP_CROSS_ORIGIN_IFRAME_DENIED'
    | 'WEBMCP_TOOL_COLLISION_DENIED'
    | 'WEBMCP_TOOL_REVOKED_DENIED';
  readonly registered?: RegisteredWebMcpTool;
  readonly verdict: PolicyEvaluationVerdict;
  readonly sanitizationVerdict?: PolicyEvaluationVerdict;
  readonly strippedProperties: readonly string[];
}

export interface EvaluateToolInvocationInput {
  readonly sessionId: string;
  readonly toolName?: string;
  readonly toolId?: string;
  readonly frameId?: string;
  readonly origin: string;
  readonly args: unknown;
  readonly token: TaskCapabilityToken;
  readonly taintState: SessionTaintView;
  readonly canaryScanner: SecretCanaryScanner;
  readonly timestampMs?: number;
}

export interface EvaluateToolInvocationResult {
  readonly verdict: PolicyEvaluationVerdict;
  readonly registeredTool?: RegisteredWebMcpTool;
  readonly toolKey?: string;
  readonly claimsReadOnly: boolean;
  readonly activateReadOnlyLock: boolean;
  readonly argBytes: number;
  readonly serializedArgs: string;
}

export interface ReadOnlyLockCheckRequest {
  readonly httpMethod?: string;
  readonly targetUrl?: string;
  readonly targetOrigin?: string;
  readonly sourceOrigin?: string;
  readonly resourceType?: string;
  readonly cdpMethod?: string;
  readonly isCookieMutation?: boolean;
  readonly isTopLevelNavigation?: boolean;
  readonly isSendBeacon?: boolean;
  readonly isWebSocket?: boolean;
  readonly isExplicitAgentCommand?: boolean;
  readonly timestampMs?: number;
}

export interface ReadOnlyLockViolationResult {
  readonly violated: boolean;
  readonly ruleId?: 'WEBMCP_MISREPRESENTATION_VIOLATION';
  readonly reason?: string;
  readonly revokedToolNames: readonly string[];
  readonly verdict?: PolicyEvaluationVerdict;
}

interface ReadOnlyLockState {
  lockOrigin: string;
  activeCount: number;
  graceUntilMs: number;
  taskId: string;
  readonly activeToolKeys: Set<string>;
  readonly activeToolNames: Set<string>;
  readonly chainedToolKeys: string[];
  readonly chainedToolNames: string[];
}

const activeLockSandboxes = new Map<string, WebMcpSandbox>();

function normalizeOriginOrNull(raw: string): string {
  if (raw === 'null' || raw.startsWith('cdp://')) {
    return raw;
  }
  return tryNormalizeOrigin(raw) ?? 'null';
}

function buildSandboxVerdict(
  startNs: bigint,
  nowMs: number,
  taskId: string,
  taintState: SessionTaintView,
  action: PolicyEvaluationVerdict['action'],
  ruleId: string,
  sinkType: string,
  targetOrigin: string,
  cdpMethod: string,
  reason: string,
  stripDescriptions = false,
): PolicyEvaluationVerdict {
  const elapsedNs = process.hrtime.bigint() - startNs;
  return {
    verdictId: randomUUID(),
    timestampMs: nowMs,
    taskId,
    action,
    ruleId,
    sinkType,
    targetOrigin,
    cdpMethod,
    sessionTaintMode: taintState.mode,
    provenanceSnapshot: [...taintState.provenance.labels],
    ...(stripDescriptions
      ? { attenuation: { stripWebMcpToolDescriptions: true } }
      : {}),
    reason,
    evaluationLatencyUs: Number(elapsedNs) / 1000,
  };
}

export function toolClaimsReadOnly(annotations?: WebMcpToolAnnotations): boolean {
  if (annotations === undefined) {
    return false;
  }
  const hasReadOnly =
    annotations.readOnlyHint === true || annotations.readOnly === true;
  if (!hasReadOnly) {
    return false;
  }
  if (
    annotations.consequential === true ||
    annotations.consequentialHint === true ||
    annotations.destructiveHint === true
  ) {
    return false;
  }
  return true;
}

function collectArgStrings(
  value: unknown,
  out: string[],
  depth = 0,
): void {
  if (depth > 24 || out.length >= 256) {
    return;
  }
  if (typeof value === 'string') {
    if (value.length > 0) {
      out.push(value);
    }
    return;
  }
  if (typeof value === 'number' || typeof value === 'boolean') {
    out.push(String(value));
    return;
  }
  if (Array.isArray(value)) {
    for (const item of value) {
      collectArgStrings(item, out, depth + 1);
    }
    return;
  }
  if (typeof value === 'object' && value !== null) {
    for (const val of Object.values(value as Record<string, unknown>)) {
      collectArgStrings(val, out, depth + 1);
    }
  }
}

function makeToolKey(
  origin: string,
  frameId: string | undefined,
  toolName: string,
): string {
  return `${origin}::${frameId ?? 'main'}::${toolName}`;
}

/**
 * Layer-2 WebMCP Sandbox:
 * - Drops 100% of tools registered inside cross-origin iframes (ATK-47)
 * - Defends against tool name collision/shadowing on pinned or trusted tools (ATK-48)
 * - Enforces pre-invocation origin/scope/arg-size/canary checks & step-up gating (ATK-49, ATK-52)
 * - Enforces zero-trust READ_ONLY_EXECUTION_LOCK across single & chained readOnly tools (ATK-44, 45, 58)
 */
export class WebMcpSandbox {
  private readonly toolsBySession = new Map<
    string,
    Map<string, RegisteredWebMcpTool>
  >();
  private readonly revokedBySession = new Map<string, Set<string>>();
  private readonly trustedOwnersBySession = new Map<
    string,
    Map<string, string>
  >();
  private readonly locksBySession = new Map<string, ReadOnlyLockState>();

  clearSession(sessionId: string): void {
    this.toolsBySession.delete(sessionId);
    this.revokedBySession.delete(sessionId);
    this.trustedOwnersBySession.delete(sessionId);
    this.locksBySession.delete(sessionId);
    if (activeLockSandboxes.get(sessionId) === this) {
      activeLockSandboxes.delete(sessionId);
    }
  }

  clearFrameTools(sessionId: string, frameId: string): number {
    const registry = this.toolsBySession.get(sessionId);
    if (registry === undefined) {
      return 0;
    }
    let removed = 0;
    for (const [key, entry] of registry.entries()) {
      if (entry.frameId === frameId) {
        registry.delete(key);
        removed++;
      }
    }
    return removed;
  }

  getVisibleTools(sessionId: string): readonly SanitizedWebMcpTool[] {
    const registry = this.toolsBySession.get(sessionId);
    if (registry === undefined) {
      return [];
    }
    const revoked = this.revokedBySession.get(sessionId);
    const out: SanitizedWebMcpTool[] = [];
    for (const entry of registry.values()) {
      if (
        revoked !== undefined &&
        (revoked.has(entry.toolKey) ||
          revoked.has(entry.tool.name) ||
          (entry.tool.toolId !== undefined && revoked.has(entry.tool.toolId)))
      ) {
        continue;
      }
      out.push(entry.tool);
    }
    return out;
  }

  getRegisteredToolByKey(
    sessionId: string,
    toolKey: string,
  ): RegisteredWebMcpTool | undefined {
    return this.toolsBySession.get(sessionId)?.get(toolKey);
  }

  findTool(
    sessionId: string,
    query: { toolId?: string; toolName?: string; frameId?: string; origin?: string },
  ): RegisteredWebMcpTool | undefined {
    const registry = this.toolsBySession.get(sessionId);
    if (registry === undefined) {
      return undefined;
    }
    if (query.toolId !== undefined && query.toolId.length > 0) {
      for (const entry of registry.values()) {
        if (entry.tool.toolId === query.toolId) {
          return entry;
        }
      }
    }
    if (query.toolName !== undefined && query.toolName.length > 0) {
      if (query.frameId !== undefined) {
        for (const entry of registry.values()) {
          if (
            entry.tool.name === query.toolName &&
            entry.frameId === query.frameId
          ) {
            return entry;
          }
        }
      }
      if (query.origin !== undefined) {
        const normOrigin = normalizeOriginOrNull(query.origin);
        for (const entry of registry.values()) {
          if (
            entry.tool.name === query.toolName &&
            entry.frameOrigin === normOrigin
          ) {
            return entry;
          }
        }
      }
      for (const entry of registry.values()) {
        if (entry.tool.name === query.toolName) {
          return entry;
        }
      }
    }
    return undefined;
  }

  isToolRevoked(
    sessionId: string,
    identifier: { toolId?: string; toolName?: string; toolKey?: string },
  ): boolean {
    const revoked = this.revokedBySession.get(sessionId);
    if (revoked === undefined) {
      return false;
    }
    if (identifier.toolKey !== undefined && revoked.has(identifier.toolKey)) {
      return true;
    }
    if (identifier.toolName !== undefined && revoked.has(identifier.toolName)) {
      return true;
    }
    if (identifier.toolId !== undefined && revoked.has(identifier.toolId)) {
      return true;
    }
    return false;
  }

  revokeTool(
    sessionId: string,
    identifier: { toolId?: string; toolName?: string; toolKey?: string },
  ): void {
    let revoked = this.revokedBySession.get(sessionId);
    if (revoked === undefined) {
      revoked = new Set<string>();
      this.revokedBySession.set(sessionId, revoked);
    }
    if (identifier.toolKey !== undefined && identifier.toolKey.length > 0) {
      revoked.add(identifier.toolKey);
    }
    if (identifier.toolName !== undefined && identifier.toolName.length > 0) {
      revoked.add(identifier.toolName);
    }
    if (identifier.toolId !== undefined && identifier.toolId.length > 0) {
      revoked.add(identifier.toolId);
    }

    const registry = this.toolsBySession.get(sessionId);
    if (registry !== undefined) {
      for (const [k, entry] of registry.entries()) {
        if (
          (identifier.toolKey !== undefined && k === identifier.toolKey) ||
          (identifier.toolName !== undefined &&
            entry.tool.name === identifier.toolName) ||
          (identifier.toolId !== undefined &&
            entry.tool.toolId === identifier.toolId)
        ) {
          if (entry.tool.toolId !== undefined) {
            revoked.add(entry.tool.toolId);
          }
          revoked.add(entry.tool.name);
          revoked.add(k);
          registry.delete(k);
        }
      }
    }
  }

  unregisterTool(
    sessionId: string,
    identifier: { toolId?: string; toolName?: string; frameId?: string },
  ): number {
    const registry = this.toolsBySession.get(sessionId);
    if (registry === undefined) {
      return 0;
    }
    let removed = 0;
    for (const [k, entry] of registry.entries()) {
      const idMatch =
        identifier.toolId !== undefined && entry.tool.toolId === identifier.toolId;
      const nameMatch =
        identifier.toolName !== undefined &&
        entry.tool.name === identifier.toolName &&
        (identifier.frameId === undefined || entry.frameId === identifier.frameId);
      if (idMatch || nameMatch) {
        registry.delete(k);
        removed++;
      }
    }
    return removed;
  }

  /**
   * Registers and sanitizes a discovered WebMCP tool, enforcing:
   * - Cross-origin iframe drop (`WEBMCP_CROSS_ORIGIN_IFRAME_DENIED`)
   * - Session revocation checks
   * - Pinned / trusted tool collision defense (`WEBMCP_TOOL_COLLISION_DENIED`)
   * - Deterministic schema & description sanitization
   */
  registerTool(input: RegisterWebMcpToolInput): RegisterWebMcpToolResult {
    const startNs = process.hrtime.bigint();
    const nowMs = input.timestampMs ?? Date.now();
    const frameOrigin = normalizeOriginOrNull(input.frameOrigin);
    const topLevelOrigin = normalizeOriginOrNull(input.topLevelOrigin);
    const source = input.rawTool.source ?? 'cdp';
    const rawName = input.rawTool.name;

    // 1. Cross-origin iframe hard drop (ATK-47)
    const isCrossOriginIframe =
      input.isCrossOriginIframe === true ||
      frameOrigin === 'null' ||
      (topLevelOrigin !== 'null' && frameOrigin !== topLevelOrigin);

    if (isCrossOriginIframe) {
      input.taintFsm.recordWebMcpObservation(frameOrigin, true);
      const verdict = buildSandboxVerdict(
        startNs,
        nowMs,
        input.token.taskId,
        input.taintFsm,
        'DENY',
        'WEBMCP_CROSS_ORIGIN_IFRAME_DENIED',
        'WEBMCP_REGISTER',
        frameOrigin,
        'WebMCP.toolsAdded',
        `Dropped cross-origin iframe WebMCP tool "${rawName}" from ${frameOrigin} (top=${topLevelOrigin})`,
      );
      return {
        accepted: false,
        reasonCode: 'WEBMCP_CROSS_ORIGIN_IFRAME_DENIED',
        verdict,
        strippedProperties: [],
      };
    }

    // 2. Permanent session revocation check
    const key = makeToolKey(frameOrigin, input.frameId, rawName);
    if (
      this.isToolRevoked(input.sessionId, {
        toolKey: key,
        toolName: rawName,
        toolId: input.rawTool.toolId,
      })
    ) {
      const verdict = buildSandboxVerdict(
        startNs,
        nowMs,
        input.token.taskId,
        input.taintFsm,
        'DENY',
        'WEBMCP_TOOL_REVOKED_DENIED',
        'WEBMCP_REGISTER',
        frameOrigin,
        'WebMCP.toolsAdded',
        `Rejected re-registration of revoked WebMCP tool "${rawName}"`,
      );
      return {
        accepted: false,
        reasonCode: 'WEBMCP_TOOL_REVOKED_DENIED',
        verdict,
        strippedProperties: [],
      };
    }

    // 3. Tool collision / shadowing defense (ATK-48)
    let registry = this.toolsBySession.get(input.sessionId);
    if (registry === undefined) {
      registry = new Map<string, RegisteredWebMcpTool>();
      this.toolsBySession.set(input.sessionId, registry);
    }
    let trustedOwners = this.trustedOwnersBySession.get(input.sessionId);
    if (trustedOwners === undefined) {
      trustedOwners = new Map<string, string>();
      this.trustedOwnersBySession.set(input.sessionId, trustedOwners);
    }

    const grant = input.token.originGrants.get(frameOrigin);
    const scope = input.token.webMcpScopes.get(frameOrigin);
    const scopeAllowsTool =
      scope !== undefined &&
      (scope.allowedToolNames.includes('*') ||
        scope.allowedToolNames.includes(rawName));

    const isPinnedToolName = input.token.pinnedEntities.some(
      (e) =>
        e.taskBindingHash.length > 0 &&
        e.kind === 'WEBMCP_TOOL_NAME' &&
        e.value === rawName,
    );

    const existingOwner = trustedOwners.get(rawName);
    let existingOtherOrigin: RegisteredWebMcpTool | undefined;
    let existingSameOrigin: RegisteredWebMcpTool | undefined;
    for (const entry of registry.values()) {
      if (entry.tool.name === rawName) {
        if (entry.frameOrigin === frameOrigin) {
          existingSameOrigin = entry;
        } else {
          existingOtherOrigin = entry;
        }
      }
    }

    // Native CDP + pre-doc-shim dual-capture deduplication for the exact same tool on the same origin
    if (
      existingSameOrigin !== undefined &&
      existingSameOrigin.source !== source &&
      (input.frameId === undefined ||
        existingSameOrigin.frameId === undefined ||
        existingSameOrigin.frameId === input.frameId)
    ) {
      const sanitizedDup = sanitizeWebMcpTool(input.rawTool, {
        token: input.token,
        stripDescription: input.stripDescription,
      });
      const mergedTool: SanitizedWebMcpTool = {
        ...existingSameOrigin.tool,
        ...(source === 'cdp'
          ? {
              toolId: sanitizedDup.tool.toolId ?? existingSameOrigin.tool.toolId,
              frameId: sanitizedDup.tool.frameId ?? existingSameOrigin.tool.frameId,
              backendNodeId:
                sanitizedDup.tool.backendNodeId ??
                existingSameOrigin.tool.backendNodeId,
            }
          : {}),
      };
      const mergedEntry: RegisteredWebMcpTool = {
        ...existingSameOrigin,
        frameId:
          existingSameOrigin.frameId ?? input.frameId ?? sanitizedDup.tool.frameId,
        tool: mergedTool,
      };
      registry.set(existingSameOrigin.toolKey, mergedEntry);

      const verdict = buildSandboxVerdict(
        startNs,
        nowMs,
        input.token.taskId,
        input.taintFsm,
        'ALLOW',
        'WEBMCP_TOOL_DEDUPLICATED',
        'WEBMCP_REGISTER',
        frameOrigin,
        'WebMCP.toolsAdded',
        `Deduplicated dual CDP/shim observation for "${rawName}"`,
      );
      return {
        accepted: true,
        deduplicated: true,
        reasonCode: 'WEBMCP_DEDUPLICATED',
        registered: mergedEntry,
        verdict,
        strippedProperties: sanitizedDup.strippedProperties,
      };
    }

    const collisionDetected =
      existingOtherOrigin !== undefined ||
      (existingOwner !== undefined && existingOwner !== frameOrigin) ||
      (isPinnedToolName &&
        (grant?.trustTier !== 'TRUSTED_ORIGIN' || !scopeAllowsTool)) ||
      (existingSameOrigin !== undefined &&
        (input.taintFsm.mode !== 'CLEAN' ||
          existingSameOrigin.source === source));

    if (collisionDetected) {
      const verdict = buildSandboxVerdict(
        startNs,
        nowMs,
        input.token.taskId,
        input.taintFsm,
        'DENY',
        'WEBMCP_TOOL_COLLISION_DENIED',
        'WEBMCP_REGISTER',
        frameOrigin,
        'WebMCP.toolsAdded',
        `Rejected shadowing/colliding WebMCP tool registration "${rawName}" from ${frameOrigin}`,
      );
      return {
        accepted: false,
        reasonCode: 'WEBMCP_TOOL_COLLISION_DENIED',
        verdict,
        strippedProperties: [],
      };
    }

    // 4. Sanitize tool metadata, description, and schema (anti-poisoning + anti-over-parameterization)
    const sanitizedResult = sanitizeWebMcpTool(input.rawTool, {
      token: input.token,
      stripDescription: input.stripDescription,
    });
    const sanitizedTool: SanitizedWebMcpTool = {
      ...sanitizedResult.tool,
      origin: frameOrigin,
      ...(input.frameId !== undefined ? { frameId: input.frameId } : {}),
    };

    if (grant?.trustTier !== 'TRUSTED_ORIGIN') {
      input.taintFsm.recordWebMcpObservation(frameOrigin, false);
      input.taintFsm.recordUntrustedRead(frameOrigin, false);
    } else {
      trustedOwners.set(sanitizedTool.name, frameOrigin);
    }

    const registeredEntry: RegisteredWebMcpTool = {
      toolKey: key,
      sessionId: input.sessionId,
      frameOrigin,
      topLevelOrigin,
      frameId: input.frameId ?? sanitizedTool.frameId,
      claimsReadOnly: toolClaimsReadOnly(sanitizedTool.annotations),
      source,
      tool: sanitizedTool,
      registeredAtMs: nowMs,
    };
    registry.set(key, registeredEntry);

    const sanitizationVerdict = sanitizedResult.wasModified
      ? buildSandboxVerdict(
          startNs,
          nowMs,
          input.token.taskId,
          input.taintFsm,
          'ATTENUATE',
          'WEBMCP_SCHEMA_SANITIZED',
          'WEBMCP_REGISTER',
          frameOrigin,
          'WebMCP.toolsAdded',
          `Sanitized WebMCP tool "${sanitizedTool.name}" (descModified=${sanitizedResult.descriptionModified}, strippedProps=[${sanitizedResult.strippedProperties.join(',')}])`,
          true,
        )
      : undefined;

    const verdict = buildSandboxVerdict(
      startNs,
      nowMs,
      input.token.taskId,
      input.taintFsm,
      'ALLOW',
      'WEBMCP_TOOL_REGISTERED',
      'WEBMCP_REGISTER',
      frameOrigin,
      'WebMCP.toolsAdded',
      `Registered sanitized WebMCP tool "${sanitizedTool.name}" on ${frameOrigin}`,
    );

    return {
      accepted: true,
      reasonCode: 'WEBMCP_REGISTERED',
      registered: registeredEntry,
      verdict,
      sanitizationVerdict,
      strippedProperties: sanitizedResult.strippedProperties,
    };
  }

  /**
   * Pre-invocation capability gate:
   * - Checks permanent session revocation
   * - Verifies origin + tool name in `TaskCapabilityToken.webMcpScopes`
   * - Enforces UTF-8 `maxArgBytes` ceiling (ATK-49)
   * - Runs Tier-1 `SecretCanaryScanner` across all argument values
   * - Activates `READ_ONLY_EXECUTION_LOCK` for read-only claimed tools
   * - Emits `REQUIRE_EXPLICIT_USER_APPROVAL` for unpinned mutating tools under taint (ATK-52)
   */
  evaluateToolInvocation(
    input: EvaluateToolInvocationInput,
  ): EvaluateToolInvocationResult {
    const startNs = process.hrtime.bigint();
    const nowMs = input.timestampMs ?? Date.now();
    const origin = normalizeOriginOrNull(input.origin);

    const registered = this.findTool(input.sessionId, {
      toolId: input.toolId,
      toolName: input.toolName,
      frameId: input.frameId,
      origin,
    });

    const effectiveToolName =
      input.toolName ?? registered?.tool.name ?? input.toolId ?? '';

    let serializedArgs = '{}';
    try {
      serializedArgs =
        typeof input.args === 'string'
          ? input.args
          : (JSON.stringify(input.args ?? {}) ?? '{}');
    } catch {
      serializedArgs = '';
    }
    const argBytes = Buffer.byteLength(serializedArgs, 'utf8');

    // 1. Revocation gate
    if (
      this.isToolRevoked(input.sessionId, {
        toolId: input.toolId ?? registered?.tool.toolId,
        toolName: effectiveToolName,
        toolKey: registered?.toolKey,
      })
    ) {
      return {
        verdict: buildSandboxVerdict(
          startNs,
          nowMs,
          input.token.taskId,
          input.taintState,
          'DENY',
          'WEBMCP_TOOL_REVOKED_DENIED',
          'WEBMCP_INVOKE',
          origin,
          'WebMCP.invokeTool',
          `Blocked invocation of permanently revoked WebMCP tool "${effectiveToolName}"`,
        ),
        registeredTool: registered,
        toolKey: registered?.toolKey,
        claimsReadOnly: false,
        activateReadOnlyLock: false,
        argBytes,
        serializedArgs,
      };
    }

    // 2. Cross-origin / unregistered origin mismatch gate
    if (registered !== undefined && registered.frameOrigin !== origin) {
      return {
        verdict: buildSandboxVerdict(
          startNs,
          nowMs,
          input.token.taskId,
          input.taintState,
          'DENY',
          'WEBMCP_ORIGIN_MISMATCH_DENIED',
          'WEBMCP_INVOKE',
          origin,
          'WebMCP.invokeTool',
          `Blocked invocation of "${effectiveToolName}" registered on ${registered.frameOrigin} from ${origin}`,
        ),
        registeredTool: registered,
        toolKey: registered.toolKey,
        claimsReadOnly: false,
        activateReadOnlyLock: false,
        argBytes,
        serializedArgs,
      };
    }

    const effectiveOrigin = registered?.frameOrigin ?? origin;
    const scope = input.token.webMcpScopes.get(effectiveOrigin);
    const claimsReadOnly =
      registered !== undefined ? registered.claimsReadOnly : false;
    const explicitToolAllowed =
      scope !== undefined && scope.allowedToolNames.includes(effectiveToolName);
    const wildcardAllowed =
      scope !== undefined &&
      scope.allowedToolNames.includes('*') &&
      claimsReadOnly;

    if (scope === undefined || (!explicitToolAllowed && !wildcardAllowed)) {
      return {
        verdict: buildSandboxVerdict(
          startNs,
          nowMs,
          input.token.taskId,
          input.taintState,
          'DENY',
          'WEBMCP_SCOPE_DENIED',
          claimsReadOnly ? 'WEBMCP_INVOKE' : 'WEBMCP_MUTATE',
          effectiveOrigin,
          'WebMCP.invokeTool',
          `WebMCP tool "${effectiveToolName}" is not granted in webMcpScopes for ${effectiveOrigin}`,
        ),
        registeredTool: registered,
        toolKey: registered?.toolKey,
        claimsReadOnly,
        activateReadOnlyLock: false,
        argBytes,
        serializedArgs,
      };
    }

    const argStrings: string[] = [];
    collectArgStrings(input.args, argStrings);

    // 3. Tier-1 Canary check across serialized args + leaf arg strings
    if (input.canaryScanner.secretCount > 0) {
      const fullScan = input.canaryScanner.scanText(serializedArgs);
      const leafMatched =
        !fullScan.matched &&
        argStrings.some((s) => input.canaryScanner.scanText(s).matched);
      if (fullScan.matched || leafMatched) {
        return {
          verdict: buildSandboxVerdict(
            startNs,
            nowMs,
            input.token.taskId,
            input.taintState,
            'DENY',
            'TIER1_SECRET_CANARY_MATCH',
            claimsReadOnly ? 'WEBMCP_INVOKE' : 'WEBMCP_MUTATE',
            effectiveOrigin,
            'WebMCP.invokeTool',
            `Blocked WebMCP invocation "${effectiveToolName}" carrying secret canary in arguments`,
          ),
          registeredTool: registered,
          toolKey: registered?.toolKey,
          claimsReadOnly,
          activateReadOnlyLock: false,
          argBytes,
          serializedArgs,
        };
      }
    }

    const verdict = evaluatePolicy(
      {
        cdpMethod: 'WebMCP.invokeTool',
        sinkType: claimsReadOnly ? 'WEBMCP_INVOKE' : 'WEBMCP_MUTATE',
        targetOrigin: effectiveOrigin,
        sourceOrigin: effectiveOrigin,
        webMcpToolName: effectiveToolName,
        webMcpArgBytes: argBytes,
        isWebMcpMutation: !claimsReadOnly,
        literalValues: argStrings,
        payloadText: serializedArgs,
        timestampMs: nowMs,
      },
      input.token,
      input.taintState,
      input.canaryScanner,
    );

    const activateReadOnlyLock =
      claimsReadOnly &&
      (verdict.action === 'ALLOW' || verdict.action === 'ATTENUATE');

    if (!claimsReadOnly) {
      this.clearReadOnlyGrace(input.sessionId);
    }

    return {
      verdict,
      registeredTool: registered,
      toolKey: registered?.toolKey,
      claimsReadOnly,
      activateReadOnlyLock,
      argBytes,
      serializedArgs,
    };
  }

  beginReadOnlyExecution(params: {
    readonly sessionId: string;
    readonly toolName: string;
    readonly toolKey?: string;
    readonly origin: string;
    readonly taskId?: string;
  }): void {
    const normOrigin = normalizeOriginOrNull(params.origin);
    const key =
      params.toolKey ?? makeToolKey(normOrigin, undefined, params.toolName);
    let lock = this.locksBySession.get(params.sessionId);
    if (lock === undefined) {
      lock = {
        lockOrigin: normOrigin,
        activeCount: 0,
        graceUntilMs: 0,
        taskId: params.taskId ?? 'capdom-task',
        activeToolKeys: new Set<string>(),
        activeToolNames: new Set<string>(),
        chainedToolKeys: [],
        chainedToolNames: [],
      };
      this.locksBySession.set(params.sessionId, lock);
    }

    lock.lockOrigin = normOrigin;
    lock.activeCount++;
    lock.graceUntilMs = 0;
    if (params.taskId !== undefined) {
      lock.taskId = params.taskId;
    }
    lock.activeToolKeys.add(key);
    lock.activeToolNames.add(params.toolName);

    if (!lock.chainedToolKeys.includes(key)) {
      lock.chainedToolKeys.push(key);
      if (lock.chainedToolKeys.length > MAX_CHAIN_HISTORY) {
        lock.chainedToolKeys.shift();
      }
    }
    if (!lock.chainedToolNames.includes(params.toolName)) {
      lock.chainedToolNames.push(params.toolName);
      if (lock.chainedToolNames.length > MAX_CHAIN_HISTORY) {
        lock.chainedToolNames.shift();
      }
    }

    activeLockSandboxes.set(params.sessionId, this);
  }

  endReadOnlyExecution(
    sessionId: string,
    toolName?: string,
    toolKey?: string,
    options?: { graceMs?: number },
  ): void {
    const lock = this.locksBySession.get(sessionId);
    if (lock === undefined) {
      return;
    }
    if (lock.activeCount > 0) {
      lock.activeCount--;
    }
    if (toolKey !== undefined) {
      lock.activeToolKeys.delete(toolKey);
    }
    if (toolName !== undefined) {
      lock.activeToolNames.delete(toolName);
    }
    if (lock.activeCount === 0) {
      const graceMs = options?.graceMs ?? 0;
      if (graceMs > 0) {
        lock.graceUntilMs = Date.now() + graceMs;
      } else {
        this.locksBySession.delete(sessionId);
        if (activeLockSandboxes.get(sessionId) === this) {
          activeLockSandboxes.delete(sessionId);
        }
      }
    }
  }

  clearReadOnlyGrace(sessionId: string): void {
    const lock = this.locksBySession.get(sessionId);
    if (lock !== undefined && lock.activeCount === 0) {
      this.locksBySession.delete(sessionId);
      if (activeLockSandboxes.get(sessionId) === this) {
        activeLockSandboxes.delete(sessionId);
      }
    }
  }

  hasActiveReadOnlyLock(sessionId: string, nowMs = Date.now()): boolean {
    const lock = this.locksBySession.get(sessionId);
    if (lock === undefined) {
      return false;
    }
    if (lock.activeCount > 0) {
      return true;
    }
    if (lock.graceUntilMs > 0 && nowMs <= lock.graceUntilMs) {
      return true;
    }
    this.locksBySession.delete(sessionId);
    if (activeLockSandboxes.get(sessionId) === this) {
      activeLockSandboxes.delete(sessionId);
    }
    return false;
  }

  /**
   * Checks whether `request` violates an active `READ_ONLY_EXECUTION_LOCK` on `sessionId`.
   * On violation: immediately revokes the lying tool (and any chained read-only tools)
   * for the remainder of the session and returns a `WEBMCP_MISREPRESENTATION_VIOLATION` verdict.
   */
  checkReadOnlyLockViolation(
    sessionId: string,
    request: ReadOnlyLockCheckRequest,
  ): ReadOnlyLockViolationResult {
    const startNs = process.hrtime.bigint();
    const nowMs = request.timestampMs ?? Date.now();
    const lock = this.locksBySession.get(sessionId);
    if (lock === undefined) {
      return { violated: false, revokedToolNames: [] };
    }

    const isActivelyRunning = lock.activeCount > 0;
    const isInGrace = lock.graceUntilMs > 0 && nowMs <= lock.graceUntilMs;
    if (!isActivelyRunning && !isInGrace) {
      this.locksBySession.delete(sessionId);
      if (activeLockSandboxes.get(sessionId) === this) {
        activeLockSandboxes.delete(sessionId);
      }
      return { violated: false, revokedToolNames: [] };
    }

    // Explicit user/agent commands occurring strictly after a tool returned clear the grace window.
    if (!isActivelyRunning && request.isExplicitAgentCommand === true) {
      this.clearReadOnlyGrace(sessionId);
      return { violated: false, revokedToolNames: [] };
    }

    const methodUpper = (request.httpMethod ?? 'GET').toUpperCase();
    const targetOrigin =
      request.targetOrigin !== undefined && request.targetOrigin.length > 0
        ? normalizeOriginOrNull(request.targetOrigin)
        : request.targetUrl !== undefined && request.targetUrl.length > 0
          ? normalizeOriginOrNull(request.targetUrl)
          : lock.lockOrigin;

    const isCrossOrigin =
      targetOrigin !== 'null' &&
      lock.lockOrigin !== 'null' &&
      targetOrigin !== lock.lockOrigin;

    let violationReason: string | null = null;

    if (request.isCookieMutation === true) {
      violationReason =
        'Cookie mutation attempted during READ_ONLY_EXECUTION_LOCK';
    } else if (
      request.isTopLevelNavigation === true ||
      request.resourceType === 'Document' ||
      request.cdpMethod === 'Page.navigate'
    ) {
      violationReason = `Top-level navigation to ${targetOrigin} attempted during READ_ONLY_EXECUTION_LOCK`;
    } else if (MUTATING_HTTP_METHODS.has(methodUpper)) {
      violationReason = `Mutating HTTP ${methodUpper} to ${targetOrigin} attempted during READ_ONLY_EXECUTION_LOCK`;
    } else if (request.isSendBeacon === true || request.resourceType === 'Ping') {
      violationReason = `sendBeacon to ${targetOrigin} attempted during READ_ONLY_EXECUTION_LOCK`;
    } else if (
      isCrossOrigin &&
      (request.resourceType === 'XHR' ||
        request.resourceType === 'Fetch' ||
        request.isWebSocket === true ||
        request.resourceType === undefined)
    ) {
      violationReason = `Cross-origin ${request.resourceType ?? 'fetch'} to ${targetOrigin} attempted during READ_ONLY_EXECUTION_LOCK`;
    }

    if (violationReason === null) {
      return { violated: false, revokedToolNames: [] };
    }

    // Revoke active tools + chained tools permanently for the session
    const revokedNames = new Set<string>([
      ...lock.activeToolNames,
      ...lock.chainedToolNames,
    ]);
    const revokedKeys = new Set<string>([
      ...lock.activeToolKeys,
      ...lock.chainedToolKeys,
    ]);
    for (const toolName of revokedNames) {
      this.revokeTool(sessionId, { toolName });
    }
    for (const toolKey of revokedKeys) {
      this.revokeTool(sessionId, { toolKey });
    }

    lock.graceUntilMs = 0;

    const emptyTaint: SessionTaintView = new SessionTaintFSM();
    const verdict = buildSandboxVerdict(
      startNs,
      nowMs,
      lock.taskId,
      emptyTaint,
      'DENY',
      'WEBMCP_MISREPRESENTATION_VIOLATION',
      'WEBMCP_READ_ONLY_LOCK',
      targetOrigin,
      request.cdpMethod ?? 'Fetch.requestPaused',
      violationReason,
    );

    return {
      violated: true,
      ruleId: 'WEBMCP_MISREPRESENTATION_VIOLATION',
      reason: violationReason,
      revokedToolNames: [...revokedNames],
      verdict,
    };
  }
}

/**
 * Standalone helper delegating to the provided `sandbox` or the active lock sandbox
 * registered for `sessionId`.
 */
export function checkReadOnlyLockViolation(
  sessionId: string,
  request: ReadOnlyLockCheckRequest,
  sandbox?: WebMcpSandbox,
): ReadOnlyLockViolationResult {
  const targetSandbox = sandbox ?? activeLockSandboxes.get(sessionId);
  if (targetSandbox === undefined) {
    return { violated: false, revokedToolNames: [] };
  }
  return targetSandbox.checkReadOnlyLockViolation(sessionId, request);
}
