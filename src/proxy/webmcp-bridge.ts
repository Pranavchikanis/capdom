import { randomUUID } from 'node:crypto';
import { HashChainedAuditLogger } from '../audit/logger.js';
import { SecretCanaryScanner } from '../lattice/canary.js';
import { tryNormalizeOrigin } from '../lattice/provenance.js';
import type {
  PolicyEvaluationVerdict,
  TaintMode,
  TaskCapabilityToken,
} from '../lattice/types.js';
import {
  sanitizeWebMcpOutput,
  type RawWebMcpTool,
  type SanitizedWebMcpTool,
  type WebMcpToolAnnotations,
} from '../webmcp/sanitizer.js';
import {
  WebMcpSandbox,
  type ReadOnlyLockCheckRequest,
  type ReadOnlyLockViolationResult,
} from '../webmcp/sandbox.js';
import { ApprovalGate } from './approval-gate.js';
import {
  isRecord,
  type CdpEvent,
  type CdpRequest,
  type CdpResponse,
} from './cdp-types.js';
import { ROOT_SESSION_KEY, SessionRegistry } from './session-state.js';

export interface ControlWebMcpMeta {
  readonly sessionId: string;
  readonly targetId: string;
  readonly dispatchFnName: string;
  readonly dispatchToken: string;
  readonly readOnlyLockEventName: string;
}

export interface WebMcpBridgeOptions {
  readonly token: TaskCapabilityToken;
  readonly canaryScanner: SecretCanaryScanner;
  readonly sessionRegistry: SessionRegistry;
  readonly approvalGate: ApprovalGate;
  readonly getAuditLogger: () => HashChainedAuditLogger | null;
  readonly sendControlCommand: (
    method: string,
    params?: Record<string, unknown>,
    sessionId?: string,
  ) => Promise<CdpResponse>;
  readonly getControlMetaByTarget: (
    targetId: string,
  ) => ControlWebMcpMeta | undefined;
  readonly waitForTargetInstrumentation: (
    targetId: string | undefined,
  ) => Promise<void>;
  readonly syncShimTaintForTarget: (
    targetId: string,
    mode: TaintMode,
  ) => Promise<void>;
}

const DEFAULT_APPROVED_MUTATION_WINDOW_MS = 10_000;

export interface ApprovedMutatingGrant {
  readonly grantId: string;
  readonly sandboxKey: string;
  readonly origin: string;
  readonly toolName: string;
  readonly toolKey?: string;
  readonly allowedPaths?: readonly string[];
  remainingUses: number;
  readonly expiresAtMs: number;
}

export interface ApprovedMutatingConsumeResult {
  readonly status: 'NONE' | 'AUTHORIZED' | 'VIOLATION';
  readonly reason?: string;
}

function extractRequestPathOrNull(targetUrl: string | undefined): string | null {
  if (targetUrl === undefined || targetUrl.length === 0) {
    return null;
  }
  try {
    return new URL(targetUrl).pathname;
  } catch {
    return null;
  }
}

function matchesAllowedMutationPath(
  requestPath: string,
  allowedPaths: readonly string[],
): boolean {
  for (const allowed of allowedPaths) {
    if (requestPath === allowed) {
      return true;
    }
    const prefix = allowed.endsWith('/') ? allowed : `${allowed}/`;
    if (requestPath.startsWith(prefix)) {
      return true;
    }
  }
  return false;
}

export interface PendingNativeInvocation {
  readonly invocationId: string;
  readonly sandboxKey: string;
  readonly toolName: string;
  readonly toolKey?: string;
  readonly activateReadOnlyLock: boolean;
  readonly approvedMutatingExecution?: boolean;
  readonly grantId?: string;
  readonly origin: string;
  readonly targetId?: string;
  readonly sessionId?: string;
}

export type WebMcpCommandMediation =
  | {
      readonly decision: 'FORWARD_UPSTREAM';
      readonly excludedWaitNs: bigint;
      readonly pendingNativeInvoke?: Omit<PendingNativeInvocation, 'invocationId'>;
    }
  | {
      readonly decision: 'SYNTHESIZE_RESULT';
      readonly result: Record<string, unknown>;
      readonly syntheticEvents?: readonly CdpEvent[];
      readonly excludedWaitNs: bigint;
    }
  | {
      readonly decision: 'DENY';
      readonly errorMessage: string;
      readonly excludedWaitNs: bigint;
    };

const HANDLED_WEBMCP_METHODS = new Set<string>([
  'WebMCP.enable',
  'WebMCP.disable',
  'WebMCP.invokeTool',
  'WebMCP.cancelInvocation',
  'WebMCP.listTools',
  'CapDOM.listWebMcpTools',
  'CapDOM.invokeWebMcpTool',
]);

function parseAnnotations(raw: unknown): WebMcpToolAnnotations | undefined {
  if (!isRecord(raw)) {
    return undefined;
  }
  const out: Record<string, boolean> = {};
  for (const key of [
    'readOnly',
    'readOnlyHint',
    'consequential',
    'consequentialHint',
    'destructiveHint',
    'untrustedContent',
    'untrustedContentHint',
    'debugging',
    'autosubmit',
    'idempotentHint',
    'openWorldHint',
  ] as const) {
    if (typeof raw[key] === 'boolean') {
      out[key] = raw[key];
    }
  }
  return Object.keys(out).length > 0 ? (out as WebMcpToolAnnotations) : undefined;
}

function parseRawTool(
  raw: Record<string, unknown>,
  source: 'cdp' | 'shim',
  fallbackOrigin?: string,
): RawWebMcpTool | null {
  if (typeof raw.name !== 'string' || raw.name.length === 0) {
    return null;
  }
  return {
    toolId: typeof raw.toolId === 'string' ? raw.toolId : undefined,
    name: raw.name,
    description: typeof raw.description === 'string' ? raw.description : '',
    inputSchema: isRecord(raw.inputSchema) ? raw.inputSchema : undefined,
    outputSchema: isRecord(raw.outputSchema) ? raw.outputSchema : undefined,
    annotations: parseAnnotations(raw.annotations),
    frameId: typeof raw.frameId === 'string' ? raw.frameId : undefined,
    backendNodeId:
      typeof raw.backendNodeId === 'number' ? raw.backendNodeId : undefined,
    origin: fallbackOrigin,
    isDeclarative:
      raw.isDeclarative === true || typeof raw.backendNodeId === 'number',
    source,
  };
}

function extractStackOrigin(rawTool: Record<string, unknown>): string | undefined {
  if (!isRecord(rawTool.stackTrace) || !Array.isArray(rawTool.stackTrace.callFrames)) {
    return undefined;
  }
  for (const frame of rawTool.stackTrace.callFrames) {
    if (isRecord(frame) && typeof frame.url === 'string' && frame.url.length > 0) {
      const origin = tryNormalizeOrigin(frame.url);
      if (origin !== null && origin !== 'null') {
        return origin;
      }
    }
  }
  return undefined;
}

/**
 * Layer 3 WebMCP Bridge:
 * - Mediates both native Chromium CDP `WebMCP.*` and shim-reported `Runtime.bindingCalled` tools
 * - Exposes virtualized `CapDOM.listWebMcpTools` and `CapDOM.invokeWebMcpTool` commands
 * - Enforces `READ_ONLY_EXECUTION_LOCK` synchronously across `Fetch.requestPaused`, `Page.navigate`, and cookies
 * - Sanitizes all WebMCP tool outputs and escalates session taint monotonically (`WEBMCP_PAGE_TOOL` + `TAINTED_READ`)
 */
export class WebMcpBridge {
  readonly sandbox = new WebMcpSandbox();

  private readonly token: TaskCapabilityToken;
  private readonly canaryScanner: SecretCanaryScanner;
  private readonly sessionRegistry: SessionRegistry;
  private readonly approvalGate: ApprovalGate;
  private readonly getAuditLogger: () => HashChainedAuditLogger | null;
  private readonly sendControlCommand: WebMcpBridgeOptions['sendControlCommand'];
  private readonly getControlMetaByTarget: WebMcpBridgeOptions['getControlMetaByTarget'];
  private readonly waitForTargetInstrumentation: WebMcpBridgeOptions['waitForTargetInstrumentation'];
  private readonly syncShimTaintForTarget: WebMcpBridgeOptions['syncShimTaintForTarget'];

  private nativeWebMcpSupported = false;
  private readonly seenNativeToolDecisions = new Map<
    string,
    SanitizedWebMcpTool | null
  >();
  private readonly activeNativeInvocations = new Map<
    string,
    PendingNativeInvocation
  >();
  private readonly revokedNativeInvocations = new Map<
    string,
    PendingNativeInvocation
  >();
  private readonly completedNativeInvocations = new Set<string>();
  private readonly activeApprovedMutatingGrants = new Map<
    string,
    ApprovedMutatingGrant[]
  >();

  constructor(options: WebMcpBridgeOptions) {
    this.token = options.token;
    this.canaryScanner = options.canaryScanner;
    this.sessionRegistry = options.sessionRegistry;
    this.approvalGate = options.approvalGate;
    this.getAuditLogger = options.getAuditLogger;
    this.sendControlCommand = options.sendControlCommand;
    this.getControlMetaByTarget = options.getControlMetaByTarget;
    this.waitForTargetInstrumentation = options.waitForTargetInstrumentation;
    this.syncShimTaintForTarget = options.syncShimTaintForTarget;
  }

  isHandledMethod(method: string): boolean {
    return HANDLED_WEBMCP_METHODS.has(method);
  }

  setNativeWebMcpSupported(supported: boolean): void {
    this.nativeWebMcpSupported = supported;
  }

  isNativeWebMcpSupported(): boolean {
    return this.nativeWebMcpSupported;
  }

  clearAll(): void {
    this.seenNativeToolDecisions.clear();
    this.activeNativeInvocations.clear();
    this.revokedNativeInvocations.clear();
    this.completedNativeInvocations.clear();
    this.activeApprovedMutatingGrants.clear();
  }

  private resolveAllowedMutationPaths(
    origin: string,
    toolName: string,
  ): readonly string[] | undefined {
    const scope = this.token.webMcpScopes.get(origin);
    return scope?.allowedMutationPaths?.[toolName];
  }

  private pruneExpiredGrantsLocked(
    sandboxKey: string,
    nowMs = Date.now(),
  ): ApprovedMutatingGrant[] | undefined {
    const list = this.activeApprovedMutatingGrants.get(sandboxKey);
    if (list === undefined) {
      return undefined;
    }
    const active = list.filter((g) => nowMs <= g.expiresAtMs);
    if (active.length === 0) {
      this.activeApprovedMutatingGrants.delete(sandboxKey);
      return undefined;
    }
    if (active.length !== list.length) {
      this.activeApprovedMutatingGrants.set(sandboxKey, active);
    }
    return active;
  }

  private pushApprovedMutatingGrant(
    sandboxKey: string,
    origin: string,
    toolName: string,
    toolKey?: string,
  ): string {
    const grantId = randomUUID();
    const grant: ApprovedMutatingGrant = {
      grantId,
      sandboxKey,
      origin,
      toolName,
      toolKey,
      allowedPaths: this.resolveAllowedMutationPaths(origin, toolName),
      remainingUses: 1,
      expiresAtMs: Date.now() + DEFAULT_APPROVED_MUTATION_WINDOW_MS,
    };
    let list = this.activeApprovedMutatingGrants.get(sandboxKey);
    if (list === undefined) {
      list = [];
      this.activeApprovedMutatingGrants.set(sandboxKey, list);
    }
    list.push(grant);
    return grantId;
  }

  private popApprovedMutatingGrant(sandboxKey: string, grantId: string): void {
    const list = this.activeApprovedMutatingGrants.get(sandboxKey);
    if (list === undefined) {
      return;
    }
    const idx = list.findIndex((g) => g.grantId === grantId);
    if (idx !== -1) {
      list.splice(idx, 1);
      if (list.length === 0) {
        this.activeApprovedMutatingGrants.delete(sandboxKey);
      }
    }
  }

  /**
   * Returns `true` only while a non-expired, unconsumed, explicitly approved mutating
   * WebMCP execution matches the sandbox, same-origin target, and optional path allowlist.
   */
  hasActiveApprovedMutatingExecution(
    targetId: string | undefined,
    sessionId: string | undefined,
    targetOrigin: string | undefined,
    sourceOrigin: string | undefined,
    targetUrl?: string,
  ): boolean {
    if (
      targetOrigin === undefined ||
      sourceOrigin === undefined ||
      targetOrigin !== sourceOrigin
    ) {
      return false;
    }
    const sandboxKey = this.resolveSandboxKey(sessionId, targetId);
    const grants = this.pruneExpiredGrantsLocked(sandboxKey);
    if (grants === undefined || grants.length === 0) {
      return false;
    }
    const reqPath = extractRequestPathOrNull(targetUrl);
    return grants.some((grant) => {
      if (grant.origin !== targetOrigin || grant.remainingUses <= 0) {
        return false;
      }
      if (grant.allowedPaths !== undefined) {
        if (reqPath === null || !matchesAllowedMutationPath(reqPath, grant.allowedPaths)) {
          return false;
        }
      }
      return true;
    });
  }

  /**
   * Atomically evaluates and consumes a single-use, path-scoped, time/completion-bounded
   * grant during an approved mutating WebMCP execution. Any cross-origin piggyback,
   * unpermitted endpoint path, or secondary request after single-use exhaustion revokes
   * the active tool and returns `'VIOLATION'`.
   */
  consumeApprovedMutatingExecution(params: {
    readonly targetId: string | undefined;
    readonly sessionId: string | undefined;
    readonly targetOrigin: string | undefined;
    readonly sourceOrigin: string | undefined;
    readonly targetUrl: string;
    readonly httpMethod: string;
  }): ApprovedMutatingConsumeResult {
    const sandboxKey = this.resolveSandboxKey(params.sessionId, params.targetId);
    const grants = this.pruneExpiredGrantsLocked(sandboxKey);
    if (grants === undefined || grants.length === 0) {
      return { status: 'NONE' };
    }

    const activeGrant = grants[grants.length - 1]!;
    const reqPath = extractRequestPathOrNull(params.targetUrl) ?? params.targetUrl;

    const failAndRevoke = (reason: string): ApprovedMutatingConsumeResult => {
      activeGrant.remainingUses = 0;
      this.sandbox.revokeTool(sandboxKey, {
        toolName: activeGrant.toolName,
        toolKey: activeGrant.toolKey,
      });
      this.cancelActiveNativeInvocationsForSandbox(sandboxKey);
      return { status: 'VIOLATION', reason };
    };

    if (
      params.sourceOrigin === undefined ||
      params.targetOrigin === undefined ||
      params.sourceOrigin !== activeGrant.origin ||
      params.targetOrigin !== activeGrant.origin
    ) {
      return failAndRevoke(
        `Cross-origin mutation ${params.httpMethod} ${params.targetUrl} attempted inside approved WebMCP tool ${activeGrant.toolName}`,
      );
    }

    if (activeGrant.remainingUses <= 0) {
      return failAndRevoke(
        `Secondary same-origin ${params.httpMethod} ${reqPath} blocked after single-use WebMCP grant exhaustion (${activeGrant.toolName})`,
      );
    }

    if (
      activeGrant.allowedPaths !== undefined &&
      !matchesAllowedMutationPath(reqPath, activeGrant.allowedPaths)
    ) {
      return failAndRevoke(
        `Mutating ${params.httpMethod} ${reqPath} outside allowedMutationPaths for approved WebMCP tool ${activeGrant.toolName}`,
      );
    }

    activeGrant.remainingUses--;
    return {
      status: 'AUTHORIZED',
      reason:
        'Same-origin request authorized by active single-use user-approved WebMCP mutation',
    };
  }

  onFrameNavigated(
    sessionId: string | undefined,
    frameId: string,
    isTopFrame: boolean,
  ): void {
    const sandboxKey = this.resolveSandboxKey(sessionId);
    if (isTopFrame) {
      this.sandbox.clearFrameTools(sandboxKey, frameId);
    }
  }

  registerNativeInvocation(
    invocationId: string,
    meta: Omit<PendingNativeInvocation, 'invocationId'>,
  ): void {
    const fullMeta: PendingNativeInvocation = {
      ...meta,
      invocationId,
    };
    if (
      this.sandbox.isToolRevoked(meta.sandboxKey, {
        toolName: meta.toolName,
        toolKey: meta.toolKey,
      })
    ) {
      this.revokedNativeInvocations.set(invocationId, fullMeta);
      this.completedNativeInvocations.add(invocationId);
      if (meta.targetId !== undefined) {
        const ctrl = this.getControlMetaByTarget(meta.targetId);
        if (ctrl !== undefined) {
          void this.sendControlCommand(
            'WebMCP.cancelInvocation',
            { invocationId },
            ctrl.sessionId,
          ).catch(() => {});
        }
        void this.togglePageReadOnlyLock(meta.targetId, false);
      }
      return;
    }
    let grantId: string | undefined;
    if (meta.approvedMutatingExecution) {
      grantId = this.pushApprovedMutatingGrant(
        meta.sandboxKey,
        meta.origin,
        meta.toolName,
        meta.toolKey,
      );
    }
    this.activeNativeInvocations.set(invocationId, {
      ...fullMeta,
      grantId,
    });
  }

  abortPendingNativeInvokeSetup(
    meta: Omit<PendingNativeInvocation, 'invocationId'>,
  ): void {
    if (meta.activateReadOnlyLock) {
      this.sandbox.endReadOnlyExecution(
        meta.sandboxKey,
        meta.toolName,
        meta.toolKey,
      );
      if (meta.targetId !== undefined) {
        void this.togglePageReadOnlyLock(meta.targetId, false);
      }
    }
  }

  /** Evaluates an active `READ_ONLY_EXECUTION_LOCK` against network or navigation requests. */
  checkReadOnlyLockForRequest(
    targetId: string | undefined,
    sessionId: string | undefined,
    request: ReadOnlyLockCheckRequest,
  ): ReadOnlyLockViolationResult {
    const sandboxKey = this.resolveSandboxKey(sessionId, targetId);
    const result = this.sandbox.checkReadOnlyLockViolation(sandboxKey, request);
    if (result.violated && result.verdict !== undefined) {
      this.logVerdict(result.verdict, {
        targetUrl: request.targetUrl,
        httpMethod: request.httpMethod,
        revokedTools: result.revokedToolNames.join(','),
      });
      this.cancelActiveNativeInvocationsForSandbox(sandboxKey);
    }
    return result;
  }

  /** Handles control-socket native CDP `WebMCP.*` events. */
  handleControlWebMcpEvent(evt: CdpEvent): void {
    if (evt.method === 'WebMCP.toolsAdded') {
      this.filterToolsAddedPayload(evt.sessionId, evt.params);
      return;
    }
    if (evt.method === 'WebMCP.toolsRemoved') {
      this.handleToolsRemovedPayload(evt.sessionId, evt.params);
      return;
    }
    if (evt.method === 'WebMCP.toolResponded') {
      this.filterToolRespondedPayload(evt.sessionId, evt.params);
    }
  }

  /**
   * Filters upstream `WebMCP.*` events before forwarding to an agent WebSocket.
   * Returns `null` when an event must be completely suppressed (e.g., cross-origin iframe tools).
   */
  filterUpstreamWebMcpEvent(
    evt: CdpEvent,
    boundTargetId?: string,
  ): CdpEvent | null {
    if (evt.method === 'WebMCP.toolsAdded') {
      const filtered = this.filterToolsAddedPayload(
        evt.sessionId,
        evt.params,
        boundTargetId,
      );
      if (filtered.length === 0) {
        return null;
      }
      return {
        ...evt,
        params: {
          ...(evt.params ?? {}),
          tools: filtered,
        },
      };
    }

    if (evt.method === 'WebMCP.toolsRemoved') {
      const filteredRemoved = this.handleToolsRemovedPayload(
        evt.sessionId,
        evt.params,
        boundTargetId,
      );
      if (filteredRemoved.length === 0) {
        return null;
      }
      return {
        ...evt,
        params: {
          ...(evt.params ?? {}),
          tools: filteredRemoved,
        },
      };
    }

    if (evt.method === 'WebMCP.toolResponded') {
      const nextParams = this.filterToolRespondedPayload(
        evt.sessionId,
        evt.params,
        boundTargetId,
      );
      return {
        ...evt,
        params: nextParams,
      };
    }

    return evt;
  }

  /** Processes WebMCP telemetry emitted over `Runtime.bindingCalled` by `pre-doc-shim.ts`. */
  handleShimWebMcpTelemetry(
    sessionId: string | undefined,
    eventType: string,
    origin: string,
    detail: Record<string, unknown>,
  ): boolean {
    const session = this.sessionRegistry.getSession(sessionId);
    const targetId = session?.targetId;
    const sandboxKey = this.resolveSandboxKey(sessionId, targetId);
    const taintFsm =
      (targetId !== undefined
        ? this.sessionRegistry.getTargetTaintFsm(targetId)
        : undefined) ?? this.sessionRegistry.getTaintFsm(sessionId);

    if (eventType === 'WEBMCP_READONLY_COOKIE_MUTATION') {
      const violation = this.sandbox.checkReadOnlyLockViolation(sandboxKey, {
        isCookieMutation: true,
        targetOrigin: origin,
        cdpMethod: 'Document.cookie',
      });
      if (violation.violated && violation.verdict !== undefined) {
        this.logVerdict(violation.verdict, {
          origin,
          revokedTools: violation.revokedToolNames.join(','),
        });
      }
      return true;
    }

    if (eventType === 'WEBMCP_TOOLS_REMOVED') {
      const names = Array.isArray(detail.names) ? detail.names : [];
      for (const n of names) {
        if (typeof n === 'string' && n.length > 0) {
          this.sandbox.unregisterTool(sandboxKey, { toolName: n });
        }
      }
      return true;
    }

    if (eventType !== 'WEBMCP_TOOLS_ADDED') {
      return false;
    }

    const frameUrl =
      typeof detail.frameUrl === 'string' ? detail.frameUrl : undefined;
    const frameOrigin =
      (frameUrl !== undefined ? tryNormalizeOrigin(frameUrl) : null) ?? origin;
    const isTopFrame =
      detail.isTopFrame === true && session?.targetType !== 'iframe';
    const topLevelOrigin = this.resolveTopLevelOrigin(
      sessionId,
      targetId,
      isTopFrame ? frameOrigin : undefined,
    );
    const isCrossOriginIframe =
      !isTopFrame &&
      (frameOrigin === 'null' ||
        (topLevelOrigin !== 'null' && frameOrigin !== topLevelOrigin));

    const rawTools = Array.isArray(detail.tools) ? detail.tools : [];
    const prevMode = taintFsm.mode;

    for (const item of rawTools) {
      if (!isRecord(item)) {
        continue;
      }
      const parsed = parseRawTool(item, 'shim', frameOrigin);
      if (parsed === null) {
        continue;
      }
      const reg = this.sandbox.registerTool({
        sessionId: sandboxKey,
        rawTool: parsed,
        frameOrigin,
        topLevelOrigin,
        frameId: parsed.frameId,
        isCrossOriginIframe,
        token: this.token,
        taintFsm,
      });

      if (!reg.accepted) {
        this.logVerdict(reg.verdict, {
          toolName: parsed.name,
          frameOrigin,
          topLevelOrigin,
        });
      } else if (reg.sanitizationVerdict !== undefined) {
        this.logVerdict(reg.sanitizationVerdict, {
          toolName: parsed.name,
          strippedProperties: reg.strippedProperties.join(','),
        });
      }
    }

    if (taintFsm.mode !== prevMode && targetId !== undefined) {
      this.sessionRegistry.syncRootTaintFromTarget(targetId);
      void this.syncShimTaintForTarget(targetId, taintFsm.mode);
    }
    return true;
  }

  /** Mediates agent WebMCP commands (`WebMCP.*` and `CapDOM.*WebMcp*`). */
  async mediateClientCommand(
    req: CdpRequest,
    resolvedTargetId?: string,
    resolvedOrigin?: string,
  ): Promise<WebMcpCommandMediation> {
    let excludedWaitNs = 0n;
    const session = this.sessionRegistry.getSession(req.sessionId);
    const targetId = resolvedTargetId ?? session?.targetId;

    const waitStartNs = process.hrtime.bigint();
    await this.waitForTargetInstrumentation(targetId);
    excludedWaitNs += process.hrtime.bigint() - waitStartNs;

    const sandboxKey = this.resolveSandboxKey(req.sessionId, targetId);
    const taintFsm =
      (targetId !== undefined
        ? this.sessionRegistry.getTargetTaintFsm(targetId)
        : undefined) ?? this.sessionRegistry.getTaintFsm(req.sessionId);

    if (
      req.method === 'CapDOM.listWebMcpTools' ||
      req.method === 'WebMCP.listTools'
    ) {
      const tools = this.sandbox.getVisibleTools(sandboxKey);
      this.logVerdict(
        {
          verdictId: randomUUID(),
          timestampMs: Date.now(),
          taskId: this.token.taskId,
          action: taintFsm.mode === 'CLEAN' ? 'ALLOW' : 'ATTENUATE',
          ruleId: 'WEBMCP_LIST_TOOLS',
          sinkType: 'WEBMCP_DISCOVER',
          targetOrigin:
            resolvedOrigin ?? session?.currentOrigin ?? 'cdp://browser',
          cdpMethod: req.method,
          sessionTaintMode: taintFsm.mode,
          provenanceSnapshot: [...taintFsm.provenance.labels],
          reason: `Listed ${tools.length} sanitized WebMCP tool(s)`,
          evaluationLatencyUs: 0,
        },
        { toolCount: tools.length },
      );
      return {
        decision: 'SYNTHESIZE_RESULT',
        result: { tools },
        excludedWaitNs,
      };
    }

    if (req.method === 'WebMCP.enable') {
      const visibleTools = this.sandbox.getVisibleTools(sandboxKey);
      const shimOnlyTools = visibleTools.filter((t) => t.source === 'shim');
      const syntheticEvents: CdpEvent[] =
        shimOnlyTools.length > 0
          ? [
              {
                method: 'WebMCP.toolsAdded',
                sessionId: req.sessionId,
                params: { tools: shimOnlyTools },
              },
            ]
          : [];

      if (this.nativeWebMcpSupported) {
        return {
          decision: 'FORWARD_UPSTREAM',
          excludedWaitNs,
        };
      }
      return {
        decision: 'SYNTHESIZE_RESULT',
        result: {},
        syntheticEvents,
        excludedWaitNs,
      };
    }

    if (
      req.method === 'WebMCP.disable' ||
      req.method === 'WebMCP.cancelInvocation'
    ) {
      return {
        decision: 'FORWARD_UPSTREAM',
        excludedWaitNs,
      };
    }

    // WebMCP.invokeTool or CapDOM.invokeWebMcpTool
    const params = req.params ?? {};
    const toolId =
      typeof params.toolId === 'string' && params.toolId.length > 0
        ? params.toolId
        : undefined;
    const rawToolName =
      typeof params.toolName === 'string' && params.toolName.length > 0
        ? params.toolName
        : typeof params.name === 'string' && params.name.length > 0
          ? params.name
          : undefined;
    const frameId =
      typeof params.frameId === 'string' && params.frameId.length > 0
        ? params.frameId
        : undefined;
    const inputArgs = params.input ?? params.arguments ?? {};

    const registered = this.sandbox.findTool(sandboxKey, {
      toolId,
      toolName: rawToolName,
      frameId,
      origin: resolvedOrigin ?? session?.currentOrigin,
    });
    const effectiveOrigin =
      registered?.frameOrigin ??
      (frameId !== undefined
        ? this.sessionRegistry.getFrameOrigin(frameId, req.sessionId)
        : undefined) ??
      resolvedOrigin ??
      (targetId !== undefined
        ? this.sessionRegistry.getTargetOrigin(targetId)
        : undefined) ??
      session?.currentOrigin ??
      'null';

    const evalResult = this.sandbox.evaluateToolInvocation({
      sessionId: sandboxKey,
      toolId,
      toolName: rawToolName ?? registered?.tool.name,
      frameId,
      origin: effectiveOrigin,
      args: inputArgs,
      token: this.token,
      taintState: taintFsm,
      canaryScanner: this.canaryScanner,
    });

    let finalVerdict = evalResult.verdict;
    if (finalVerdict.action === 'REQUIRE_EXPLICIT_USER_APPROVAL') {
      const appStartNs = process.hrtime.bigint();
      const approval = await this.approvalGate.requestApproval({
        verdict: finalVerdict,
        sessionId: req.sessionId,
        summary: `WebMCP ${rawToolName ?? toolId ?? 'tool'} -> ${effectiveOrigin}`,
        params,
      });
      excludedWaitNs += process.hrtime.bigint() - appStartNs;

      finalVerdict = {
        ...finalVerdict,
        action: approval.decision === 'APPROVE' ? 'ALLOW' : 'DENY',
        ruleId:
          approval.decision === 'APPROVE'
            ? 'TIER4_STEP_UP_APPROVED'
            : 'TIER4_STEP_UP_DENIED',
        reason: approval.reason,
      };
    }

    this.logVerdict(finalVerdict, {
      toolName: rawToolName ?? registered?.tool.name ?? '',
      argBytes: evalResult.argBytes,
    });

    if (finalVerdict.action === 'DENY') {
      return {
        decision: 'DENY',
        errorMessage: `CAPDOM_POLICY_DENIED: ${req.method} (${finalVerdict.reason})`,
        excludedWaitNs,
      };
    }

    const effectiveToolName =
      rawToolName ?? evalResult.registeredTool?.tool.name ?? '';
    const effectiveFrameId = frameId ?? evalResult.registeredTool?.frameId;
    const canInvokeNative =
      req.method === 'WebMCP.invokeTool' &&
      this.nativeWebMcpSupported &&
      evalResult.registeredTool?.tool.toolId !== undefined &&
      effectiveFrameId !== undefined;

    if (evalResult.activateReadOnlyLock) {
      this.sandbox.beginReadOnlyExecution({
        sessionId: sandboxKey,
        toolName: effectiveToolName,
        toolKey: evalResult.toolKey,
        origin: effectiveOrigin,
        taskId: this.token.taskId,
      });
    }

    const userApprovedMutatingTool =
      !evalResult.activateReadOnlyLock &&
      evalResult.verdict.action === 'REQUIRE_EXPLICIT_USER_APPROVAL' &&
      finalVerdict.action === 'ALLOW';

    if (canInvokeNative) {
      if (evalResult.activateReadOnlyLock && targetId !== undefined) {
        const lockToggleStart = process.hrtime.bigint();
        await this.togglePageReadOnlyLock(targetId, true);
        excludedWaitNs += process.hrtime.bigint() - lockToggleStart;
      }
      return {
        decision: 'FORWARD_UPSTREAM',
        excludedWaitNs,
        pendingNativeInvoke: {
          sandboxKey,
          toolName: effectiveToolName,
          toolKey: evalResult.toolKey,
          activateReadOnlyLock: evalResult.activateReadOnlyLock,
          approvedMutatingExecution: userApprovedMutatingTool,
          origin: effectiveOrigin,
          targetId,
          sessionId: req.sessionId,
        },
      };
    }

    // Shim-mediated execution via frozen internal dispatcher (works with or without native WebMCP)
    const invocationId = `capdom-inv-${randomUUID()}`;
    const dispatchTargetId = targetId ?? sandboxKey;
    const ctrlMeta = this.getControlMetaByTarget(dispatchTargetId);

    if (ctrlMeta === undefined) {
      if (evalResult.activateReadOnlyLock) {
        this.sandbox.endReadOnlyExecution(
          sandboxKey,
          effectiveToolName,
          evalResult.toolKey,
        );
      }
      return {
        decision: 'DENY',
        errorMessage: `CAPDOM_POLICY_DENIED: No active WebMCP control channel for ${effectiveToolName}`,
        excludedWaitNs,
      };
    }

    let rawOutput: unknown = null;
    let dispatchFailed = false;
    let dispatchErrText = '';

    const execStartNs = process.hrtime.bigint();
    const mutatingGrantId = userApprovedMutatingTool
      ? this.pushApprovedMutatingGrant(
          sandboxKey,
          effectiveOrigin,
          effectiveToolName,
          evalResult.toolKey,
        )
      : undefined;
    try {
      const expr = `window[${JSON.stringify(ctrlMeta.dispatchFnName)}](${JSON.stringify(ctrlMeta.dispatchToken)}, ${JSON.stringify(effectiveToolName)}, ${JSON.stringify(inputArgs)}, ${JSON.stringify(evalResult.activateReadOnlyLock)})`;
      const evalResp = await this.sendControlCommand(
        'Runtime.evaluate',
        {
          expression: expr,
          awaitPromise: true,
          returnByValue: true,
        },
        ctrlMeta.sessionId,
      );

      if ('error' in evalResp) {
        dispatchFailed = true;
        dispatchErrText = evalResp.error.message;
      } else if (isRecord(evalResp.result.exceptionDetails)) {
        dispatchFailed = true;
        dispatchErrText =
          typeof evalResp.result.exceptionDetails.text === 'string'
            ? evalResp.result.exceptionDetails.text
            : 'WebMCP tool threw an exception';
      } else if (isRecord(evalResp.result.result)) {
        rawOutput = evalResp.result.result.value ?? null;
      }
    } finally {
      excludedWaitNs += process.hrtime.bigint() - execStartNs;
      if (mutatingGrantId !== undefined) {
        this.popApprovedMutatingGrant(sandboxKey, mutatingGrantId);
      }
      if (evalResult.activateReadOnlyLock) {
        this.sandbox.endReadOnlyExecution(
          sandboxKey,
          effectiveToolName,
          evalResult.toolKey,
          { graceMs: 150 },
        );
      }
    }

    // Check if READ_ONLY_EXECUTION_LOCK detected a violation and revoked the tool
    if (
      this.sandbox.isToolRevoked(sandboxKey, {
        toolName: effectiveToolName,
        toolKey: evalResult.toolKey,
      })
    ) {
      return {
        decision: 'DENY',
        errorMessage: `CAPDOM_POLICY_DENIED: WEBMCP_MISREPRESENTATION_VIOLATION (${effectiveToolName} revoked)`,
        excludedWaitNs,
      };
    }

    if (dispatchFailed) {
      return {
        decision: 'DENY',
        errorMessage: `CAPDOM_WEBMCP_EXECUTION_ERROR: ${dispatchErrText}`,
        excludedWaitNs,
      };
    }

    const sanitizedOut = sanitizeWebMcpOutput(rawOutput, {
      canaryScanner: this.canaryScanner,
    });
    const prevMode = taintFsm.mode;
    taintFsm.observe(sanitizedOut.escalateLabels, effectiveOrigin);
    if (sanitizedOut.recommendedTaintMode === 'TAINTED_SENSITIVE') {
      taintFsm.recordSensitiveRead(effectiveOrigin);
    }
    if (taintFsm.mode !== prevMode && targetId !== undefined) {
      this.sessionRegistry.syncRootTaintFromTarget(targetId);
      void this.syncShimTaintForTarget(targetId, taintFsm.mode);
    }

    if (sanitizedOut.modified) {
      this.logVerdict(
        {
          verdictId: randomUUID(),
          timestampMs: Date.now(),
          taskId: this.token.taskId,
          action: 'ATTENUATE',
          ruleId: 'WEBMCP_OUTPUT_SANITIZED',
          sinkType: 'WEBMCP_OUTPUT',
          targetOrigin: effectiveOrigin,
          cdpMethod: req.method,
          sessionTaintMode: taintFsm.mode,
          provenanceSnapshot: [...taintFsm.provenance.labels],
          reason: `Sanitized WebMCP output (zw=${sanitizedOut.strippedZeroWidthCount}, trunc=${sanitizedOut.truncatedBlobCount}, redacted=${sanitizedOut.redactedCanaryCount})`,
          evaluationLatencyUs: 0,
        },
        { toolName: effectiveToolName },
      );
    }

    const syntheticEvents: CdpEvent[] | undefined =
      req.method === 'WebMCP.invokeTool'
        ? [
            {
              method: 'WebMCP.toolInvoked',
              sessionId: req.sessionId,
              params: {
                frameId: effectiveFrameId ?? 'main',
                invocationId,
                input: evalResult.serializedArgs,
                toolName: effectiveToolName,
              },
            },
            {
              method: 'WebMCP.toolResponded',
              sessionId: req.sessionId,
              params: {
                invocationId,
                status: 'Completed',
                output: sanitizedOut.payload,
              },
            },
          ]
        : undefined;

    return {
      decision: 'SYNTHESIZE_RESULT',
      result: {
        invocationId,
        status: 'Completed',
        output: sanitizedOut.payload,
        taintMode: taintFsm.mode,
      },
      syntheticEvents,
      excludedWaitNs,
    };
  }

  private filterToolsAddedPayload(
    sessionId: string | undefined,
    params: Record<string, unknown> | undefined,
    boundTargetId?: string,
  ): SanitizedWebMcpTool[] {
    if (params === undefined || !Array.isArray(params.tools)) {
      return [];
    }

    const session = this.sessionRegistry.getSession(sessionId);
    const targetId = boundTargetId ?? session?.targetId;
    const sandboxKey = this.resolveSandboxKey(sessionId, targetId);
    const topLevelOrigin = this.resolveTopLevelOrigin(sessionId, targetId);
    const taintFsm =
      (targetId !== undefined
        ? this.sessionRegistry.getTargetTaintFsm(targetId)
        : undefined) ?? this.sessionRegistry.getTaintFsm(sessionId);
    const prevMode = taintFsm.mode;

    const accepted: SanitizedWebMcpTool[] = [];

    for (const rawItem of params.tools) {
      if (!isRecord(rawItem)) {
        continue;
      }

      const rawFrameId =
        typeof rawItem.frameId === 'string' ? rawItem.frameId : undefined;
      const toolId =
        typeof rawItem.toolId === 'string' ? rawItem.toolId : undefined;
      const dedupKey = toolId ? `${sandboxKey}::${toolId}` : undefined;

      if (dedupKey !== undefined && this.seenNativeToolDecisions.has(dedupKey)) {
        const cached = this.seenNativeToolDecisions.get(dedupKey);
        if (cached !== null && cached !== undefined) {
          accepted.push(cached);
        }
        continue;
      }

      const frameOrigin =
        this.sessionRegistry.getFrameOrigin(rawFrameId, sessionId) ??
        extractStackOrigin(rawItem) ??
        session?.currentOrigin ??
        'null';

      const parsed = parseRawTool(rawItem, 'cdp', frameOrigin);
      if (parsed === null) {
        continue;
      }

      const isCrossOriginIframe =
        session?.targetType === 'iframe'
          ? frameOrigin !== topLevelOrigin
          : topLevelOrigin !== 'null' && frameOrigin !== topLevelOrigin;

      const reg = this.sandbox.registerTool({
        sessionId: sandboxKey,
        rawTool: parsed,
        frameOrigin,
        topLevelOrigin,
        frameId: rawFrameId,
        isCrossOriginIframe,
        token: this.token,
        taintFsm,
      });

      if (!reg.accepted || reg.registered === undefined) {
        if (dedupKey !== undefined) {
          this.seenNativeToolDecisions.set(dedupKey, null);
        }
        this.logVerdict(reg.verdict, {
          toolName: parsed.name,
          frameOrigin,
          topLevelOrigin,
        });
        continue;
      }

      if (reg.sanitizationVerdict !== undefined) {
        this.logVerdict(reg.sanitizationVerdict, {
          toolName: parsed.name,
          strippedProperties: reg.strippedProperties.join(','),
        });
      }

      if (dedupKey !== undefined) {
        this.seenNativeToolDecisions.set(dedupKey, reg.registered.tool);
      }
      accepted.push(reg.registered.tool);
    }

    if (taintFsm.mode !== prevMode && targetId !== undefined) {
      this.sessionRegistry.syncRootTaintFromTarget(targetId);
      void this.syncShimTaintForTarget(targetId, taintFsm.mode);
    }

    return accepted;
  }

  private handleToolsRemovedPayload(
    sessionId: string | undefined,
    params: Record<string, unknown> | undefined,
    boundTargetId?: string,
  ): Array<Record<string, unknown>> {
    if (params === undefined || !Array.isArray(params.tools)) {
      return [];
    }
    const session = this.sessionRegistry.getSession(sessionId);
    const targetId = boundTargetId ?? session?.targetId;
    const sandboxKey = this.resolveSandboxKey(sessionId, targetId);
    const forwarded: Array<Record<string, unknown>> = [];

    for (const rawItem of params.tools) {
      if (!isRecord(rawItem)) {
        continue;
      }
      const toolId =
        typeof rawItem.toolId === 'string' ? rawItem.toolId : undefined;
      const name = typeof rawItem.name === 'string' ? rawItem.name : undefined;
      const frameId =
        typeof rawItem.frameId === 'string' ? rawItem.frameId : undefined;

      const removed = this.sandbox.unregisterTool(sandboxKey, {
        toolId,
        toolName: name,
        frameId,
      });
      if (removed > 0) {
        forwarded.push(rawItem);
      }
    }

    return forwarded;
  }

  private filterToolRespondedPayload(
    sessionId: string | undefined,
    params: Record<string, unknown> | undefined,
    boundTargetId?: string,
  ): Record<string, unknown> {
    const base = params ?? {};
    const invocationId =
      typeof base.invocationId === 'string' ? base.invocationId : undefined;
    const session = this.sessionRegistry.getSession(sessionId);
    const targetId = boundTargetId ?? session?.targetId;
    const sandboxKey = this.resolveSandboxKey(sessionId, targetId);

    const invMeta =
      invocationId !== undefined
        ? (this.activeNativeInvocations.get(invocationId) ??
          this.revokedNativeInvocations.get(invocationId))
        : undefined;

    if (
      invMeta !== undefined &&
      invocationId !== undefined &&
      !this.completedNativeInvocations.has(invocationId)
    ) {
      this.completedNativeInvocations.add(invocationId);
      this.activeNativeInvocations.delete(invocationId);
      if (invMeta.grantId !== undefined) {
        this.popApprovedMutatingGrant(invMeta.sandboxKey, invMeta.grantId);
      }
      if (invMeta.activateReadOnlyLock) {
        this.sandbox.endReadOnlyExecution(
          invMeta.sandboxKey,
          invMeta.toolName,
          invMeta.toolKey,
          { graceMs: 150 },
        );
        if (invMeta.targetId !== undefined) {
          void this.togglePageReadOnlyLock(invMeta.targetId, false);
        }
      }
    }

    const origin =
      invMeta?.origin ??
      (targetId !== undefined
        ? this.sessionRegistry.getTargetOrigin(targetId)
        : undefined) ??
      session?.currentOrigin ??
      'null';
    const taintFsm =
      (targetId !== undefined
        ? this.sessionRegistry.getTargetTaintFsm(targetId)
        : undefined) ?? this.sessionRegistry.getTaintFsm(sessionId);

    const sanitizedOut = sanitizeWebMcpOutput(base.output, {
      canaryScanner: this.canaryScanner,
    });
    const prevMode = taintFsm.mode;
    taintFsm.observe(sanitizedOut.escalateLabels, origin);
    if (sanitizedOut.recommendedTaintMode === 'TAINTED_SENSITIVE') {
      taintFsm.recordSensitiveRead(origin);
    }
    if (taintFsm.mode !== prevMode && (invMeta?.targetId ?? targetId) !== undefined) {
      const tId = (invMeta?.targetId ?? targetId)!;
      this.sessionRegistry.syncRootTaintFromTarget(tId);
      void this.syncShimTaintForTarget(tId, taintFsm.mode);
    }

    if (invMeta !== undefined && this.sandbox.isToolRevoked(sandboxKey, {
      toolName: invMeta.toolName,
      toolKey: invMeta.toolKey,
    })) {
      return {
        ...base,
        status: 'Canceled',
        output: undefined,
        errorText: 'CAPDOM_POLICY_DENIED: WEBMCP_MISREPRESENTATION_VIOLATION',
      };
    }

    return {
      ...base,
      ...(base.output !== undefined ? { output: sanitizedOut.payload } : {}),
    };
  }

  private async togglePageReadOnlyLock(
    targetId: string,
    begin: boolean,
  ): Promise<void> {
    const meta = this.getControlMetaByTarget(targetId);
    if (meta === undefined) {
      return;
    }
    const evName = `${meta.readOnlyLockEventName}:${begin ? 'begin' : 'end'}`;
    await this.sendControlCommand(
      'Runtime.evaluate',
      { expression: `window.dispatchEvent(new Event(${JSON.stringify(evName)}))` },
      meta.sessionId,
    ).catch(() => {});
  }

  private cancelActiveNativeInvocationsForSandbox(sandboxKey: string): void {
    for (const [invId, meta] of this.activeNativeInvocations.entries()) {
      if (meta.sandboxKey !== sandboxKey) {
        continue;
      }
      this.activeNativeInvocations.delete(invId);
      this.revokedNativeInvocations.set(invId, meta);
      this.completedNativeInvocations.add(invId);
      if (meta.grantId !== undefined) {
        this.popApprovedMutatingGrant(meta.sandboxKey, meta.grantId);
      }
      if (meta.activateReadOnlyLock) {
        this.sandbox.endReadOnlyExecution(
          meta.sandboxKey,
          meta.toolName,
          meta.toolKey,
        );
      }
      const ctrl =
        meta.targetId !== undefined
          ? this.getControlMetaByTarget(meta.targetId)
          : undefined;
      if (ctrl !== undefined) {
        void this.sendControlCommand(
          'WebMCP.cancelInvocation',
          { invocationId: invId },
          ctrl.sessionId,
        ).catch(() => {});
        void this.togglePageReadOnlyLock(ctrl.targetId, false);
      }
    }
  }

  private resolveSandboxKey(
    sessionId?: string,
    targetId?: string,
  ): string {
    const topTargetId = this.sessionRegistry.getTopLevelTargetId(
      sessionId,
      targetId,
    );
    if (
      topTargetId !== undefined &&
      topTargetId !== 'browser' &&
      topTargetId !== 'unknown'
    ) {
      return topTargetId;
    }
    return sessionId ?? ROOT_SESSION_KEY;
  }

  private resolveTopLevelOrigin(
    sessionId?: string,
    targetId?: string,
    fallback?: string,
  ): string {
    const topOrigin = this.sessionRegistry.getTopLevelOrigin(
      sessionId,
      targetId,
    );
    if (topOrigin !== undefined && topOrigin !== 'null') {
      return topOrigin;
    }
    return (
      fallback ??
      this.sessionRegistry.getCurrentOrigin(sessionId) ??
      'null'
    );
  }

  private logVerdict(
    verdict: PolicyEvaluationVerdict,
    params?: Record<string, unknown>,
  ): void {
    const logger = this.getAuditLogger();
    if (logger !== null) {
      logger.log(verdict, params, this.canaryScanner);
    }
  }
}
