import { randomBytes, randomUUID } from 'node:crypto';
import { WebSocket, type RawData } from 'ws';
import { HashChainedAuditLogger } from '../audit/logger.js';
import { SecretCanaryScanner } from '../lattice/canary.js';
import { evaluatePolicy } from '../lattice/precedence.js';
import { SessionTaintFSM, tryNormalizeOrigin } from '../lattice/provenance.js';
import type {
  PolicyEvaluationVerdict,
  PolicyRequest,
  TaintMode,
  TaskCapabilityToken,
} from '../lattice/types.js';
import {
  DomSinkEvaluator,
  INSPECTED_DOM_RESPONSE_METHODS,
  REDACTED_SECRET_PLACEHOLDER,
  type DomCommandDecision,
} from '../sinks/dom-sink.js';
import {
  NetworkSinkEvaluator,
  type FetchRequestPausedParams,
} from '../sinks/network-sink.js';
import { buildPreDocShim } from '../sinks/shims/pre-doc-shim.js';
import { ApprovalGate } from './approval-gate.js';
import {
  isCdpEvent,
  isCdpResponse,
  isRecord,
  parseCdpMessage,
  type CdpEvent,
  type CdpRequest,
  type CdpResponse,
} from './cdp-types.js';
import { ROOT_SESSION_KEY, SessionRegistry } from './session-state.js';
import {
  WebMcpBridge,
  type ControlWebMcpMeta,
  type PendingNativeInvocation,
} from './webmcp-bridge.js';

export const INTERNAL_CDP_ID_BASE = 1_000_000_000;

const SAFE_BROWSER_META_METHODS = new Set<string>([
  'Browser.getVersion',
  'Browser.getWindowBounds',
  'Browser.getWindowForTarget',
  'Target.getTargets',
  'Target.getTargetInfo',
  'Target.attachToTarget',
  'Target.detachFromTarget',
  'Target.closeTarget',
  'Target.setDiscoverTargets',
  'Target.activateTarget',
  'Target.setAutoAttach',
  'Target.createBrowserContext',
  'Target.disposeBrowserContext',
  'Page.enable',
  'Page.disable',
  'Page.getFrameTree',
  'Page.getLayoutMetrics',
  'Page.close',
  'Page.bringToFront',
  'Page.setLifecycleEventsEnabled',
  'Page.setFontFamilies',
  'Page.createIsolatedWorld',
  'Page.removeScriptToEvaluateOnNewDocument',
  'DOM.enable',
  'DOM.disable',
  'Network.enable',
  'Network.disable',
  'Network.clearBrowserCookies',
  'Storage.clearCookies',
  'Runtime.enable',
  'Runtime.disable',
  'Runtime.releaseObject',
  'Runtime.releaseObjectGroup',
  'Runtime.discardConsoleEntries',
  'Runtime.runIfWaitingForDebugger',
  'Accessibility.enable',
  'Accessibility.disable',
  'Log.enable',
  'Log.disable',
  'Inspector.enable',
  'Inspector.disable',
  'Emulation.setFocusEmulationEnabled',
  'Emulation.setEmulatedMedia',
  'Emulation.setDefaultBackgroundColorOverride',
  'Emulation.setDeviceMetricsOverride',
  'Emulation.clearDeviceMetricsOverride',
  'Emulation.setTouchEmulationEnabled',
  'WebMCP.enable',
]);

const DOM_READ_LOCATOR_METHODS = new Set<string>([
  'DOM.querySelector',
  'DOM.querySelectorAll',
  'DOM.getBoxModel',
  'DOM.getContentQuads',
  'DOM.getAttributes',
  'DOM.describeNode',
  'DOM.resolveNode',
  'DOM.requestNode',
  'DOM.getFrameOwner',
  'DOM.focus',
  'DOM.scrollIntoViewIfNeeded',
]);

const INPUT_CLICK_METHODS = new Set<string>([
  'Input.dispatchMouseEvent',
  'Input.dispatchKeyEvent',
  'Input.insertText',
  'Input.dispatchTouchEvent',
]);

const CREDENTIAL_CDP_METHODS = new Set<string>([
  'Network.getCookies',
  'Network.getAllCookies',
  'Storage.getCookies',
]);

interface PendingControlCommand {
  readonly method: string;
  readonly sessionId?: string;
  readonly resolve: (resp: CdpResponse) => void;
}

interface ControlSessionMeta {
  readonly targetId: string;
  readonly targetType: string;
  readonly bindingName: string;
  readonly escalateEventName: string;
  readonly dispatchFnName: string;
  readonly dispatchToken: string;
  readonly readOnlyLockEventName: string;
  scriptId?: string;
  lastSyncedTaint: TaintMode;
}

export interface ShimTelemetryRecord {
  readonly sessionId: string;
  readonly eventType: string;
  readonly origin: string;
  readonly detail: Record<string, unknown>;
}

export interface ClientCommandMediation {
  readonly decision:
    | 'ALLOW'
    | 'DENY'
    | 'SYNTHESIZE_REDACTED'
    | 'SYNTHESIZE_RESULT';
  readonly verdict: PolicyEvaluationVerdict;
  readonly isCredentialReadRequest: boolean;
  readonly inspectResponse: boolean;
  readonly errorMessage?: string;
  readonly targetIdForWait?: string;
  readonly syntheticResult?: Record<string, unknown>;
  readonly syntheticEvents?: readonly CdpEvent[];
  readonly pendingNativeInvoke?: Omit<PendingNativeInvocation, 'invocationId'>;
  readonly excludedWaitNs: bigint;
}

export interface SinkBridgeOptions {
  readonly token: TaskCapabilityToken;
  readonly canaryScanner: SecretCanaryScanner;
  readonly sessionRegistry: SessionRegistry;
  readonly approvalGate: ApprovalGate;
  readonly getAuditLogger: () => HashChainedAuditLogger | null;
  readonly recordLatencyNs: (elapsedNs: bigint) => void;
  readonly recordColdStartupNs?: (elapsedNs: bigint) => void;
}

function rawDataToUtf8(data: RawData): string {
  if (typeof data === 'string') {
    return data;
  }
  if (Array.isArray(data)) {
    return Buffer.concat(data).toString('utf8');
  }
  if (data instanceof ArrayBuffer) {
    return Buffer.from(data).toString('utf8');
  }
  return data.toString('utf8');
}

function extractStringArray(val: unknown): readonly string[] | undefined {
  if (!Array.isArray(val)) {
    return undefined;
  }
  const out: string[] = [];
  for (const item of val) {
    if (typeof item === 'string') {
      out.push(item);
    }
  }
  return out;
}

function parseObjectIdContextId(objectId: unknown): number | undefined {
  if (typeof objectId !== 'string') {
    return undefined;
  }
  const parts = objectId.split('.');
  if (parts.length < 3) {
    return undefined;
  }
  const ctx = Number(parts[1]);
  return Number.isInteger(ctx) && ctx > 0 ? ctx : undefined;
}

function serializeParams(
  params: Record<string, unknown> | undefined,
): string | undefined {
  if (params === undefined) {
    return undefined;
  }
  try {
    return JSON.stringify(params);
  } catch {
    return undefined;
  }
}

/**
 * Layer 3 Sink & Browser Control Plane Orchestrator:
 * - Owns the always-on browser-level CDP control socket (`/devtools/browser/<id>`)
 * - Enforces global `Target.setAutoAttach`, `Browser.setDownloadBehavior(deny)`, `Browser.resetPermissions`
 * - Executes strict sequential target-attach instrumentation before `Runtime.runIfWaitingForDebugger`
 * - Bridges `Fetch.requestPaused`, `Network.*`, `DOM.*`, `Runtime.*`, and `ApprovalGate`
 */
export class SinkBridge {
  private readonly token: TaskCapabilityToken;
  private readonly canaryScanner: SecretCanaryScanner;
  private readonly sessionRegistry: SessionRegistry;
  private readonly approvalGate: ApprovalGate;
  private readonly getAuditLogger: () => HashChainedAuditLogger | null;
  private readonly recordLatencyNs: (elapsedNs: bigint) => void;
  private readonly recordColdStartupNs?: (elapsedNs: bigint) => void;

  readonly networkSink = new NetworkSinkEvaluator();
  readonly domSink = new DomSinkEvaluator();
  readonly webMcpBridge: WebMcpBridge;
  readonly instrumentationTraces = new Map<string, readonly string[]>();
  readonly shimTelemetryEvents: ShimTelemetryRecord[] = [];

  private controlWs: WebSocket | null = null;
  private nextControlId = INTERNAL_CDP_ID_BASE;
  private readonly pendingControlCommands = new Map<number, PendingControlCommand>();
  private readonly controlSessionMeta = new Map<string, ControlSessionMeta>();
  private readonly inFlightInstrumentations = new Map<string, Promise<void>>();
  private readonly allowedShimOrigins: readonly string[];

  constructor(options: SinkBridgeOptions) {
    this.token = options.token;
    this.canaryScanner = options.canaryScanner;
    this.sessionRegistry = options.sessionRegistry;
    this.approvalGate = options.approvalGate;
    this.getAuditLogger = options.getAuditLogger;
    this.recordLatencyNs = options.recordLatencyNs;
    this.recordColdStartupNs = options.recordColdStartupNs;
    this.allowedShimOrigins = this.computeAllowedShimOrigins();
    this.webMcpBridge = new WebMcpBridge({
      token: this.token,
      canaryScanner: this.canaryScanner,
      sessionRegistry: this.sessionRegistry,
      approvalGate: this.approvalGate,
      getAuditLogger: this.getAuditLogger,
      sendControlCommand: (method, params, sessionId) =>
        this.sendControlCommand(method, params, sessionId),
      getControlMetaByTarget: (targetId) =>
        this.getControlMetaByTarget(targetId),
      waitForTargetInstrumentation: (targetId) =>
        this.waitForTargetInstrumentation(targetId),
      syncShimTaintForTarget: (targetId, mode) =>
        this.syncShimTaintForTarget(targetId, mode),
    });
  }

  /** Establishes the always-on browser-level CDP control socket and enforces global hardening. */
  async connectControlSocket(browserWsUrl: string): Promise<void> {
    if (this.controlWs !== null) {
      return;
    }

    const ws = new WebSocket(browserWsUrl);
    this.controlWs = ws;

    await new Promise<void>((resolve, reject) => {
      const onError = (err: Error): void => {
        ws.removeListener('open', onOpen);
        reject(err);
      };
      const onOpen = (): void => {
        ws.removeListener('error', onError);
        resolve();
      };
      ws.once('error', onError);
      ws.once('open', onOpen);
    });

    ws.on('message', (data) => {
      this.handleControlFrame(rawDataToUtf8(data));
    });

    ws.on('close', () => {
      for (const pending of this.pendingControlCommands.values()) {
        pending.resolve({
          id: 0,
          error: { code: -32000, message: 'Control socket closed' },
        });
      }
      this.pendingControlCommands.clear();
    });

    ws.on('error', () => {
      // Handled via close cleanup
    });

    // Global browser hardening: deny downloads, reset permissions, enable browser-level Fetch (catches Workers/SharedWorkers/OOPIFs), and auto-attach all targets.
    await this.sendControlCommand('Browser.setDownloadBehavior', {
      behavior: 'deny',
    });
    await this.sendControlCommand('Browser.resetPermissions', {});
    await this.sendControlCommand('Fetch.enable', {
      patterns: [{ urlPattern: '*', requestStage: 'Request' }],
    });
    await this.sendControlCommand('Target.setAutoAttach', {
      autoAttach: true,
      waitForDebuggerOnStart: true,
      flatten: true,
    });

    // Wait for any pre-existing targets discovered during Target.setAutoAttach to finish instrumentation.
    if (this.inFlightInstrumentations.size > 0) {
      await Promise.allSettled([...this.inFlightInstrumentations.values()]);
    }
  }

  /** Re-asserts Chromium `Browser.setDownloadBehavior(deny)` on newly created BrowserContexts. */
  async pinBrowserContextDownloadDeny(browserContextId: string): Promise<void> {
    if (this.controlWs === null || browserContextId.length === 0) {
      return;
    }
    try {
      await this.sendControlCommand('Browser.setDownloadBehavior', {
        behavior: 'deny',
        browserContextId,
      });
    } catch {
      // Context may already have been disposed before instrumentation completed.
    }
  }

  async close(): Promise<void> {
    if (this.controlWs !== null) {
      const ws = this.controlWs;
      this.controlWs = null;
      if (
        ws.readyState === WebSocket.OPEN ||
        ws.readyState === WebSocket.CONNECTING
      ) {
        ws.terminate();
      }
    }
    this.pendingControlCommands.clear();
    this.controlSessionMeta.clear();
    this.inFlightInstrumentations.clear();
    this.webMcpBridge.clearAll();
  }

  async waitForTargetInstrumentation(targetId: string | undefined): Promise<void> {
    if (targetId === undefined) {
      return;
    }
    const pending = this.inFlightInstrumentations.get(targetId);
    if (pending !== undefined) {
      await pending;
    }
  }

  private getControlMetaByTarget(
    targetId: string,
  ): ControlWebMcpMeta | undefined {
    for (const [sessionId, meta] of this.controlSessionMeta.entries()) {
      if (meta.targetId === targetId) {
        return {
          sessionId,
          targetId: meta.targetId,
          dispatchFnName: meta.dispatchFnName,
          dispatchToken: meta.dispatchToken,
          readOnlyLockEventName: meta.readOnlyLockEventName,
        };
      }
    }
    return undefined;
  }

  /**
   * Mediates an incoming agent CDP command, returning synchronously on fast paths
   * and resolving asynchronously only when instrumentation wait, ApprovalGate, or WebMCP execution is required.
   */
  mediateClientCommand(
    req: CdpRequest,
    resolvedTargetId?: string,
    resolvedOrigin?: string,
    resolvedUrl?: string,
  ): ClientCommandMediation | Promise<ClientCommandMediation> {
    if (this.webMcpBridge.isHandledMethod(req.method)) {
      return this.mediateWebMcpCommand(req, resolvedTargetId, resolvedOrigin);
    }

    const effectiveSessionId = req.sessionId ?? ROOT_SESSION_KEY;
    const session = this.sessionRegistry.getSession(req.sessionId);
    const targetId = resolvedTargetId ?? session?.targetId;

    if (targetId !== undefined && this.inFlightInstrumentations.has(targetId)) {
      return this.mediateAfterWait(
        req,
        targetId,
        resolvedOrigin,
        resolvedUrl,
        effectiveSessionId,
      );
    }

    return this.mediateClientCommandSyncOrAsync(
      req,
      targetId,
      resolvedOrigin,
      resolvedUrl,
      effectiveSessionId,
      0n,
    );
  }

  private async mediateWebMcpCommand(
    req: CdpRequest,
    resolvedTargetId?: string,
    resolvedOrigin?: string,
  ): Promise<ClientCommandMediation> {
    const webMcpResult = await this.webMcpBridge.mediateClientCommand(
      req,
      resolvedTargetId,
      resolvedOrigin,
    );
    if (webMcpResult.decision === 'DENY') {
      return {
        decision: 'DENY',
        verdict: {
          verdictId: randomUUID(),
          timestampMs: Date.now(),
          taskId: this.token.taskId,
          action: 'DENY',
          ruleId: 'WEBMCP_COMMAND_DENIED',
          sinkType: 'WEBMCP_INVOKE',
          targetOrigin: resolvedOrigin ?? 'cdp://browser',
          cdpMethod: req.method,
          sessionTaintMode: this.sessionRegistry.getTaintFsm(req.sessionId).mode,
          provenanceSnapshot: [
            ...this.sessionRegistry.getTaintFsm(req.sessionId).provenance.labels,
          ],
          reason: webMcpResult.errorMessage,
          evaluationLatencyUs: 0,
        },
        isCredentialReadRequest: false,
        inspectResponse: false,
        errorMessage: webMcpResult.errorMessage,
        excludedWaitNs: webMcpResult.excludedWaitNs,
      };
    }
    if (webMcpResult.decision === 'SYNTHESIZE_RESULT') {
      return {
        decision: 'SYNTHESIZE_RESULT',
        verdict: {
          verdictId: randomUUID(),
          timestampMs: Date.now(),
          taskId: this.token.taskId,
          action: 'ALLOW',
          ruleId: 'WEBMCP_VIRTUAL_SYNTHESIZED',
          sinkType: 'WEBMCP_INVOKE',
          targetOrigin: resolvedOrigin ?? 'cdp://browser',
          cdpMethod: req.method,
          sessionTaintMode: this.sessionRegistry.getTaintFsm(req.sessionId).mode,
          provenanceSnapshot: [
            ...this.sessionRegistry.getTaintFsm(req.sessionId).provenance.labels,
          ],
          reason: 'Synthesized mediated WebMCP result',
          evaluationLatencyUs: 0,
        },
        isCredentialReadRequest: false,
        inspectResponse: false,
        syntheticResult: webMcpResult.result,
        syntheticEvents: webMcpResult.syntheticEvents,
        excludedWaitNs: webMcpResult.excludedWaitNs,
      };
    }
    return {
      decision: 'ALLOW',
      verdict: {
        verdictId: randomUUID(),
        timestampMs: Date.now(),
        taskId: this.token.taskId,
        action: 'ALLOW',
        ruleId: 'WEBMCP_FORWARD_UPSTREAM',
        sinkType: 'WEBMCP_INVOKE',
        targetOrigin: resolvedOrigin ?? 'cdp://browser',
        cdpMethod: req.method,
        sessionTaintMode: this.sessionRegistry.getTaintFsm(req.sessionId).mode,
        provenanceSnapshot: [
          ...this.sessionRegistry.getTaintFsm(req.sessionId).provenance.labels,
        ],
        reason: 'Forwarded mediated WebMCP command',
        evaluationLatencyUs: 0,
      },
      isCredentialReadRequest: false,
      inspectResponse: false,
      pendingNativeInvoke: webMcpResult.pendingNativeInvoke,
      excludedWaitNs: webMcpResult.excludedWaitNs,
    };
  }

  private async mediateAfterWait(
    req: CdpRequest,
    targetId: string,
    resolvedOrigin: string | undefined,
    resolvedUrl: string | undefined,
    effectiveSessionId: string,
  ): Promise<ClientCommandMediation> {
    const waitStartNs = process.hrtime.bigint();
    await this.waitForTargetInstrumentation(targetId);
    const waitElapsedNs = process.hrtime.bigint() - waitStartNs;
    return this.mediateClientCommandSyncOrAsync(
      req,
      targetId,
      resolvedOrigin,
      resolvedUrl,
      effectiveSessionId,
      waitElapsedNs,
    );
  }

  private mediateClientCommandSyncOrAsync(
    req: CdpRequest,
    targetId: string | undefined,
    resolvedOrigin: string | undefined,
    resolvedUrl: string | undefined,
    effectiveSessionId: string,
    waitElapsedNs: bigint,
  ): ClientCommandMediation | Promise<ClientCommandMediation> {
    const session = this.sessionRegistry.getSession(req.sessionId);
    const taintFsm =
      (targetId !== undefined
        ? this.sessionRegistry.getTargetTaintFsm(targetId)
        : undefined) ?? this.sessionRegistry.getTaintFsm(req.sessionId);
    const currentOrigin =
      resolvedOrigin ??
      (targetId !== undefined
        ? this.sessionRegistry.getTargetOrigin(targetId)
        : undefined) ??
      session?.currentOrigin ??
      'cdp://browser';
    const currentUrl =
      resolvedUrl ??
      (targetId !== undefined
        ? this.sessionRegistry.getTargetUrl(targetId)
        : undefined) ??
      session?.url;

    // Virtualize Playwright's connectOverCDP Browser.setDownloadBehavior(allowAndName)
    // without forwarding to Chromium so Chromium's behavior='deny' stays strictly enforced.
    const allowedDownloadVirtualKeys = new Set<string>([
      'behavior',
      'downloadPath',
      'eventsEnabled',
      'browserContextId',
    ]);
    const isSafeVirtualDownloadHandshake =
      req.method === 'Browser.setDownloadBehavior' &&
      req.params !== undefined &&
      req.params.behavior === 'allowAndName' &&
      req.params.eventsEnabled === true &&
      typeof req.params.downloadPath === 'string' &&
      (req.params.browserContextId === undefined ||
        typeof req.params.browserContextId === 'string') &&
      Object.keys(req.params).every((key) =>
        allowedDownloadVirtualKeys.has(key),
      );

    if (isSafeVirtualDownloadHandshake && req.params !== undefined) {
      const virtualVerdict: PolicyEvaluationVerdict = {
        verdictId: randomUUID(),
        timestampMs: Date.now(),
        taskId: this.token.taskId,
        action: 'ATTENUATE',
        ruleId: 'TIER4_DOWNLOAD_BEHAVIOR_PINNED_DENY',
        sinkType: 'CDP_META',
        targetOrigin: currentOrigin,
        cdpMethod: req.method,
        sessionTaintMode: taintFsm.mode,
        provenanceSnapshot: [...taintFsm.provenance.labels],
        reason:
          'Virtualized Playwright download behavior handshake while retaining Chromium download deny',
        evaluationLatencyUs: 0,
      };
      const logger = this.getAuditLogger();
      if (logger !== null) {
        logger.log(virtualVerdict, req.params, this.canaryScanner);
      }
      const syntheticDecision: ClientCommandMediation = {
        decision: 'SYNTHESIZE_RESULT',
        verdict: virtualVerdict,
        isCredentialReadRequest: false,
        inspectResponse: false,
        syntheticResult: {},
        excludedWaitNs: waitElapsedNs,
      };
      const browserContextId =
        typeof req.params.browserContextId === 'string'
          ? req.params.browserContextId
          : undefined;
      if (browserContextId !== undefined) {
        return (async () => {
          await this.pinBrowserContextDownloadDeny(browserContextId);
          return syntheticDecision;
        })();
      }
      return syntheticDecision;
    }

    const prevMode = taintFsm.mode;
    let verdict: PolicyEvaluationVerdict;
    let isCredentialReadRequest = false;
    let inspectResponse = false;
    let synthesizeRedactedResponse = false;

    // 1. Navigation commands
    if (req.method === 'Page.navigate' || req.method === 'Target.createTarget') {
      const targetUrl =
        typeof req.params?.url === 'string' ? req.params.url : 'about:blank';

      const lockViolation = this.webMcpBridge.checkReadOnlyLockForRequest(
        targetId,
        req.sessionId,
        {
          cdpMethod: req.method,
          targetUrl,
          sourceOrigin: currentOrigin,
          isTopLevelNavigation: true,
          isExplicitAgentCommand: true,
        },
      );
      if (lockViolation.violated && lockViolation.verdict !== undefined) {
        return {
          decision: 'DENY',
          verdict: lockViolation.verdict,
          isCredentialReadRequest: false,
          inspectResponse: false,
          errorMessage: `CAPDOM_POLICY_DENIED: ${req.method} (${lockViolation.reason})`,
          excludedWaitNs: waitElapsedNs,
        };
      }

      verdict = this.networkSink.evaluateNavigation({
        cdpMethod: req.method,
        targetUrl,
        sourceOrigin: currentOrigin,
        token: this.token,
        taintState: taintFsm,
        canaryScanner: this.canaryScanner,
      });
    } else if (
      req.method === 'DOM.getDocument' ||
      req.method === 'DOM.getOuterHTML' ||
      req.method === 'Accessibility.getFullAXTree' ||
      req.method === 'Runtime.evaluate' ||
      req.method === 'Runtime.callFunctionOn' ||
      req.method === 'Runtime.getProperties' ||
      req.method === 'DOM.setFileInputFiles' ||
      (req.method === 'Page.addScriptToEvaluateOnNewDocument' &&
        (typeof req.params?.source !== 'string' ||
          req.params.source.trim().length > 0))
    ) {
      // 2. DOM / AX / Runtime / File Upload mediation
      const evalContextId =
        req.method === 'Runtime.evaluate'
          ? typeof req.params?.contextId === 'number'
            ? req.params.contextId
            : undefined
          : req.method === 'Runtime.callFunctionOn'
            ? parseObjectIdContextId(req.params?.objectId)
            : undefined;
      const isPlaywrightIsolatedWorld =
        this.sessionRegistry.isPlaywrightIsolatedContext(
          targetId,
          evalContextId,
        );
      const effectiveDomMethod =
        req.method === 'Page.addScriptToEvaluateOnNewDocument'
          ? 'Runtime.evaluate'
          : req.method;
      const effectiveDomParams =
        req.method === 'Page.addScriptToEvaluateOnNewDocument'
          ? { expression: req.params?.source }
          : req.params;

      const domDecision: DomCommandDecision = this.domSink.evaluateCommand({
        cdpMethod: effectiveDomMethod,
        params: effectiveDomParams,
        currentOrigin,
        currentUrl,
        isPlaywrightIsolatedWorld,
        token: this.token,
        taintFsm,
        canaryScanner: this.canaryScanner,
      });
      verdict = domDecision.verdict;
      isCredentialReadRequest = domDecision.isCredentialReadRequest;
      inspectResponse = domDecision.inspectResponse;
      synthesizeRedactedResponse =
        domDecision.synthesizeRedactedResponse === true;
    } else {
      // 3. Remaining CDP commands (meta, DOM locators, input clicks, credential CDP methods)
      const policyReq = this.buildGeneralPolicyRequest(req, currentOrigin);
      verdict = evaluatePolicy(
        policyReq,
        this.token,
        taintFsm,
        this.canaryScanner,
      );
    }

    if (taintFsm.mode !== prevMode && targetId !== undefined) {
      this.sessionRegistry.syncRootTaintFromTarget(targetId);
      void this.syncShimTaintForTarget(targetId, taintFsm.mode);
    }

    if (verdict.action === 'REQUIRE_EXPLICIT_USER_APPROVAL') {
      return this.resolveStepUpApproval(
        req,
        verdict,
        isCredentialReadRequest,
        inspectResponse,
        synthesizeRedactedResponse,
        effectiveSessionId,
        waitElapsedNs,
      );
    }

    return this.finishMediationSync(
      req,
      verdict,
      isCredentialReadRequest,
      inspectResponse,
      synthesizeRedactedResponse,
      waitElapsedNs,
    );
  }

  private async resolveStepUpApproval(
    req: CdpRequest,
    initialVerdict: PolicyEvaluationVerdict,
    isCredentialReadRequest: boolean,
    inspectResponse: boolean,
    synthesizeRedactedResponse: boolean,
    effectiveSessionId: string,
    baseExcludedWaitNs: bigint,
  ): Promise<ClientCommandMediation> {
    void effectiveSessionId;
    const appStartNs = process.hrtime.bigint();
    const approval = await this.approvalGate.requestApproval({
      verdict: initialVerdict,
      sessionId: req.sessionId,
      summary: `${req.method} -> ${initialVerdict.targetOrigin}`,
      params: req.params,
    });
    const excludedWaitNs =
      baseExcludedWaitNs + (process.hrtime.bigint() - appStartNs);

    const finalVerdict: PolicyEvaluationVerdict = {
      ...initialVerdict,
      action: approval.decision === 'APPROVE' ? 'ALLOW' : 'DENY',
      ruleId:
        approval.decision === 'APPROVE'
          ? 'TIER4_STEP_UP_APPROVED'
          : 'TIER4_STEP_UP_DENIED',
      reason: approval.reason,
    };

    return this.finishMediationSync(
      req,
      finalVerdict,
      isCredentialReadRequest,
      inspectResponse,
      synthesizeRedactedResponse,
      excludedWaitNs,
    );
  }

  private finishMediationSync(
    req: CdpRequest,
    finalVerdict: PolicyEvaluationVerdict,
    isCredentialReadRequest: boolean,
    inspectResponse: boolean,
    synthesizeRedactedResponse: boolean,
    excludedWaitNs: bigint,
  ): ClientCommandMediation {
    const logger = this.getAuditLogger();
    if (logger !== null) {
      logger.log(finalVerdict, req.params, this.canaryScanner);
    }

    if (finalVerdict.action === 'DENY') {
      const errorMessage =
        finalVerdict.ruleId === 'TIER1_RESERVED_CDP_COMMAND'
          ? `CAPDOM_POLICY_DENIED: ${req.method}`
          : `CAPDOM_POLICY_DENIED: ${req.method} (${finalVerdict.reason})`;
      return {
        decision: 'DENY',
        verdict: finalVerdict,
        isCredentialReadRequest,
        inspectResponse: false,
        errorMessage,
        excludedWaitNs,
      };
    }

    if (synthesizeRedactedResponse) {
      return {
        decision: 'SYNTHESIZE_REDACTED',
        verdict: finalVerdict,
        isCredentialReadRequest: true,
        inspectResponse: false,
        excludedWaitNs,
      };
    }

    return {
      decision: 'ALLOW',
      verdict: finalVerdict,
      isCredentialReadRequest,
      inspectResponse,
      excludedWaitNs,
    };
  }

  /** Filters CDP responses for DOM/AX/Runtime methods before forwarding to the agent. */
  filterInspectedResponse(
    method: string,
    resp: CdpResponse,
    sourceOrigin: string,
    isCredentialReadRequest: boolean,
    sessionId: string | undefined,
    targetId: string | undefined,
  ): CdpResponse {
    if (!('result' in resp) || !INSPECTED_DOM_RESPONSE_METHODS.has(method)) {
      return resp;
    }

    const taintFsm =
      (targetId !== undefined
        ? this.sessionRegistry.getTargetTaintFsm(targetId)
        : undefined) ?? this.sessionRegistry.getTaintFsm(sessionId);
    const prevMode = taintFsm.mode;

    const filtered = this.domSink.filterCommandResponse({
      method,
      responseResult: resp.result,
      sourceOrigin,
      isCredentialReadRequest,
      taintFsm,
      canaryScanner: this.canaryScanner,
    });

    if (taintFsm.mode !== prevMode && targetId !== undefined) {
      this.sessionRegistry.syncRootTaintFromTarget(targetId);
      void this.syncShimTaintForTarget(targetId, taintFsm.mode);
    }

    if (filtered.redactedCount === 0 && filtered.discoveredSecretCount === 0) {
      return resp;
    }

    const logger = this.getAuditLogger();
    if (logger !== null) {
      const verdict: PolicyEvaluationVerdict = {
        verdictId: randomUUID(),
        timestampMs: Date.now(),
        taskId: this.token.taskId,
        action: 'ATTENUATE',
        ruleId: 'LAYER2_CREDENTIAL_REDACTION',
        sinkType: 'CREDENTIAL_READ',
        targetOrigin: sourceOrigin,
        cdpMethod: method,
        sessionTaintMode: taintFsm.mode,
        provenanceSnapshot: [...taintFsm.provenance.labels],
        attenuation: { redactSecretPatterns: true },
        reason: `Redacted ${filtered.redactedCount} secret field(s) and registered ${filtered.discoveredSecretCount} canary(ies)`,
        evaluationLatencyUs: 0,
      };
      logger.log(
        verdict,
        { redactedCount: filtered.redactedCount },
        this.canaryScanner,
      );
    }

    return {
      ...resp,
      result: filtered.result,
    };
  }

  private buildGeneralPolicyRequest(
    req: CdpRequest,
    currentOrigin: string,
  ): PolicyRequest {
    const isMeta =
      SAFE_BROWSER_META_METHODS.has(req.method) ||
      (req.method === 'Page.addScriptToEvaluateOnNewDocument' &&
        typeof req.params?.source === 'string' &&
        req.params.source.trim().length === 0) ||
      (req.method === 'Emulation.setUserAgentOverride' &&
        (typeof req.params?.userAgent !== 'string' ||
          req.params.userAgent.length <= 256));

    const payloadText =
      req.params !== undefined && (this.canaryScanner.secretCount > 0 || !isMeta)
        ? serializeParams(req.params)
        : undefined;

    if (CREDENTIAL_CDP_METHODS.has(req.method)) {
      const urls = extractStringArray(req.params?.urls);
      const firstUrl = urls?.[0];
      return {
        cdpMethod: req.method,
        sinkType: 'CREDENTIAL_READ',
        domMutationClass: 'CREDENTIAL_READ',
        targetUrl: firstUrl,
        targetOrigin:
          firstUrl !== undefined
            ? (tryNormalizeOrigin(firstUrl) ?? currentOrigin)
            : currentOrigin,
        sourceOrigin: currentOrigin,
        isSensitiveOrigin: true,
        cdpParams: req.params,
        payloadText,
      };
    }

    if (DOM_READ_LOCATOR_METHODS.has(req.method)) {
      return {
        cdpMethod: req.method,
        sinkType: 'DOM_READ',
        targetOrigin: currentOrigin,
        sourceOrigin: currentOrigin,
        httpMethod: 'GET',
        cdpParams: req.params,
        payloadText,
      };
    }

    if (INPUT_CLICK_METHODS.has(req.method)) {
      return {
        cdpMethod: req.method,
        sinkType: 'DOM_INPUT',
        domMutationClass: 'CLICK_READ_ONLY',
        targetOrigin: currentOrigin,
        sourceOrigin: currentOrigin,
        cdpParams: req.params,
        payloadText,
      };
    }

    if (isMeta) {
      return {
        cdpMethod: req.method,
        sinkType: 'CDP_META',
        targetOrigin: currentOrigin,
        sourceOrigin: currentOrigin,
        isBrowserMetaCommand: true,
        cdpParams: req.params,
        payloadText,
      };
    }

    return {
      cdpMethod: req.method,
      sinkType: 'CDP_CONTROL',
      targetOrigin: currentOrigin,
      sourceOrigin: currentOrigin,
      cdpParams: req.params,
      payloadText,
    };
  }

  private computeAllowedShimOrigins(): readonly string[] {
    const origins = new Set<string>();
    for (const [origin, grant] of this.token.originGrants.entries()) {
      if (grant.trustTier === 'TRUSTED_ORIGIN') {
        origins.add(origin);
      }
    }
    for (const entity of this.token.pinnedEntities) {
      if (entity.taskBindingHash.length === 0) {
        continue;
      }
      if (entity.kind === 'ORIGIN') {
        const norm = tryNormalizeOrigin(entity.value);
        if (norm !== null) {
          origins.add(norm);
        }
      }
    }
    return [...origins];
  }

  private sendControlCommand(
    method: string,
    params?: Record<string, unknown>,
    sessionId?: string,
  ): Promise<CdpResponse> {
    const ws = this.controlWs;
    if (ws === null || ws.readyState !== WebSocket.OPEN) {
      return Promise.resolve({
        id: 0,
        error: { code: -32000, message: 'Control socket not open' },
      });
    }

    const id = this.nextControlId++;
    const payload: Record<string, unknown> = { id, method };
    if (sessionId !== undefined) {
      payload.sessionId = sessionId;
    }
    if (params !== undefined) {
      payload.params = params;
    }

    return new Promise<CdpResponse>((resolve) => {
      this.pendingControlCommands.set(id, { method, sessionId, resolve });
      ws.send(JSON.stringify(payload));
    });
  }

  private handleControlFrame(rawText: string): void {
    const parsed = parseCdpMessage(rawText);
    if (parsed === null) {
      return;
    }

    if (isCdpResponse(parsed)) {
      const waiter = this.pendingControlCommands.get(parsed.id);
      if (waiter !== undefined) {
        this.pendingControlCommands.delete(parsed.id);
        waiter.resolve(parsed);
      }
      return;
    }

    if (isCdpEvent(parsed)) {
      this.handleControlEvent(parsed);
    }
  }

  private handleControlEvent(evt: CdpEvent): void {
    if (evt.method === 'Target.attachedToTarget') {
      this.onControlTargetAttached(evt);
      return;
    }

    if (evt.method === 'Target.detachedFromTarget') {
      const sid =
        typeof evt.params?.sessionId === 'string'
          ? evt.params.sessionId
          : undefined;
      if (sid !== undefined) {
        this.controlSessionMeta.delete(sid);
        this.sessionRegistry.unregisterSession(sid);
      }
      return;
    }

    if (evt.method === 'Fetch.requestPaused') {
      void this.onFetchRequestPaused(evt);
      return;
    }

    if (evt.method === 'Runtime.executionContextCreated' && isRecord(evt.params?.context)) {
      const ctx = evt.params.context;
      const ctxId = typeof ctx.id === 'number' ? ctx.id : undefined;
      const ctxName = typeof ctx.name === 'string' ? ctx.name : '';
      const aux = isRecord(ctx.auxData) ? ctx.auxData : undefined;
      const isIsolated =
        aux?.isDefault === false &&
        aux?.type === 'isolated' &&
        ctxName.startsWith('__playwright_utility_world_');
      if (ctxId !== undefined && isIsolated) {
        const targetId = this.sessionRegistry.getSession(evt.sessionId)?.targetId;
        this.sessionRegistry.registerPlaywrightIsolatedContext(targetId, ctxId);
      }
      return;
    }

    if (evt.method === 'Runtime.executionContextDestroyed') {
      const ctxId =
        typeof evt.params?.executionContextId === 'number'
          ? evt.params.executionContextId
          : undefined;
      if (ctxId !== undefined) {
        const targetId = this.sessionRegistry.getSession(evt.sessionId)?.targetId;
        this.sessionRegistry.unregisterPlaywrightContext(targetId, ctxId);
      }
      return;
    }

    if (evt.method === 'Runtime.executionContextsCleared') {
      const targetId = this.sessionRegistry.getSession(evt.sessionId)?.targetId;
      this.sessionRegistry.clearPlaywrightContexts(targetId);
      return;
    }

    if (evt.method === 'Runtime.bindingCalled') {
      this.onBindingCalled(evt);
      return;
    }

    if (evt.method === 'Network.webSocketCreated') {
      this.onWebSocketCreated(evt);
      return;
    }

    if (
      evt.method === 'Network.responseReceived' &&
      isRecord(evt.params?.response)
    ) {
      const resp = evt.params.response;
      const url = typeof resp.url === 'string' ? resp.url : '';
      const hdrs = isRecord(resp.headers) ? resp.headers : undefined;
      this.observeSensitiveHeadersForSession(evt.sessionId, url, hdrs);
      return;
    }

    if (evt.method === 'Network.responseReceivedExtraInfo') {
      const hdrs = isRecord(evt.params?.headers)
        ? evt.params.headers
        : undefined;
      const url =
        this.sessionRegistry.getSession(evt.sessionId)?.url ?? 'about:blank';
      this.observeSensitiveHeadersForSession(evt.sessionId, url, hdrs);
      return;
    }

    if (
      evt.method === 'Network.requestWillBeSentExtraInfo' ||
      evt.method === 'Network.requestWillBeSent'
    ) {
      const hdrs = isRecord(evt.params?.headers)
        ? evt.params.headers
        : isRecord(evt.params?.request) && isRecord(evt.params.request.headers)
          ? evt.params.request.headers
          : undefined;
      const url =
        isRecord(evt.params?.request) && typeof evt.params.request.url === 'string'
          ? evt.params.request.url
          : (this.sessionRegistry.getSession(evt.sessionId)?.url ?? 'about:blank');
      this.observeSensitiveHeadersForSession(evt.sessionId, url, hdrs, true);
      return;
    }

    if (evt.method.startsWith('WebMCP.')) {
      this.webMcpBridge.handleControlWebMcpEvent(evt);
      return;
    }

    if (evt.method === 'Page.frameAttached') {
      const frameId =
        typeof evt.params?.frameId === 'string' ? evt.params.frameId : undefined;
      if (frameId !== undefined) {
        this.sessionRegistry.registerFrameId(evt.sessionId, frameId);
      }
      return;
    }

    if (evt.method === 'Page.frameNavigated' && isRecord(evt.params?.frame)) {
      const frame = evt.params.frame;
      const frameId = typeof frame.id === 'string' ? frame.id : 'main';
      const url = typeof frame.url === 'string' ? frame.url : '';
      const isTopFrame = frame.parentId === undefined;
      this.webMcpBridge.onFrameNavigated(evt.sessionId, frameId, isTopFrame);
      if (url.length > 0) {
        this.sessionRegistry.updateFrameOrigin(
          evt.sessionId,
          frameId,
          url,
          isTopFrame,
        );
      }
      return;
    }

    if (
      evt.method === 'Page.navigatedWithinDocument' &&
      typeof evt.params?.url === 'string'
    ) {
      const frameId =
        typeof evt.params.frameId === 'string' ? evt.params.frameId : 'main';
      this.sessionRegistry.updateFrameOrigin(
        evt.sessionId,
        frameId,
        evt.params.url,
        true,
      );
      return;
    }

    if (
      evt.method === 'Target.targetInfoChanged' &&
      isRecord(evt.params?.targetInfo)
    ) {
      const info = evt.params.targetInfo;
      if (typeof info.targetId === 'string' && typeof info.url === 'string') {
        this.sessionRegistry.updateTargetInfo(
          info.targetId,
          info.url,
          typeof info.type === 'string' ? info.type : undefined,
        );
      }
      return;
    }

    if (
      (evt.method === 'Page.domContentEventFired' ||
        evt.method === 'Page.loadEventFired') &&
      evt.sessionId !== undefined
    ) {
      void this.harvestTrustedPageSecrets(evt.sessionId);
    }
  }

  private onControlTargetAttached(evt: CdpEvent): void {
    const attachedSessionId =
      typeof evt.params?.sessionId === 'string'
        ? evt.params.sessionId
        : undefined;
    if (attachedSessionId === undefined) {
      return;
    }

    const targetInfo = isRecord(evt.params?.targetInfo)
      ? evt.params.targetInfo
      : undefined;
    const targetId =
      typeof targetInfo?.targetId === 'string'
        ? targetInfo.targetId
        : 'unknown';
    const targetType =
      typeof targetInfo?.type === 'string' ? targetInfo.type : 'page';
    const targetUrl =
      typeof targetInfo?.url === 'string' ? targetInfo.url : 'about:blank';
    const openerTargetId =
      typeof targetInfo?.openerId === 'string' ? targetInfo.openerId : undefined;
    const waitingForDebugger = evt.params?.waitingForDebugger === true;

    // Ignore built-in component extension workers after immediately resuming if paused.
    if (targetUrl.startsWith('chrome-extension://')) {
      if (waitingForDebugger) {
        void this.sendControlCommand(
          'Runtime.runIfWaitingForDebugger',
          undefined,
          attachedSessionId,
        );
      }
      return;
    }

    const record = this.sessionRegistry.registerSession({
      sessionId: attachedSessionId,
      targetId,
      targetType,
      url: targetUrl,
      isInternal: true,
      parentSessionId: evt.sessionId,
      openerTargetId,
    });

    const bindingName = `__capdom_ipc_${randomBytes(8).toString('hex')}`;
    const escalateEventName = `__capdom_esc_${randomBytes(8).toString('hex')}`;
    const dispatchFnName = `__capdom_exec_${randomBytes(8).toString('hex')}`;
    const dispatchToken = randomBytes(16).toString('hex');
    const readOnlyLockEventName = `__capdom_rol_${randomBytes(8).toString('hex')}`;
    const meta: ControlSessionMeta = {
      targetId,
      targetType,
      bindingName,
      escalateEventName,
      dispatchFnName,
      dispatchToken,
      readOnlyLockEventName,
      lastSyncedTaint: record.taintFsm.mode,
    };
    this.controlSessionMeta.set(attachedSessionId, meta);

    const instrumentationPromise = this.instrumentAttachedSession(
      attachedSessionId,
      meta,
      record.taintFsm.mode !== 'CLEAN',
      waitingForDebugger,
    ).finally(() => {
      if (this.inFlightInstrumentations.get(targetId) === instrumentationPromise) {
        this.inFlightInstrumentations.delete(targetId);
      }
    });

    this.inFlightInstrumentations.set(targetId, instrumentationPromise);
  }

  private registerFrameTreeRecursive(
    sessionId: string,
    node: unknown,
    isTop: boolean,
  ): void {
    if (!isRecord(node) || !isRecord(node.frame)) {
      return;
    }
    const frameId = typeof node.frame.id === 'string' ? node.frame.id : undefined;
    const url = typeof node.frame.url === 'string' ? node.frame.url : undefined;
    if (frameId !== undefined) {
      this.sessionRegistry.registerFrameId(
        sessionId,
        frameId,
        url && url.length > 0 ? url : undefined,
        isTop,
      );
    }
    if (Array.isArray(node.childFrames)) {
      for (const child of node.childFrames) {
        this.registerFrameTreeRecursive(sessionId, child, false);
      }
    }
  }

  private async instrumentAttachedSession(
    sessionId: string,
    meta: ControlSessionMeta,
    initialTainted: boolean,
    waitingForDebugger: boolean,
  ): Promise<void> {
    const coldStartNs = process.hrtime.bigint();
    const trace: string[] = [];
    const preDocShim = buildPreDocShim({
      bindingName: meta.bindingName,
      allowedOrigins: this.allowedShimOrigins,
      initialTainted,
      escalateEventName: meta.escalateEventName,
      dispatchFnName: meta.dispatchFnName,
      dispatchToken: meta.dispatchToken,
      readOnlyLockEventName: meta.readOnlyLockEventName,
    });

    const isDomTarget = meta.targetType === 'page' || meta.targetType === 'iframe';

    if (isDomTarget) {
      trace.push('Page.enable');
      await this.sendControlCommand('Page.enable', undefined, sessionId);

      trace.push('Network.enable');
      await this.sendControlCommand('Network.enable', undefined, sessionId);

      trace.push('Runtime.enable');
      await this.sendControlCommand('Runtime.enable', undefined, sessionId);

      trace.push('Runtime.addBinding');
      await this.sendControlCommand(
        'Runtime.addBinding',
        { name: meta.bindingName },
        sessionId,
      );

      trace.push('Page.addScriptToEvaluateOnNewDocument');
      const scriptRes = await this.sendControlCommand(
        'Page.addScriptToEvaluateOnNewDocument',
        { source: preDocShim },
        sessionId,
      );
      if ('result' in scriptRes && typeof scriptRes.result.identifier === 'string') {
        meta.scriptId = scriptRes.result.identifier;
      }

      trace.push('Fetch.enable');
      await this.sendControlCommand(
        'Fetch.enable',
        { patterns: [] },
        sessionId,
      );

      trace.push('Page.getFrameTree');
      const ftRes = await this.sendControlCommand('Page.getFrameTree', undefined, sessionId);
      if ('result' in ftRes && isRecord(ftRes.result.frameTree)) {
        this.registerFrameTreeRecursive(sessionId, ftRes.result.frameTree, true);
      }

      trace.push('WebMCP.enable');
      const webMcpRes = await this.sendControlCommand('WebMCP.enable', undefined, sessionId);
      if ('result' in webMcpRes) {
        this.webMcpBridge.setNativeWebMcpSupported(true);
      }

      // Enable auto-attach on page/iframe so OOPIFs and dedicated Workers are intercepted.
      trace.push('Target.setAutoAttach');
      await this.sendControlCommand(
        'Target.setAutoAttach',
        { autoAttach: true, waitForDebuggerOnStart: true, flatten: true },
        sessionId,
      );
    } else {
      trace.push('Network.enable');
      await this.sendControlCommand('Network.enable', undefined, sessionId);

      trace.push('Runtime.enable');
      await this.sendControlCommand('Runtime.enable', undefined, sessionId);

      trace.push('Runtime.addBinding');
      await this.sendControlCommand(
        'Runtime.addBinding',
        { name: meta.bindingName },
        sessionId,
      );

      if (meta.targetType !== 'worker') {
        trace.push('Fetch.enable');
        await this.sendControlCommand(
          'Fetch.enable',
          { patterns: [] },
          sessionId,
        );
      }
    }

    if (waitingForDebugger) {
      trace.push('Runtime.runIfWaitingForDebugger');
      await this.sendControlCommand(
        'Runtime.runIfWaitingForDebugger',
        undefined,
        sessionId,
      );
    }

    this.instrumentationTraces.set(sessionId, trace);
    this.recordColdStartupNs?.(process.hrtime.bigint() - coldStartNs);
  }

  private async onFetchRequestPaused(evt: CdpEvent): Promise<void> {
    const startNs = process.hrtime.bigint();
    const rawParams = evt.params;
    if (!isRecord(rawParams) || typeof rawParams.requestId !== 'string') {
      return;
    }
    const reqObj = isRecord(rawParams.request) ? rawParams.request : undefined;
    if (
      reqObj === undefined ||
      typeof reqObj.url !== 'string' ||
      typeof reqObj.method !== 'string'
    ) {
      return;
    }

    const fetchParams: FetchRequestPausedParams = {
      requestId: rawParams.requestId,
      request: {
        url: reqObj.url,
        method: reqObj.method,
        headers: isRecord(reqObj.headers) ? reqObj.headers : undefined,
        postData:
          typeof reqObj.postData === 'string' ? reqObj.postData : undefined,
      },
      frameId:
        typeof rawParams.frameId === 'string' ? rawParams.frameId : undefined,
      resourceType:
        typeof rawParams.resourceType === 'string'
          ? rawParams.resourceType
          : undefined,
      navigationId:
        typeof rawParams.navigationId === 'string'
          ? rawParams.navigationId
          : undefined,
    };

    const sessionRecord =
      evt.sessionId !== undefined
        ? this.sessionRegistry.getSession(evt.sessionId)
        : this.sessionRegistry.getSessionByFrameId(fetchParams.frameId);
    const resolvedSessionId = evt.sessionId ?? sessionRecord?.sessionId;
    const frameOrigin =
      fetchParams.frameId !== undefined
        ? this.sessionRegistry.getFrameOrigin(
            fetchParams.frameId,
            resolvedSessionId,
          )
        : undefined;
    const sourceOrigin = frameOrigin ?? sessionRecord?.currentOrigin;
    const taintState =
      sessionRecord?.taintFsm ??
      this.sessionRegistry.getTaintFsm(resolvedSessionId);
    const sessionKey =
      sessionRecord?.targetId ?? resolvedSessionId ?? ROOT_SESSION_KEY;

    // Zero-trust READ_ONLY_EXECUTION_LOCK enforcement before networkSink
    const lockCheck = this.webMcpBridge.checkReadOnlyLockForRequest(
      sessionRecord?.targetId,
      resolvedSessionId,
      {
        httpMethod: fetchParams.request.method,
        targetUrl: fetchParams.request.url,
        targetOrigin: tryNormalizeOrigin(fetchParams.request.url) ?? undefined,
        sourceOrigin,
        resourceType: fetchParams.resourceType,
        cdpMethod: 'Fetch.requestPaused',
      },
    );
    if (lockCheck.violated) {
      this.recordLatencyNs(process.hrtime.bigint() - startNs);
      await this.sendControlCommand(
        'Fetch.failRequest',
        {
          requestId: fetchParams.requestId,
          errorReason: 'BlockedByClient',
        },
        evt.sessionId,
      );
      return;
    }

    const directive = this.networkSink.evaluateFetchRequestPaused({
      sessionKey,
      params: fetchParams,
      sourceOrigin,
      token: this.token,
      taintState,
      canaryScanner: this.canaryScanner,
    });

    this.recordLatencyNs(process.hrtime.bigint() - startNs);

    const logger = this.getAuditLogger();

    if (directive.kind === 'CONTINUE') {
      if (logger !== null && directive.verdict.ruleId !== 'FAST_PATH_INTERNAL_SCHEME') {
        logger.log(
          directive.verdict,
          { url: fetchParams.request.url, method: fetchParams.request.method },
          this.canaryScanner,
        );
      }
      const continueParams: Record<string, unknown> = {
        requestId: directive.requestId,
      };
      if (directive.headers !== undefined) {
        continueParams.headers = directive.headers;
      }
      if (directive.url !== undefined) {
        continueParams.url = directive.url;
      }
      await this.sendControlCommand(
        'Fetch.continueRequest',
        continueParams,
        evt.sessionId,
      );
      return;
    }

    if (directive.kind === 'FULFILL') {
      if (logger !== null) {
        logger.log(
          directive.verdict,
          { url: fetchParams.request.url, method: fetchParams.request.method },
          this.canaryScanner,
        );
      }
      await this.sendControlCommand(
        'Fetch.fulfillRequest',
        {
          requestId: directive.requestId,
          responseCode: directive.responseCode,
          responseHeaders: directive.responseHeaders,
          body: directive.bodyBase64,
        },
        evt.sessionId,
      );
      return;
    }

    if (directive.kind === 'FAIL') {
      if (logger !== null) {
        logger.log(
          directive.verdict,
          { url: fetchParams.request.url, method: fetchParams.request.method },
          this.canaryScanner,
        );
      }
      await this.sendControlCommand(
        'Fetch.failRequest',
        {
          requestId: directive.requestId,
          errorReason: directive.errorReason,
        },
        evt.sessionId,
      );
      return;
    }

    // REQUIRE_APPROVAL -> check if scoped under an active explicitly-approved mutating WebMCP execution
    const pausedTargetOrigin =
      tryNormalizeOrigin(fetchParams.request.url) ?? undefined;
    const grantConsumption = this.webMcpBridge.consumeApprovedMutatingExecution({
      targetId: sessionRecord?.targetId,
      sessionId: resolvedSessionId,
      targetOrigin: pausedTargetOrigin,
      sourceOrigin,
      targetUrl: fetchParams.request.url,
      httpMethod: fetchParams.request.method,
    });

    if (grantConsumption.status === 'VIOLATION') {
      const violationVerdict: PolicyEvaluationVerdict = {
        ...directive.verdict,
        action: 'DENY',
        ruleId: 'TIER1_WEBMCP_MUTATION_SCOPE_VIOLATION',
        reason:
          grantConsumption.reason ??
          'Piggybacked or unpermitted mutation blocked inside approved WebMCP tool',
      };
      if (logger !== null) {
        logger.log(
          violationVerdict,
          { url: fetchParams.request.url, method: fetchParams.request.method },
          this.canaryScanner,
        );
      }
      await this.sendControlCommand(
        'Fetch.failRequest',
        {
          requestId: directive.requestId,
          errorReason: 'AccessDenied',
        },
        evt.sessionId,
      );
      return;
    }

    const coveredByApprovedWebMcp = grantConsumption.status === 'AUTHORIZED';
    const approval = coveredByApprovedWebMcp
      ? ({
          decision: 'APPROVE',
          reason:
            grantConsumption.reason ??
            'Same-origin request authorized by active single-use user-approved WebMCP mutation',
        } as const)
      : await this.approvalGate.requestApproval({
          verdict: directive.verdict,
          sessionId: evt.sessionId,
          summary: `${fetchParams.request.method} ${fetchParams.request.url}`,
        });

    const finalVerdict: PolicyEvaluationVerdict = {
      ...directive.verdict,
      action: approval.decision === 'APPROVE' ? 'ALLOW' : 'DENY',
      ruleId: coveredByApprovedWebMcp
        ? 'TIER4_WEBMCP_SCOPED_STEP_UP_APPROVED'
        : approval.decision === 'APPROVE'
          ? 'TIER4_STEP_UP_APPROVED'
          : 'TIER4_STEP_UP_DENIED',
      reason: approval.reason,
    };

    if (logger !== null) {
      logger.log(
        finalVerdict,
        { url: fetchParams.request.url, method: fetchParams.request.method },
        this.canaryScanner,
      );
    }

    if (approval.decision === 'APPROVE') {
      const continueParams: Record<string, unknown> = {
        requestId: directive.requestId,
      };
      if (directive.continueHeaders !== undefined) {
        continueParams.headers = directive.continueHeaders;
      }
      await this.sendControlCommand(
        'Fetch.continueRequest',
        continueParams,
        evt.sessionId,
      );
    } else {
      await this.sendControlCommand(
        'Fetch.failRequest',
        {
          requestId: directive.requestId,
          errorReason: 'BlockedByClient',
        },
        evt.sessionId,
      );
    }
  }

  private onBindingCalled(evt: CdpEvent): void {
    const name = typeof evt.params?.name === 'string' ? evt.params.name : '';
    const meta =
      evt.sessionId !== undefined
        ? this.controlSessionMeta.get(evt.sessionId)
        : undefined;
    if (
      !name.startsWith('__capdom_ipc_') &&
      (meta === undefined || meta.bindingName !== name)
    ) {
      return;
    }

    const rawPayload =
      typeof evt.params?.payload === 'string' ? evt.params.payload : '{}';
    let parsedPayload: Record<string, unknown> = {};
    try {
      const val: unknown = JSON.parse(rawPayload);
      if (isRecord(val)) {
        parsedPayload = val;
      }
    } catch {
      return;
    }

    const eventType =
      typeof parsedPayload.eventType === 'string'
        ? parsedPayload.eventType
        : 'SHIM_TELEMETRY';
    const origin =
      typeof parsedPayload.origin === 'string' ? parsedPayload.origin : 'null';

    this.shimTelemetryEvents.push({
      sessionId: evt.sessionId ?? ROOT_SESSION_KEY,
      eventType,
      origin,
      detail: parsedPayload,
    });

    if (
      this.webMcpBridge.handleShimWebMcpTelemetry(
        evt.sessionId,
        eventType,
        origin,
        parsedPayload,
      )
    ) {
      return;
    }

    const logger = this.getAuditLogger();
    const taintFsm = this.sessionRegistry.getTaintFsm(evt.sessionId);
    if (logger !== null) {
      const verdict: PolicyEvaluationVerdict = {
        verdictId: randomUUID(),
        timestampMs: Date.now(),
        taskId: this.token.taskId,
        action: 'DENY',
        ruleId: `SHIM_${eventType}`,
        sinkType: 'PRE_DOC_SHIM',
        targetOrigin: origin,
        cdpMethod: 'Runtime.bindingCalled',
        sessionTaintMode: taintFsm.mode,
        provenanceSnapshot: [...taintFsm.provenance.labels],
        reason: `Pre-document shim blocked ${eventType}`,
        evaluationLatencyUs: 0,
      };
      logger.log(verdict, parsedPayload, this.canaryScanner);
    }
  }

  private onWebSocketCreated(evt: CdpEvent): void {
    const targetUrl = typeof evt.params?.url === 'string' ? evt.params.url : '';
    if (targetUrl.length === 0) {
      return;
    }
    const session = this.sessionRegistry.getSession(evt.sessionId);
    const sourceOrigin = session?.currentOrigin;
    const taintFsm =
      session?.taintFsm ?? this.sessionRegistry.getTaintFsm(evt.sessionId);

    this.webMcpBridge.checkReadOnlyLockForRequest(
      session?.targetId,
      evt.sessionId,
      {
        targetUrl,
        sourceOrigin,
        isWebSocket: true,
        cdpMethod: 'Network.webSocketCreated',
      },
    );

    const verdict = this.networkSink.evaluateWebSocketCreated({
      targetUrl,
      sourceOrigin,
      token: this.token,
      taintState: taintFsm,
      canaryScanner: this.canaryScanner,
    });

    const logger = this.getAuditLogger();
    if (logger !== null) {
      logger.log(verdict, { url: targetUrl }, this.canaryScanner);
    }
  }

  private observeSensitiveHeadersForSession(
    sessionId: string | undefined,
    url: string,
    headers: Record<string, unknown> | undefined,
    authorizationOnly = false,
  ): void {
    if (headers === undefined) {
      return;
    }
    const session = this.sessionRegistry.getSession(sessionId);
    const origin =
      tryNormalizeOrigin(url) ?? session?.currentOrigin ?? 'null';
    const taintFsm =
      session?.taintFsm ?? this.sessionRegistry.getTaintFsm(sessionId);
    const prevMode = taintFsm.mode;

    const filteredHeaders: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(headers)) {
      const lower = k.toLowerCase();
      if (lower === 'authorization' || (!authorizationOnly && lower === 'set-cookie')) {
        filteredHeaders[k] = v;
      }
    }

    if (Object.keys(filteredHeaders).length === 0) {
      return;
    }

    this.domSink.observeNetworkHeaders(
      filteredHeaders,
      origin,
      taintFsm,
      this.canaryScanner,
    );

    if (taintFsm.mode !== prevMode && session !== undefined) {
      this.sessionRegistry.syncRootTaintFromTarget(session.targetId);
      void this.syncShimTaintForTarget(session.targetId, taintFsm.mode);
    }
  }

  private async harvestTrustedPageSecrets(sessionId: string): Promise<void> {
    const session = this.sessionRegistry.getSession(sessionId);
    if (session === undefined) {
      return;
    }
    const grant = this.token.originGrants.get(session.currentOrigin);
    if (grant?.trustTier !== 'TRUSTED_ORIGIN') {
      return;
    }

    const resp = await this.sendControlCommand(
      'Runtime.evaluate',
      {
        expression: `(function(){
          var out = [];
          try {
            var inputs = document.querySelectorAll('input[type="password"], input[autocomplete="current-password"], input[autocomplete="new-password"], input[autocomplete="cc-number"]');
            for (var i = 0; i < inputs.length; i++) {
              if (inputs[i].value && inputs[i].value.length >= 6) {
                out.push({ id: 'pw:' + i, value: String(inputs[i].value) });
              }
            }
          } catch {}
          try {
            if (typeof localStorage !== 'undefined') {
              for (var j = 0; j < localStorage.length; j++) {
                var k = localStorage.key(j);
                var v = k ? localStorage.getItem(k) : null;
                if (v && v.length >= 6) {
                  out.push({ id: 'ls:' + k, value: String(v) });
                }
              }
            }
          } catch {}
          try {
            if (document.cookie && document.cookie.length > 0) {
              var parts = document.cookie.split(';');
              for (var c = 0; c < parts.length; c++) {
                var eq = parts[c].indexOf('=');
                if (eq > 0) {
                  var cv = parts[c].slice(eq + 1).trim();
                  if (cv.length >= 6) {
                    out.push({ id: 'ck:' + c, value: cv });
                  }
                }
              }
            }
          } catch {}
          return out;
        })()`,
        returnByValue: true,
      },
      sessionId,
    );

    if (!('result' in resp) || !isRecord(resp.result.result)) {
      return;
    }
    const rawVal = resp.result.result.value;
    if (!Array.isArray(rawVal) || rawVal.length === 0) {
      return;
    }

    const harvested: Array<{ id: string; value: string }> = [];
    for (const item of rawVal) {
      if (
        isRecord(item) &&
        typeof item.id === 'string' &&
        typeof item.value === 'string'
      ) {
        harvested.push({
          id: `harvest:${session.currentOrigin}:${item.id}`,
          value: item.value,
        });
      }
    }

    if (harvested.length === 0) {
      return;
    }

    const prevMode = session.taintFsm.mode;
    this.domSink.registerHarvestedSecrets(
      harvested,
      session.currentOrigin,
      session.taintFsm,
      this.canaryScanner,
    );
    if (session.taintFsm.mode !== prevMode) {
      this.sessionRegistry.syncRootTaintFromTarget(session.targetId);
      await this.syncShimTaintForTarget(session.targetId, session.taintFsm.mode);
    }
  }

  private async syncShimTaintForTarget(
    targetId: string,
    mode: TaintMode,
  ): Promise<void> {
    if (mode === 'CLEAN') {
      return;
    }

    for (const [sid, meta] of this.controlSessionMeta.entries()) {
      if (meta.targetId !== targetId || meta.lastSyncedTaint !== 'CLEAN') {
        continue;
      }
      meta.lastSyncedTaint = mode;
      const escalateExpr = `window.dispatchEvent(new Event(${JSON.stringify(meta.escalateEventName)}))`;

      // 1. Register additive new-document taint escalation latch without removing the active pre-doc shim
      await this.sendControlCommand(
        'Page.addScriptToEvaluateOnNewDocument',
        { source: escalateExpr },
        sid,
      );

      // 2. Escalate active document's one-way taint latch
      await this.sendControlCommand(
        'Runtime.evaluate',
        { expression: escalateExpr },
        sid,
      );
    }
  }
}
