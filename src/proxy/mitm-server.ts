import http from 'node:http';
import { WebSocket, WebSocketServer, type RawData } from 'ws';
import { HashChainedAuditLogger } from '../audit/logger.js';
import { SecretCanaryScanner } from '../lattice/canary.js';
import { evaluatePolicy } from '../lattice/precedence.js';
import { tryNormalizeOrigin } from '../lattice/provenance.js';
import type {
  PolicyRequest,
  TaskCapabilityToken,
} from '../lattice/types.js';
import {
  buildCdpErrorResponse,
  isCdpEvent,
  isCdpRequest,
  isCdpResponse,
  isRecord,
  parseCdpMessage,
  type CdpEvent,
  type CdpRequest,
  type CdpResponse,
} from './cdp-types.js';
import { ROOT_SESSION_KEY, SessionRegistry } from './session-state.js';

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
  'Page.enable',
  'Page.disable',
  'Page.getFrameTree',
  'Page.getLayoutMetrics',
  'Page.close',
  'Page.bringToFront',
  'DOM.enable',
  'DOM.disable',
  'Network.enable',
  'Network.disable',
  'Runtime.enable',
  'Runtime.disable',
  'Accessibility.enable',
  'Accessibility.disable',
  'WebMCP.enable',
]);

const TAINTING_READ_METHODS = new Set<string>([
  'DOM.getDocument',
  'DOM.getOuterHTML',
  'Accessibility.getFullAXTree',
  'Runtime.evaluate',
  'Runtime.callFunctionOn',
]);

export interface CapDomMitmServerOptions {
  readonly upstreamHttpUrl: string;
  readonly listenPort: number;
  readonly listenHost?: string;
  readonly token: TaskCapabilityToken;
  readonly auditLogPath: string;
  readonly canaryScanner?: SecretCanaryScanner;
}

export interface LatencyStats {
  readonly count: number;
  readonly p50: number;
  readonly p95: number;
  readonly p99: number;
}

interface PendingInternalCommand {
  readonly method: string;
  readonly sessionId?: string;
}

interface PendingNavigation {
  readonly sessionId?: string;
  readonly url: string;
}

interface ConnectionContext {
  readonly clientWs: WebSocket;
  readonly upstreamWs: WebSocket;
  readonly pendingClientFrames: string[];
  upstreamOpen: boolean;
  nextInternalId: number;
  nextSurrogateId: number;
  readonly pendingInternalCommands: Map<number, PendingInternalCommand>;
  readonly pendingNavigations: Map<number, PendingNavigation>;
  readonly remappedClientIds: Map<number, number>;
  readonly inFlightSurrogateIds: Set<number>;
  readonly pendingAgentAttachTargets: Map<string, number>;
  readonly internalSessionIds: Set<string>;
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

function serializeParamsForCanaryScan(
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

function computePercentileMs(sortedNs: readonly number[], p: number): number {
  if (sortedNs.length === 0) {
    return 0;
  }
  const idx = Math.min(
    sortedNs.length - 1,
    Math.max(0, Math.ceil((p / 100) * sortedNs.length) - 1),
  );
  const valNs = sortedNs[idx] ?? 0;
  return valNs / 1_000_000;
}

/**
 * CapDOM Layer 3 CDP WebSocket MITM Proxy:
 * - Proxies HTTP discovery endpoints (`/json/version`, `/json/list`, `/json`) with rewritten WS URLs.
 * - Mediates bidirectional CDP JSON-RPC over WebSocket with strict ID partitioning (`>= 1_000_000_000`).
 * - Auto-attaches to all targets (`Target.setAutoAttach`) and unpauses them internally.
 * - Enforces Reserved-Domain Command Gate and 5-tier policy evaluation with hash-chained audit logging.
 */
export class CapDomMitmServer {
  private readonly upstreamHttpUrl: URL;
  private readonly requestedPort: number;
  private readonly listenHost: string;
  private readonly token: TaskCapabilityToken;
  private readonly auditLogPath: string;
  private readonly canaryScanner: SecretCanaryScanner;
  private readonly sessionRegistry = new SessionRegistry();
  private readonly connections = new Set<ConnectionContext>();
  private readonly latencySamplesNs: number[] = [];

  private httpServer: http.Server | null = null;
  private wss: WebSocketServer | null = null;
  private auditLogger: HashChainedAuditLogger | null = null;
  private boundPort = 0;

  constructor(options: CapDomMitmServerOptions) {
    this.upstreamHttpUrl = new URL(options.upstreamHttpUrl);
    this.requestedPort = options.listenPort;
    this.listenHost = options.listenHost ?? '127.0.0.1';
    this.token = options.token;
    this.auditLogPath = options.auditLogPath;
    this.canaryScanner = options.canaryScanner ?? new SecretCanaryScanner();
  }

  get port(): number {
    return this.boundPort;
  }

  get httpBaseUrl(): string {
    return `http://${this.listenHost}:${this.boundPort}`;
  }

  get wsBaseUrl(): string {
    return `ws://${this.listenHost}:${this.boundPort}`;
  }

  getSessionRegistry(): SessionRegistry {
    return this.sessionRegistry;
  }

  getLatencyStats(): LatencyStats {
    if (this.latencySamplesNs.length === 0) {
      return { count: 0, p50: 0, p95: 0, p99: 0 };
    }
    const sorted = [...this.latencySamplesNs].sort((a, b) => a - b);
    return {
      count: sorted.length,
      p50: computePercentileMs(sorted, 50),
      p95: computePercentileMs(sorted, 95),
      p99: computePercentileMs(sorted, 99),
    };
  }

  async flushAuditLog(): Promise<void> {
    if (this.auditLogger !== null) {
      await this.auditLogger.flush();
    }
  }

  async start(): Promise<void> {
    if (this.httpServer !== null) {
      throw new Error('CapDomMitmServer is already started');
    }

    this.auditLogger = new HashChainedAuditLogger(this.auditLogPath);
    const wss = new WebSocketServer({ noServer: true });
    this.wss = wss;

    const server = http.createServer((req, res) => {
      void this.handleHttpRequest(req, res);
    });
    this.httpServer = server;

    server.on('upgrade', (req, socket, head) => {
      wss.handleUpgrade(req, socket, head, (clientWs) => {
        this.handleClientWebSocket(clientWs, req);
      });
    });

    await new Promise<void>((resolve, reject) => {
      server.once('error', reject);
      server.listen(this.requestedPort, this.listenHost, () => {
        server.removeListener('error', reject);
        const addr = server.address();
        if (addr !== null && typeof addr === 'object') {
          this.boundPort = addr.port;
        }
        resolve();
      });
    });
  }

  async stop(): Promise<void> {
    for (const conn of this.connections) {
      if (conn.clientWs.readyState === WebSocket.OPEN || conn.clientWs.readyState === WebSocket.CONNECTING) {
        conn.clientWs.terminate();
      }
      if (conn.upstreamWs.readyState === WebSocket.OPEN || conn.upstreamWs.readyState === WebSocket.CONNECTING) {
        conn.upstreamWs.terminate();
      }
    }
    this.connections.clear();

    if (this.wss !== null) {
      const wss = this.wss;
      this.wss = null;
      await new Promise<void>((resolve) => {
        wss.close(() => resolve());
      });
    }

    if (this.httpServer !== null) {
      const server = this.httpServer;
      this.httpServer = null;
      await new Promise<void>((resolve) => {
        server.close(() => resolve());
      });
    }

    if (this.auditLogger !== null) {
      const logger = this.auditLogger;
      this.auditLogger = null;
      await logger.close();
    }
  }

  private async handleHttpRequest(
    req: http.IncomingMessage,
    res: http.ServerResponse,
  ): Promise<void> {
    const reqUrl = new URL(req.url ?? '/', `http://${this.listenHost}`);
    const isDiscoveryPath =
      reqUrl.pathname === '/json/version' ||
      reqUrl.pathname === '/json/list' ||
      reqUrl.pathname === '/json';

    if (req.method !== 'GET' || !isDiscoveryPath) {
      res.writeHead(404, { 'content-type': 'application/json; charset=utf-8' });
      res.end(JSON.stringify({ error: 'Not Found' }));
      return;
    }

    const targetUrl = new URL(
      `${reqUrl.pathname}${reqUrl.search}`,
      this.upstreamHttpUrl,
    );

    try {
      const upstreamBody = await this.fetchUpstreamHttpText(targetUrl);
      const parsed: unknown = JSON.parse(upstreamBody);
      const rewritten = this.rewriteDiscoveryJson(parsed);
      const body = JSON.stringify(rewritten);
      res.writeHead(200, {
        'content-type': 'application/json; charset=utf-8',
      });
      res.end(body);
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Upstream HTTP error';
      res.writeHead(502, { 'content-type': 'application/json; charset=utf-8' });
      res.end(JSON.stringify({ error: message }));
    }
  }

  private fetchUpstreamHttpText(targetUrl: URL): Promise<string> {
    return new Promise<string>((resolve, reject) => {
      const req = http.get(targetUrl, (upstreamRes) => {
        const chunks: Buffer[] = [];
        upstreamRes.on('data', (chunk: Buffer) => chunks.push(chunk));
        upstreamRes.on('end', () => {
          const text = Buffer.concat(chunks).toString('utf8');
          if (
            upstreamRes.statusCode !== undefined &&
            upstreamRes.statusCode >= 400
          ) {
            reject(
              new Error(
                `Upstream discovery HTTP ${upstreamRes.statusCode}: ${text}`,
              ),
            );
            return;
          }
          resolve(text);
        });
      });
      req.on('error', reject);
    });
  }

  private rewriteDiscoveryJson(value: unknown): unknown {
    if (Array.isArray(value)) {
      return value.map((item) => this.rewriteDiscoveryJson(item));
    }
    if (isRecord(value)) {
      const out: Record<string, unknown> = {};
      for (const [key, propVal] of Object.entries(value)) {
        if (
          key === 'webSocketDebuggerUrl' &&
          typeof propVal === 'string' &&
          propVal.length > 0
        ) {
          out[key] = this.rewriteWsDebuggerUrl(propVal);
        } else if (
          key === 'devtoolsFrontendUrl' &&
          typeof propVal === 'string' &&
          propVal.includes('ws=')
        ) {
          out[key] = propVal.replace(
            /ws=[^&]+/,
            `ws=${this.listenHost}:${this.boundPort}${this.extractFrontendWsPath(propVal)}`,
          );
        } else {
          out[key] = this.rewriteDiscoveryJson(propVal);
        }
      }
      return out;
    }
    return value;
  }

  private rewriteWsDebuggerUrl(rawWsUrl: string): string {
    const parsed = new URL(rawWsUrl);
    parsed.protocol = 'ws:';
    parsed.hostname = this.listenHost;
    parsed.port = String(this.boundPort);
    return parsed.toString();
  }

  private extractFrontendWsPath(frontendUrl: string): string {
    const match = /ws=[^/&]+(\/[^&]*)/.exec(frontendUrl);
    return match?.[1] ?? '';
  }

  private handleClientWebSocket(
    clientWs: WebSocket,
    req: http.IncomingMessage,
  ): void {
    const wsPath = req.url ?? '/';
    const targetMatch = /^\/devtools\/page\/([^/?]+)/.exec(wsPath);
    if (targetMatch?.[1] !== undefined) {
      this.sessionRegistry.registerSession({
        sessionId: ROOT_SESSION_KEY,
        targetId: targetMatch[1],
        targetType: 'page',
        isInternal: false,
      });
    } else {
      this.sessionRegistry.ensureRootSession('browser', 'browser');
    }

    const upstreamScheme =
      this.upstreamHttpUrl.protocol === 'https:' ? 'wss:' : 'ws:';
    const upstreamWsUrl = `${upstreamScheme}//${this.upstreamHttpUrl.host}${wsPath}`;
    const upstreamWs = new WebSocket(upstreamWsUrl);

    const conn: ConnectionContext = {
      clientWs,
      upstreamWs,
      pendingClientFrames: [],
      upstreamOpen: false,
      nextInternalId: INTERNAL_CDP_ID_BASE,
      nextSurrogateId: 500_000_000,
      pendingInternalCommands: new Map<number, PendingInternalCommand>(),
      pendingNavigations: new Map<number, PendingNavigation>(),
      remappedClientIds: new Map<number, number>(),
      inFlightSurrogateIds: new Set<number>(),
      pendingAgentAttachTargets: new Map<string, number>(),
      internalSessionIds: new Set<string>(),
    };

    this.connections.add(conn);

    upstreamWs.on('open', () => {
      conn.upstreamOpen = true;
      // Enable auto-attach with waitForDebuggerOnStart using CapDOM internal ID space.
      this.sendInternalCommand(conn, undefined, 'Target.setAutoAttach', {
        autoAttach: true,
        waitForDebuggerOnStart: true,
        flatten: true,
      });

      while (conn.pendingClientFrames.length > 0) {
        const frame = conn.pendingClientFrames.shift();
        if (frame !== undefined) {
          this.handleClientFrame(conn, frame);
        }
      }
    });

    clientWs.on('message', (data) => {
      const text = rawDataToUtf8(data);
      if (!conn.upstreamOpen) {
        conn.pendingClientFrames.push(text);
        return;
      }
      this.handleClientFrame(conn, text);
    });

    upstreamWs.on('message', (data) => {
      const text = rawDataToUtf8(data);
      this.handleUpstreamFrame(conn, text);
    });

    const cleanup = (): void => {
      this.connections.delete(conn);
      if (clientWs.readyState === WebSocket.OPEN) {
        clientWs.close();
      }
      if (upstreamWs.readyState === WebSocket.OPEN) {
        upstreamWs.close();
      }
    };

    clientWs.on('close', cleanup);
    upstreamWs.on('close', cleanup);
    clientWs.on('error', cleanup);
    upstreamWs.on('error', cleanup);
  }

  private sendInternalCommand(
    conn: ConnectionContext,
    sessionId: string | undefined,
    method: string,
    params?: Record<string, unknown>,
  ): number {
    const id = conn.nextInternalId++;
    conn.pendingInternalCommands.set(id, { method, sessionId });

    const payload: Record<string, unknown> = { id, method };
    if (sessionId !== undefined) {
      payload.sessionId = sessionId;
    }
    if (params !== undefined) {
      payload.params = params;
    }
    if (conn.upstreamWs.readyState === WebSocket.OPEN) {
      conn.upstreamWs.send(JSON.stringify(payload));
    }
    return id;
  }

  private handleClientFrame(conn: ConnectionContext, rawText: string): void {
    const startNs = process.hrtime.bigint();
    const parsed = parseCdpMessage(rawText);

    if (parsed === null || !isCdpRequest(parsed)) {
      this.recordLatencyNs(process.hrtime.bigint() - startNs);
      return;
    }

    const taintFsm = this.sessionRegistry.getTaintFsm(parsed.sessionId);
    const policyRequest = this.buildPolicyRequest(parsed);
    const verdict = evaluatePolicy(
      policyRequest,
      this.token,
      taintFsm,
      this.canaryScanner,
    );

    if (this.auditLogger !== null) {
      this.auditLogger.log(verdict, parsed.params, this.canaryScanner);
    }

    if (
      verdict.action === 'DENY' ||
      verdict.action === 'REQUIRE_EXPLICIT_USER_APPROVAL'
    ) {
      const errorMsg =
        verdict.ruleId === 'TIER1_RESERVED_CDP_COMMAND'
          ? `CAPDOM_POLICY_DENIED: ${parsed.method}`
          : `CAPDOM_POLICY_DENIED: ${parsed.method} (${verdict.reason})`;
      const errResp = buildCdpErrorResponse(
        parsed.id,
        -32000,
        errorMsg,
        parsed.sessionId,
      );
      if (conn.clientWs.readyState === WebSocket.OPEN) {
        conn.clientWs.send(JSON.stringify(errResp));
      }
      this.recordLatencyNs(process.hrtime.bigint() - startNs);
      return;
    }

    // Track passive/DOM/AX/eval reads on untrusted origins for monotonic session tainting.
    if (TAINTING_READ_METHODS.has(parsed.method)) {
      const currentOrigin = this.sessionRegistry.getCurrentOrigin(
        parsed.sessionId,
      );
      if (currentOrigin !== undefined && currentOrigin !== 'null') {
        const grant = this.token.originGrants.get(currentOrigin);
        if (grant === undefined || grant.trustTier !== 'TRUSTED_ORIGIN') {
          taintFsm.recordUntrustedRead(currentOrigin);
        }
      }
    }

    if (
      parsed.method === 'Target.attachToTarget' &&
      typeof parsed.params?.targetId === 'string'
    ) {
      const targetId = parsed.params.targetId;
      conn.pendingAgentAttachTargets.set(
        targetId,
        (conn.pendingAgentAttachTargets.get(targetId) ?? 0) + 1,
      );
    }

    const { frameText, upstreamId } = this.prepareUpstreamClientFrame(
      conn,
      parsed,
      rawText,
    );
    if (
      parsed.method === 'Page.navigate' &&
      typeof parsed.params?.url === 'string'
    ) {
      conn.pendingNavigations.set(upstreamId, {
        sessionId: parsed.sessionId,
        url: parsed.params.url,
      });
    }
    if (conn.upstreamWs.readyState === WebSocket.OPEN) {
      conn.upstreamWs.send(frameText);
    }

    this.recordLatencyNs(process.hrtime.bigint() - startNs);
  }

  private prepareUpstreamClientFrame(
    conn: ConnectionContext,
    req: CdpRequest,
    rawText: string,
  ): { frameText: string; upstreamId: number } {
    const needsRemap =
      !Number.isInteger(req.id) ||
      req.id < 0 ||
      req.id >= INTERNAL_CDP_ID_BASE ||
      conn.inFlightSurrogateIds.has(req.id);

    if (!needsRemap) {
      return { frameText: rawText, upstreamId: req.id };
    }

    let surrogateId = conn.nextSurrogateId++;
    if (conn.nextSurrogateId >= INTERNAL_CDP_ID_BASE) {
      conn.nextSurrogateId = 500_000_000;
    }
    while (conn.inFlightSurrogateIds.has(surrogateId)) {
      surrogateId = conn.nextSurrogateId++;
      if (conn.nextSurrogateId >= INTERNAL_CDP_ID_BASE) {
        conn.nextSurrogateId = 500_000_000;
      }
    }

    conn.inFlightSurrogateIds.add(surrogateId);
    conn.remappedClientIds.set(surrogateId, req.id);

    const rewritten: Record<string, unknown> = {
      id: surrogateId,
      method: req.method,
    };
    if (req.sessionId !== undefined) {
      rewritten.sessionId = req.sessionId;
    }
    if (req.params !== undefined) {
      rewritten.params = req.params;
    }
    return { frameText: JSON.stringify(rewritten), upstreamId: surrogateId };
  }

  private handleUpstreamFrame(conn: ConnectionContext, rawText: string): void {
    const startNs = process.hrtime.bigint();
    const parsed = parseCdpMessage(rawText);
    if (parsed === null) {
      this.recordLatencyNs(process.hrtime.bigint() - startNs);
      return;
    }

    if (isCdpResponse(parsed)) {
      this.handleUpstreamResponse(conn, parsed, rawText);
      this.recordLatencyNs(process.hrtime.bigint() - startNs);
      return;
    }

    if (isCdpEvent(parsed)) {
      this.handleUpstreamEvent(conn, parsed, rawText);
      this.recordLatencyNs(process.hrtime.bigint() - startNs);
    }
  }

  private handleUpstreamResponse(
    conn: ConnectionContext,
    resp: CdpResponse,
    rawText: string,
  ): void {
    // 1. Swallow CapDOM-initiated command responses (never leak to agent).
    if (conn.pendingInternalCommands.delete(resp.id)) {
      return;
    }

    // 2. Swallow responses targeting CapDOM-internal sessions.
    if (
      resp.sessionId !== undefined &&
      conn.internalSessionIds.has(resp.sessionId)
    ) {
      return;
    }

    // Update origin tracking for completed Page.navigate commands.
    const pendingNav = conn.pendingNavigations.get(resp.id);
    if (pendingNav !== undefined) {
      conn.pendingNavigations.delete(resp.id);
      if ('result' in resp && !('error' in resp.result)) {
        const frameId =
          typeof resp.result.frameId === 'string'
            ? resp.result.frameId
            : 'main';
        this.sessionRegistry.updateFrameOrigin(
          pendingNav.sessionId ?? resp.sessionId,
          frameId,
          pendingNav.url,
          true,
        );
      }
    }

    // 3. Restore original client ID if it was remapped.
    const originalId = conn.remappedClientIds.get(resp.id);
    if (originalId !== undefined) {
      conn.remappedClientIds.delete(resp.id);
      conn.inFlightSurrogateIds.delete(resp.id);
      const restored = { ...resp, id: originalId };
      if (conn.clientWs.readyState === WebSocket.OPEN) {
        conn.clientWs.send(JSON.stringify(restored));
      }
      return;
    }

    if (conn.clientWs.readyState === WebSocket.OPEN) {
      conn.clientWs.send(rawText);
    }
  }

  private handleUpstreamEvent(
    conn: ConnectionContext,
    evt: CdpEvent,
    rawText: string,
  ): void {
    if (evt.method === 'Target.attachedToTarget') {
      const attachedSessionId =
        typeof evt.params?.sessionId === 'string'
          ? evt.params.sessionId
          : undefined;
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
      const waitingForDebugger = evt.params?.waitingForDebugger === true;

      if (attachedSessionId !== undefined) {
        const pendingCount = conn.pendingAgentAttachTargets.get(targetId) ?? 0;
        const isAgentInitiated = !waitingForDebugger && pendingCount > 0;

        if (isAgentInitiated) {
          if (pendingCount <= 1) {
            conn.pendingAgentAttachTargets.delete(targetId);
          } else {
            conn.pendingAgentAttachTargets.set(targetId, pendingCount - 1);
          }
          this.sessionRegistry.registerSession({
            sessionId: attachedSessionId,
            targetId,
            targetType,
            url: targetUrl,
            isInternal: false,
            parentSessionId: evt.sessionId,
          });
          if (conn.clientWs.readyState === WebSocket.OPEN) {
            conn.clientWs.send(rawText);
          }
          return;
        }

        // CapDOM internal auto-attach session: register, track page navigations, unpause if needed, swallow event.
        conn.internalSessionIds.add(attachedSessionId);
        this.sessionRegistry.registerSession({
          sessionId: attachedSessionId,
          targetId,
          targetType,
          url: targetUrl,
          isInternal: true,
          parentSessionId: evt.sessionId,
        });

        if (targetType === 'page') {
          this.sendInternalCommand(conn, attachedSessionId, 'Page.enable');
        }
        if (waitingForDebugger) {
          this.sendInternalCommand(
            conn,
            attachedSessionId,
            'Runtime.runIfWaitingForDebugger',
          );
        }
        return;
      }
    }

    if (evt.method === 'Target.detachedFromTarget') {
      const detachedSessionId =
        typeof evt.params?.sessionId === 'string'
          ? evt.params.sessionId
          : undefined;
      if (detachedSessionId !== undefined) {
        this.sessionRegistry.unregisterSession(detachedSessionId);
        if (conn.internalSessionIds.delete(detachedSessionId)) {
          return;
        }
      }
    }

    // Update frame/target origin tracking for BOTH internal and agent-visible sessions.
    if (evt.method === 'Page.frameNavigated' && isRecord(evt.params?.frame)) {
      const frame = evt.params.frame;
      const frameId = typeof frame.id === 'string' ? frame.id : 'main';
      const url = typeof frame.url === 'string' ? frame.url : '';
      const isTopFrame = frame.parentId === undefined;
      if (url.length > 0) {
        this.sessionRegistry.updateFrameOrigin(
          evt.sessionId,
          frameId,
          url,
          isTopFrame,
        );
      }
    } else if (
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
    } else if (
      evt.method === 'Target.targetInfoChanged' &&
      isRecord(evt.params?.targetInfo)
    ) {
      const info = evt.params.targetInfo;
      if (
        typeof info.targetId === 'string' &&
        typeof info.url === 'string'
      ) {
        this.sessionRegistry.updateTargetInfo(
          info.targetId,
          info.url,
          typeof info.type === 'string' ? info.type : undefined,
        );
      }
    }

    // Swallow all events emitted on CapDOM-internal auto-attach sessions.
    if (
      evt.sessionId !== undefined &&
      conn.internalSessionIds.has(evt.sessionId)
    ) {
      return;
    }

    if (conn.clientWs.readyState === WebSocket.OPEN) {
      conn.clientWs.send(rawText);
    }
  }

  private buildPolicyRequest(req: CdpRequest): PolicyRequest {
    const currentOrigin = this.sessionRegistry.getCurrentOrigin(req.sessionId);
    const payloadText = serializeParamsForCanaryScan(req.params);

    if (
      req.method === 'Page.navigate' ||
      req.method === 'Target.createTarget'
    ) {
      const rawUrl =
        typeof req.params?.url === 'string' ? req.params.url : 'about:blank';
      return {
        cdpMethod: req.method,
        sinkType: 'NAVIGATION',
        targetUrl: rawUrl,
        sourceOrigin: currentOrigin,
        httpMethod: 'GET',
        domMutationClass: 'NAVIGATE',
        payloadText,
      };
    }

    if (
      req.method === 'Network.getCookies' ||
      req.method === 'Network.getAllCookies' ||
      req.method === 'Storage.getCookies'
    ) {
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
        payloadText,
      };
    }

    if (req.method === 'DOM.setFileInputFiles') {
      const files = extractStringArray(req.params?.files);
      return {
        cdpMethod: req.method,
        sinkType: 'FILE_UPLOAD',
        domMutationClass: 'FILE_UPLOAD',
        targetOrigin: currentOrigin,
        sourceOrigin: currentOrigin,
        literalValues: files,
        payloadText,
      };
    }

    if (
      req.method === 'DOM.getDocument' ||
      req.method === 'DOM.getOuterHTML' ||
      req.method === 'Accessibility.getFullAXTree'
    ) {
      return {
        cdpMethod: req.method,
        sinkType: req.method.startsWith('Accessibility') ? 'AX_READ' : 'DOM_READ',
        targetOrigin: currentOrigin,
        sourceOrigin: currentOrigin,
        httpMethod: 'GET',
        payloadText,
      };
    }

    if (
      req.method === 'Runtime.evaluate' ||
      req.method === 'Runtime.callFunctionOn'
    ) {
      return {
        cdpMethod: req.method,
        sinkType: 'SCRIPT_EVAL',
        domMutationClass: 'SCRIPT_EVAL',
        targetOrigin: currentOrigin,
        sourceOrigin: currentOrigin,
        payloadText,
      };
    }

    if (SAFE_BROWSER_META_METHODS.has(req.method)) {
      return {
        cdpMethod: req.method,
        sinkType: 'CDP_META',
        targetOrigin: currentOrigin,
        sourceOrigin: currentOrigin,
        isBrowserMetaCommand: true,
        payloadText,
      };
    }

    return {
      cdpMethod: req.method,
      sinkType: 'CDP_CONTROL',
      targetOrigin: currentOrigin,
      sourceOrigin: currentOrigin,
      payloadText,
    };
  }

  private recordLatencyNs(elapsedNs: bigint): void {
    this.latencySamplesNs.push(Number(elapsedNs));
  }
}
