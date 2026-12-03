import http from 'node:http';
import { WebSocket, WebSocketServer, type RawData } from 'ws';
import { HashChainedAuditLogger } from '../audit/logger.js';
import { SecretCanaryScanner } from '../lattice/canary.js';
import type { TaskCapabilityToken } from '../lattice/types.js';
import { REDACTED_SECRET_PLACEHOLDER } from '../sinks/dom-sink.js';
import { ApprovalGate, type ApprovalHandler } from './approval-gate.js';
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
import { INTERNAL_CDP_ID_BASE, SinkBridge, type ClientCommandMediation } from './sink-bridge.js';
import type { PendingNativeInvocation } from './webmcp-bridge.js';

export { INTERNAL_CDP_ID_BASE };

export interface CapDomMitmServerOptions {
  readonly upstreamHttpUrl: string;
  readonly listenPort: number;
  readonly listenHost?: string;
  readonly token: TaskCapabilityToken;
  readonly auditLogPath: string;
  readonly canaryScanner?: SecretCanaryScanner;
  readonly approvalGate?: ApprovalGate;
  readonly approvalHandler?: ApprovalHandler;
  readonly approvalTimeoutMs?: number;
  readonly interactiveApproval?: boolean;
}

export interface LatencyStats {
  readonly count: number;
  readonly p50: number;
  readonly p95: number;
  readonly p99: number;
}

interface PendingNavigation {
  readonly sessionId?: string;
  readonly url: string;
}

interface PendingInspectedResponse {
  readonly method: string;
  readonly sourceOrigin: string;
  readonly isCredentialReadRequest: boolean;
  readonly sessionId?: string;
  readonly targetId?: string;
}

interface ConnectionContext {
  readonly clientWs: WebSocket;
  readonly upstreamWs: WebSocket;
  readonly boundTargetId?: string;
  readonly pendingClientFrames: string[];
  upstreamOpen: boolean;
  clientActive: boolean;
  clientAutoAttachEnabled: boolean;
  readonly autoAttachSessions: Set<string>;
  nextSurrogateId: number;
  readonly pendingNavigations: Map<number, PendingNavigation>;
  readonly pendingIsolatedWorlds: Map<number, string | undefined>;
  readonly pendingBrowserContexts: Set<number>;
  readonly pendingInspectedResponses: Map<number, PendingInspectedResponse>;
  readonly pendingNativeInvokes: Map<
    number,
    Omit<PendingNativeInvocation, 'invocationId'>
  >;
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

export function computeLatencyStatsFromSamples(
  samplesNs: readonly number[],
): LatencyStats {
  if (samplesNs.length === 0) {
    return { count: 0, p50: 0, p95: 0, p99: 0 };
  }
  const sorted = [...samplesNs].sort((a, b) => a - b);
  return {
    count: sorted.length,
    p50: computePercentileMs(sorted, 50),
    p95: computePercentileMs(sorted, 95),
    p99: computePercentileMs(sorted, 99),
  };
}

/**
 * CapDOM Layer 3 CDP WebSocket MITM Proxy:
 * - Establishes an always-on browser-level control socket (`/devtools/browser/<id>`) at `start()`.
 * - Enforces global `Target.setAutoAttach`, `Browser.setDownloadBehavior(deny)`, `Browser.resetPermissions`.
 * - Proxies HTTP discovery endpoints (`/json/version`, `/json/list`, `/json`) with rewritten WS URLs.
 * - Delegates network, DOM, credential, file-upload, and step-up approval mediation to `SinkBridge`.
 */
export class CapDomMitmServer {
  private readonly upstreamHttpUrl: URL;
  private readonly requestedPort: number;
  private readonly listenHost: string;
  private readonly token: TaskCapabilityToken;
  private readonly auditLogPath: string;
  private readonly canaryScanner: SecretCanaryScanner;
  private readonly approvalGate: ApprovalGate;
  private readonly sessionRegistry = new SessionRegistry();
  private readonly sinkBridge: SinkBridge;
  private readonly connections = new Set<ConnectionContext>();
  private readonly latencySamplesNs: number[] = [];
  private readonly coldStartupSamplesNs: number[] = [];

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
    this.approvalGate =
      options.approvalGate ??
      new ApprovalGate({
        handler: options.approvalHandler,
        timeoutMs: options.approvalTimeoutMs,
        allowInteractivePrompt: options.interactiveApproval ?? false,
      });

    this.sinkBridge = new SinkBridge({
      token: this.token,
      canaryScanner: this.canaryScanner,
      sessionRegistry: this.sessionRegistry,
      approvalGate: this.approvalGate,
      getAuditLogger: () => this.auditLogger,
      recordLatencyNs: (ns) => this.recordLatencyNs(ns),
      recordColdStartupNs: (ns) => this.recordColdStartupNs(ns),
    });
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

  getSinkBridge(): SinkBridge {
    return this.sinkBridge;
  }

  getLatencyStats(): LatencyStats {
    return computeLatencyStatsFromSamples(this.latencySamplesNs);
  }

  getLatencySamplesNs(): readonly number[] {
    return [...this.latencySamplesNs];
  }

  getColdStartupStats(): LatencyStats {
    return computeLatencyStatsFromSamples(this.coldStartupSamplesNs);
  }

  getColdStartupSamplesNs(): readonly number[] {
    return [...this.coldStartupSamplesNs];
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

    // Connect the always-on browser-level CDP control socket before accepting agent clients.
    const versionUrl = new URL('/json/version', this.upstreamHttpUrl);
    const versionBody = await this.fetchUpstreamHttpText(versionUrl);
    const parsedVersion: unknown = JSON.parse(versionBody);
    const browserWsUrl =
      isRecord(parsedVersion) &&
      typeof parsedVersion.webSocketDebuggerUrl === 'string'
        ? parsedVersion.webSocketDebuggerUrl
        : null;

    if (browserWsUrl === null || browserWsUrl.length === 0) {
      throw new Error(
        `Upstream ${versionUrl.toString()} missing webSocketDebuggerUrl`,
      );
    }

    await this.sinkBridge.connectControlSocket(browserWsUrl);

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
      if (
        conn.clientWs.readyState === WebSocket.OPEN ||
        conn.clientWs.readyState === WebSocket.CONNECTING
      ) {
        conn.clientWs.terminate();
      }
      if (
        conn.upstreamWs.readyState === WebSocket.OPEN ||
        conn.upstreamWs.readyState === WebSocket.CONNECTING
      ) {
        conn.upstreamWs.terminate();
      }
    }
    this.connections.clear();

    await this.sinkBridge.close();

    if (this.wss !== null) {
      const wss = this.wss;
      this.wss = null;
      for (const client of wss.clients) {
        client.terminate();
      }
      await new Promise<void>((resolve) => {
        wss.close(() => resolve());
      });
    }

    if (this.httpServer !== null) {
      const server = this.httpServer;
      this.httpServer = null;
      await new Promise<void>((resolve) => {
        server.close(() => resolve());
        if (typeof server.closeAllConnections === 'function') {
          server.closeAllConnections();
        }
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
    const normalizedPathname = reqUrl.pathname.replace(/\/+$/, '') || '/';
    const isDiscoveryPath =
      normalizedPathname === '/json/version' ||
      normalizedPathname === '/json/list' ||
      normalizedPathname === '/json';

    if (req.method !== 'GET' || !isDiscoveryPath) {
      res.writeHead(404, { 'content-type': 'application/json; charset=utf-8' });
      res.end(JSON.stringify({ error: 'Not Found' }));
      return;
    }

    const targetUrl = new URL(
      `${normalizedPathname}${reqUrl.search}`,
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
      const req = http.get(targetUrl, { agent: false }, (upstreamRes) => {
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
    const boundTargetId = targetMatch?.[1];
    if (boundTargetId !== undefined) {
      this.sessionRegistry.registerSession({
        sessionId: ROOT_SESSION_KEY,
        targetId: boundTargetId,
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
      boundTargetId,
      pendingClientFrames: [],
      upstreamOpen: false,
      clientActive: false,
      clientAutoAttachEnabled: false,
      autoAttachSessions: new Set<string>(),
      nextSurrogateId: 500_000_000,
      pendingNavigations: new Map<number, PendingNavigation>(),
      pendingIsolatedWorlds: new Map<number, string | undefined>(),
      pendingBrowserContexts: new Set<number>(),
      pendingInspectedResponses: new Map<number, PendingInspectedResponse>(),
      pendingNativeInvokes: new Map<
        number,
        Omit<PendingNativeInvocation, 'invocationId'>
      >(),
      remappedClientIds: new Map<number, number>(),
      inFlightSurrogateIds: new Set<number>(),
      pendingAgentAttachTargets: new Map<string, number>(),
      internalSessionIds: new Set<string>(),
    };

    this.connections.add(conn);

    upstreamWs.on('open', () => {
      conn.upstreamOpen = true;
      this.drainClientQueue(conn);
    });

    clientWs.on('message', (data) => {
      const text = rawDataToUtf8(data);
      if (!conn.upstreamOpen || conn.clientActive) {
        conn.pendingClientFrames.push(text);
        return;
      }
      const pending = this.processClientFrame(conn, text);
      if (pending !== null) {
        conn.clientActive = true;
        void pending.finally(() => {
          conn.clientActive = false;
          this.drainClientQueue(conn);
        });
      }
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

  private drainClientQueue(conn: ConnectionContext): void {
    while (!conn.clientActive && conn.upstreamOpen && conn.pendingClientFrames.length > 0) {
      const frame = conn.pendingClientFrames.shift();
      if (frame === undefined) {
        continue;
      }
      const pending = this.processClientFrame(conn, frame);
      if (pending !== null) {
        conn.clientActive = true;
        void pending.finally(() => {
          conn.clientActive = false;
          this.drainClientQueue(conn);
        });
        return;
      }
    }
  }

  private processClientFrame(
    conn: ConnectionContext,
    rawText: string,
  ): Promise<void> | null {
    const startNs = process.hrtime.bigint();
    const parsed = parseCdpMessage(rawText);

    if (parsed === null || !isCdpRequest(parsed)) {
      this.recordLatencyNs(process.hrtime.bigint() - startNs);
      return null;
    }

    const sessionTargetId =
      parsed.sessionId === undefined
        ? conn.boundTargetId
        : this.sessionRegistry.getSession(parsed.sessionId)?.targetId;

    const explicitAttachTargetId =
      parsed.method === 'Target.attachToTarget' &&
      typeof parsed.params?.targetId === 'string'
        ? parsed.params.targetId
        : undefined;

    const resolvedTargetId = explicitAttachTargetId ?? sessionTargetId;
    const resolvedOrigin =
      parsed.sessionId === undefined && conn.boundTargetId !== undefined
        ? this.sessionRegistry.getTargetOrigin(conn.boundTargetId)
        : undefined;
    const resolvedUrl =
      parsed.sessionId === undefined && conn.boundTargetId !== undefined
        ? this.sessionRegistry.getTargetUrl(conn.boundTargetId)
        : undefined;

    const mediationOrPromise = this.sinkBridge.mediateClientCommand(
      parsed,
      resolvedTargetId,
      resolvedOrigin,
      resolvedUrl,
    );

    if (mediationOrPromise instanceof Promise) {
      return mediationOrPromise.then((mediation) => {
        this.applyClientCommandMediation(
          conn,
          parsed,
          rawText,
          resolvedTargetId,
          resolvedOrigin,
          mediation,
          startNs,
        );
      });
    }

    this.applyClientCommandMediation(
      conn,
      parsed,
      rawText,
      resolvedTargetId,
      resolvedOrigin,
      mediationOrPromise,
      startNs,
    );
    return null;
  }

  private applyClientCommandMediation(
    conn: ConnectionContext,
    parsed: CdpRequest,
    rawText: string,
    resolvedTargetId: string | undefined,
    resolvedOrigin: string | undefined,
    mediation: ClientCommandMediation,
    startNs: bigint,
  ): void {
    const recordSteady = (): void => {
      const totalNs = process.hrtime.bigint() - startNs;
      const steadyNs =
        totalNs > mediation.excludedWaitNs
          ? totalNs - mediation.excludedWaitNs
          : 0n;
      this.recordLatencyNs(steadyNs);
    };

    if (mediation.decision === 'DENY') {
      const errResp = buildCdpErrorResponse(
        parsed.id,
        -32000,
        mediation.errorMessage ?? `CAPDOM_POLICY_DENIED: ${parsed.method}`,
        parsed.sessionId,
      );
      if (conn.clientWs.readyState === WebSocket.OPEN) {
        conn.clientWs.send(JSON.stringify(errResp));
      }
      recordSteady();
      return;
    }

    if (mediation.decision === 'SYNTHESIZE_REDACTED') {
      const synthetic: Record<string, unknown> = {
        id: parsed.id,
        result: {
          result: {
            type: 'string',
            value: REDACTED_SECRET_PLACEHOLDER,
            description: REDACTED_SECRET_PLACEHOLDER,
          },
        },
      };
      if (parsed.sessionId !== undefined) {
        synthetic.sessionId = parsed.sessionId;
      }
      if (conn.clientWs.readyState === WebSocket.OPEN) {
        conn.clientWs.send(JSON.stringify(synthetic));
      }
      recordSteady();
      return;
    }

    if (mediation.decision === 'SYNTHESIZE_RESULT') {
      if (
        mediation.syntheticEvents !== undefined &&
        conn.clientWs.readyState === WebSocket.OPEN
      ) {
        for (const synEvt of mediation.syntheticEvents) {
          conn.clientWs.send(JSON.stringify(synEvt));
        }
      }
      const synthetic: Record<string, unknown> = {
        id: parsed.id,
        result: mediation.syntheticResult ?? {},
      };
      if (parsed.sessionId !== undefined) {
        synthetic.sessionId = parsed.sessionId;
      }
      if (conn.clientWs.readyState === WebSocket.OPEN) {
        conn.clientWs.send(JSON.stringify(synthetic));
      }
      recordSteady();
      return;
    }

    if (parsed.method === 'Target.setAutoAttach') {
      if (parsed.sessionId === undefined) {
        conn.clientAutoAttachEnabled = true;
      } else {
        conn.autoAttachSessions.add(parsed.sessionId);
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
      parsed.method === 'Page.navigatedWithinDocument' &&
      typeof parsed.params?.url === 'string'
    ) {
      // handled in upstream events
    }

    if (
      parsed.method === 'Page.createIsolatedWorld' &&
      typeof parsed.params?.worldName === 'string' &&
      parsed.params.worldName.startsWith('__playwright_utility_world_')
    ) {
      conn.pendingIsolatedWorlds.set(upstreamId, resolvedTargetId);
    }

    if (parsed.method === 'Target.createBrowserContext') {
      conn.pendingBrowserContexts.add(upstreamId);
    }

    if (
      parsed.method === 'Page.navigate' &&
      typeof parsed.params?.url === 'string'
    ) {
      conn.pendingNavigations.set(upstreamId, {
        sessionId: parsed.sessionId,
        url: parsed.params.url,
      });
    }

    if (mediation.pendingNativeInvoke !== undefined) {
      conn.pendingNativeInvokes.set(upstreamId, mediation.pendingNativeInvoke);
    }

    if (mediation.inspectResponse) {
      const originForFilter =
        resolvedOrigin ??
        this.sessionRegistry.getCurrentOrigin(parsed.sessionId) ??
        'null';
      conn.pendingInspectedResponses.set(upstreamId, {
        method: parsed.method,
        sourceOrigin: originForFilter,
        isCredentialReadRequest: mediation.isCredentialReadRequest,
        sessionId: parsed.sessionId,
        targetId: resolvedTargetId,
      });
    }

    if (conn.upstreamWs.readyState === WebSocket.OPEN) {
      conn.upstreamWs.send(frameText);
    }

    recordSteady();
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
    if (
      resp.sessionId !== undefined &&
      conn.internalSessionIds.has(resp.sessionId)
    ) {
      return;
    }

    const pendingIsolatedTarget = conn.pendingIsolatedWorlds.get(resp.id);
    if (pendingIsolatedTarget !== undefined || conn.pendingIsolatedWorlds.has(resp.id)) {
      conn.pendingIsolatedWorlds.delete(resp.id);
      if ('result' in resp && typeof resp.result.executionContextId === 'number') {
        const targetId =
          pendingIsolatedTarget ??
          (resp.sessionId !== undefined
            ? this.sessionRegistry.getSession(resp.sessionId)?.targetId
            : conn.boundTargetId);
        this.sessionRegistry.registerPlaywrightIsolatedContext(
          targetId,
          resp.result.executionContextId,
        );
      }
    }

    if (conn.pendingBrowserContexts.has(resp.id)) {
      conn.pendingBrowserContexts.delete(resp.id);
      if ('result' in resp && typeof resp.result.browserContextId === 'string') {
        void this.sinkBridge.pinBrowserContextDownloadDeny(
          resp.result.browserContextId,
        );
      }
    }

    const pendingNav = conn.pendingNavigations.get(resp.id);
    if (pendingNav !== undefined) {
      conn.pendingNavigations.delete(resp.id);
      if ('result' in resp && !('error' in resp.result)) {
        const frameId =
          typeof resp.result.frameId === 'string'
            ? resp.result.frameId
            : 'main';
        if (pendingNav.sessionId === undefined && conn.boundTargetId !== undefined) {
          this.sessionRegistry.updateTargetInfo(
            conn.boundTargetId,
            pendingNav.url,
          );
        } else {
          this.sessionRegistry.updateFrameOrigin(
            pendingNav.sessionId ?? resp.sessionId,
            frameId,
            pendingNav.url,
            true,
          );
        }
      }
    }

    const pendingNativeInvoke = conn.pendingNativeInvokes.get(resp.id);
    if (pendingNativeInvoke !== undefined) {
      conn.pendingNativeInvokes.delete(resp.id);
      if (
        'result' in resp &&
        typeof resp.result.invocationId === 'string' &&
        resp.result.invocationId.length > 0
      ) {
        this.sinkBridge.webMcpBridge.registerNativeInvocation(
          resp.result.invocationId,
          pendingNativeInvoke,
        );
      } else {
        this.sinkBridge.webMcpBridge.abortPendingNativeInvokeSetup(
          pendingNativeInvoke,
        );
      }
    }

    let outboundResp = resp;
    let modified = false;

    const inspected = conn.pendingInspectedResponses.get(resp.id);
    if (inspected !== undefined) {
      conn.pendingInspectedResponses.delete(resp.id);
      const filtered = this.sinkBridge.filterInspectedResponse(
        inspected.method,
        outboundResp,
        inspected.sourceOrigin,
        inspected.isCredentialReadRequest,
        inspected.sessionId,
        inspected.targetId,
      );
      if (filtered !== outboundResp) {
        outboundResp = filtered;
        modified = true;
      }
    }

    const originalId = conn.remappedClientIds.get(resp.id);
    if (originalId !== undefined) {
      conn.remappedClientIds.delete(resp.id);
      conn.inFlightSurrogateIds.delete(resp.id);
      outboundResp = { ...outboundResp, id: originalId };
      modified = true;
    }

    if (conn.clientWs.readyState === WebSocket.OPEN) {
      conn.clientWs.send(modified ? JSON.stringify(outboundResp) : rawText);
    }
  }

  private handleUpstreamEvent(
    conn: ConnectionContext,
    evt: CdpEvent,
    rawText: string,
  ): void {
    // Never leak CapDOM-internal Fetch events or __capdom_ipc_* bindings to the agent.
    if (
      evt.method === 'Fetch.requestPaused' ||
      evt.method === 'Fetch.authRequired'
    ) {
      return;
    }
    if (
      evt.method === 'Runtime.bindingCalled' &&
      typeof evt.params?.name === 'string' &&
      evt.params.name.startsWith('__capdom_ipc_')
    ) {
      return;
    }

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
      const openerTargetId =
        typeof targetInfo?.openerId === 'string'
          ? targetInfo.openerId
          : undefined;
      const waitingForDebugger = evt.params?.waitingForDebugger === true;

      const isClientAutoAttach =
        conn.clientAutoAttachEnabled ||
        (evt.sessionId !== undefined && conn.autoAttachSessions.has(evt.sessionId));

      if (waitingForDebugger && !isClientAutoAttach) {
        if (attachedSessionId !== undefined) {
          conn.internalSessionIds.add(attachedSessionId);
        }
        return;
      }

      if (attachedSessionId !== undefined) {
        const pendingCount = conn.pendingAgentAttachTargets.get(targetId) ?? 0;
        if (pendingCount > 0 || isClientAutoAttach) {
          if (pendingCount > 0) {
            if (pendingCount <= 1) {
              conn.pendingAgentAttachTargets.delete(targetId);
            } else {
              conn.pendingAgentAttachTargets.set(targetId, pendingCount - 1);
            }
          }
          this.sessionRegistry.registerSession({
            sessionId: attachedSessionId,
            targetId,
            targetType,
            url: targetUrl,
            isInternal: false,
            parentSessionId: evt.sessionId,
            openerTargetId,
          });
        }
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

    if (evt.method === 'Page.frameAttached') {
      const frameId =
        typeof evt.params?.frameId === 'string' ? evt.params.frameId : undefined;
      if (frameId !== undefined) {
        this.sessionRegistry.registerFrameId(evt.sessionId, frameId);
      }
    } else if (evt.method === 'Page.frameNavigated' && isRecord(evt.params?.frame)) {
      const frame = evt.params.frame;
      const frameId = typeof frame.id === 'string' ? frame.id : 'main';
      const url = typeof frame.url === 'string' ? frame.url : '';
      const isTopFrame = frame.parentId === undefined;
      if (url.length > 0) {
        if (evt.sessionId === undefined && conn.boundTargetId !== undefined && isTopFrame) {
          this.sessionRegistry.updateTargetInfo(conn.boundTargetId, url);
        } else {
          this.sessionRegistry.updateFrameOrigin(
            evt.sessionId,
            frameId,
            url,
            isTopFrame,
          );
        }
      }
    } else if (
      evt.method === 'Page.navigatedWithinDocument' &&
      typeof evt.params?.url === 'string'
    ) {
      const frameId =
        typeof evt.params.frameId === 'string' ? evt.params.frameId : 'main';
      if (evt.sessionId === undefined && conn.boundTargetId !== undefined) {
        this.sessionRegistry.updateTargetInfo(conn.boundTargetId, evt.params.url);
      } else {
        this.sessionRegistry.updateFrameOrigin(
          evt.sessionId,
          frameId,
          evt.params.url,
          true,
        );
      }
    } else if (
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
    } else if (evt.method === 'Page.fileChooserOpened') {
      const origin =
        evt.sessionId === undefined && conn.boundTargetId !== undefined
          ? this.sessionRegistry.getTargetOrigin(conn.boundTargetId)
          : this.sessionRegistry.getCurrentOrigin(evt.sessionId);
      const taintState =
        (evt.sessionId === undefined && conn.boundTargetId !== undefined
          ? this.sessionRegistry.getTargetTaintFsm(conn.boundTargetId)
          : undefined) ?? this.sessionRegistry.getTaintFsm(evt.sessionId);
      const verdict = this.sinkBridge.domSink.evaluateFileChooserOpened({
        currentOrigin: origin,
        token: this.token,
        taintState,
      });
      if (this.auditLogger !== null) {
        this.auditLogger.log(verdict, evt.params, this.canaryScanner);
      }
      if (verdict.action === 'DENY') {
        return;
      }
    }

    if (
      evt.sessionId !== undefined &&
      conn.internalSessionIds.has(evt.sessionId)
    ) {
      return;
    }

    let outboundRaw = rawText;
    if (evt.method.startsWith('WebMCP.')) {
      const filteredEvt =
        this.sinkBridge.webMcpBridge.filterUpstreamWebMcpEvent(
          evt,
          conn.boundTargetId,
        );
      if (filteredEvt === null) {
        return;
      }
      if (filteredEvt !== evt) {
        outboundRaw = JSON.stringify(filteredEvt);
      }
    }

    if (conn.clientWs.readyState === WebSocket.OPEN) {
      conn.clientWs.send(outboundRaw);
    }
  }

  private recordLatencyNs(elapsedNs: bigint): void {
    this.latencySamplesNs.push(Number(elapsedNs));
  }

  private recordColdStartupNs(elapsedNs: bigint): void {
    this.coldStartupSamplesNs.push(Number(elapsedNs));
  }
}
