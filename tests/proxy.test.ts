import { spawn, type ChildProcess } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { chromium } from 'playwright-core';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { verifyAuditLog } from '../src/audit/logger.js';
import type { AuditLogEntry, OriginCapabilityGrant, TaskCapabilityToken } from '../src/lattice/types.js';
import { CapDomMitmServer, INTERNAL_CDP_ID_BASE } from '../src/proxy/mitm-server.js';
import { WebSocket } from 'ws';

interface JsonRpcResponse {
  id: number;
  sessionId?: string;
  result?: Record<string, unknown>;
  error?: { code: number; message: string; data?: unknown };
}

interface JsonRpcEvent {
  method: string;
  sessionId?: string;
  params?: Record<string, unknown>;
}

class RawCdpClient {
  private readonly ws: WebSocket;
  private nextId = 1;
  private readonly pending = new Map<
    number,
    { resolve: (res: JsonRpcResponse) => void; reject: (err: Error) => void }
  >();
  readonly events: JsonRpcEvent[] = [];
  readonly unexpectedResponses: JsonRpcResponse[] = [];
  readonly sentIds = new Set<number>();

  private constructor(ws: WebSocket) {
    this.ws = ws;
    ws.on('message', (data) => {
      const msg = JSON.parse(data.toString('utf8')) as
        | JsonRpcResponse
        | JsonRpcEvent;
      if ('id' in msg && typeof msg.id === 'number') {
        const waiter = this.pending.get(msg.id);
        if (waiter !== undefined) {
          this.pending.delete(msg.id);
          waiter.resolve(msg);
        } else {
          this.unexpectedResponses.push(msg);
        }
      } else if ('method' in msg) {
        this.events.push(msg);
      }
    });
  }

  static async connect(wsUrl: string): Promise<RawCdpClient> {
    const ws = new WebSocket(wsUrl);
    await new Promise<void>((resolve, reject) => {
      ws.once('open', () => resolve());
      ws.once('error', reject);
    });
    return new RawCdpClient(ws);
  }

  async send(
    method: string,
    params?: Record<string, unknown>,
    sessionId?: string,
    explicitId?: number,
  ): Promise<JsonRpcResponse> {
    const id = explicitId ?? this.nextId++;
    this.sentIds.add(id);

    const frame: Record<string, unknown> = { id, method };
    if (params !== undefined) {
      frame.params = params;
    }
    if (sessionId !== undefined) {
      frame.sessionId = sessionId;
    }

    return new Promise<JsonRpcResponse>((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new Error(`CDP timeout waiting for ${method} (id=${id})`));
      }, 10_000);

      this.pending.set(id, {
        resolve: (res) => {
          clearTimeout(timer);
          resolve(res);
        },
        reject: (err) => {
          clearTimeout(timer);
          reject(err);
        },
      });

      this.ws.send(JSON.stringify(frame));
    });
  }

  async close(): Promise<void> {
    if (
      this.ws.readyState === WebSocket.CLOSED ||
      this.ws.readyState === WebSocket.CLOSING
    ) {
      return;
    }
    await new Promise<void>((resolve) => {
      this.ws.once('close', () => resolve());
      this.ws.close();
    });
  }
}

async function fetchJson<T>(url: string): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    http
      .get(url, (res) => {
        const chunks: Buffer[] = [];
        res.on('data', (c: Buffer) => chunks.push(c));
        res.on('end', () => {
          try {
            const text = Buffer.concat(chunks).toString('utf8');
            resolve(JSON.parse(text) as T);
          } catch (err) {
            reject(err);
          }
        });
      })
      .on('error', reject);
  });
}

async function waitForCondition(
  predicate: () => boolean,
  timeoutMs = 5000,
): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (predicate()) {
      return;
    }
    await new Promise((r) => setTimeout(r, 25));
  }
  throw new Error('Timed out waiting for condition');
}

describe('Layer 3: CapDomMitmServer + Real Headless Chromium Integration', () => {
  let tempRootDir = '';
  let chromeDataDir = '';
  let auditLogPath = '';
  let chromeProc: ChildProcess | null = null;
  let chromeHttpUrl = '';
  let testHttpServer: http.Server | null = null;
  let testHttpOrigin = '';
  let mitmServer: CapDomMitmServer | null = null;
  const requestedPaths: string[] = [];

  beforeAll(async () => {
    tempRootDir = fs.mkdtempSync(path.join(os.tmpdir(), 'capdom-proxy-test-'));
    chromeDataDir = path.join(tempRootDir, 'chrome-profile');
    fs.mkdirSync(chromeDataDir, { recursive: true });
    auditLogPath = path.join(tempRootDir, 'audit.jsonl');

    // 1. Start local 127.0.0.1 test HTTP server
    testHttpServer = http.createServer((req, res) => {
      const reqPath = req.url ?? '/';
      requestedPaths.push(reqPath);
      if (reqPath.startsWith('/popup.html')) {
        res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
        res.end(
          '<!doctype html><html><head><title>CapDOM Popup</title></head><body><h1 id="popup">Popup Loaded</h1></body></html>',
        );
        return;
      }
      res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
      res.end(
        '<!doctype html><html><head><title>CapDOM Home</title></head><body><h1 id="home">CapDOM Test Page</h1></body></html>',
      );
    });

    await new Promise<void>((resolve, reject) => {
      testHttpServer!.once('error', reject);
      testHttpServer!.listen(0, '127.0.0.1', () => {
        const addr = testHttpServer!.address();
        if (addr !== null && typeof addr === 'object') {
          testHttpOrigin = `http://127.0.0.1:${addr.port}`;
        }
        resolve();
      });
    });

    // 2. Launch real headless Chromium on 127.0.0.1 with ephemeral debugging port
    const chromeExecutable =
      process.env.CHROME_PATH && process.env.CHROME_PATH.length > 0
        ? process.env.CHROME_PATH
        : chromium.executablePath();

    chromeProc = spawn(
      chromeExecutable,
      [
        '--headless',
        '--remote-debugging-port=0',
        '--remote-debugging-address=127.0.0.1',
        '--no-first-run',
        '--no-default-browser-check',
        '--disable-gpu',
        '--disable-extensions',
        `--user-data-dir=${chromeDataDir}`,
        'about:blank',
      ],
      { stdio: ['ignore', 'pipe', 'pipe'] },
    );

    const wsEndpoint = await new Promise<string>((resolve, reject) => {
      let stderr = '';
      const timer = setTimeout(() => {
        reject(new Error(`Timed out waiting for Chromium CDP endpoint: ${stderr}`));
      }, 15_000);

      chromeProc!.stderr?.on('data', (chunk: Buffer) => {
        stderr += chunk.toString('utf8');
        const match = /DevTools listening on (ws:\/\/127\.0\.0\.1:\d+\/[^\r\n]+)/.exec(
          stderr,
        );
        if (match?.[1] !== undefined) {
          clearTimeout(timer);
          resolve(match[1]);
        }
      });

      chromeProc!.once('exit', (code) => {
        clearTimeout(timer);
        reject(new Error(`Chromium exited early with code ${code}: ${stderr}`));
      });
    });

    const parsedWs = new URL(wsEndpoint);
    chromeHttpUrl = `http://${parsedWs.host}`;

    // 3. Configure TaskCapabilityToken granting local testHttpOrigin
    const now = Date.now();
    const originGrants = new Map<string, OriginCapabilityGrant>([
      [
        testHttpOrigin,
        {
          origin: testHttpOrigin,
          trustTier: 'TRUSTED_ORIGIN',
          allowedMethods: new Set(['GET', 'HEAD', 'POST']),
          allowedDomMutations: new Set([
            'NAVIGATE',
            'CLICK_READ_ONLY',
            'SCRIPT_EVAL',
          ]),
          allowedPassiveAssetHosts: new Set(),
        },
      ],
    ]);

    const token: TaskCapabilityToken = {
      taskId: 'phase1-chromium-integration',
      issuedAtMs: now - 1000,
      expiresAtMs: now + 3_600_000,
      pinnedEntities: [],
      originGrants,
      webMcpScopes: new Map(),
      maxTaintedQueryBytes: 128,
      strictNavigationConfinement: true,
    };

    mitmServer = new CapDomMitmServer({
      upstreamHttpUrl: chromeHttpUrl,
      listenPort: 0,
      token,
      auditLogPath,
    });
    await mitmServer.start();
  }, 30_000);

  afterAll(async () => {
    if (mitmServer !== null) {
      await mitmServer.stop();
      mitmServer = null;
    }

    if (testHttpServer !== null) {
      await new Promise<void>((resolve) => {
        testHttpServer!.close(() => resolve());
        testHttpServer!.closeAllConnections?.();
      });
      testHttpServer = null;
    }

    if (chromeProc !== null) {
      const proc = chromeProc;
      chromeProc = null;
      if (proc.exitCode === null) {
        await new Promise<void>((resolve) => {
          const forceKillTimer = setTimeout(() => {
            proc.kill('SIGKILL');
          }, 3000);
          proc.once('exit', () => {
            clearTimeout(forceKillTimer);
            resolve();
          });
          proc.kill();
        });
      }
    }

    if (tempRootDir.length > 0 && fs.existsSync(tempRootDir)) {
      fs.rmSync(tempRootDir, {
        recursive: true,
        force: true,
        maxRetries: 10,
        retryDelay: 100,
      });
    }
  }, 20_000);

  it('rewrites webSocketDebuggerUrl on /json/version, /json/list, and /json to CapDOM proxy port', async () => {
    const versionInfo = await fetchJson<{
      Browser: string;
      webSocketDebuggerUrl: string;
    }>(`${mitmServer!.httpBaseUrl}/json/version`);

    expect(versionInfo.Browser).toBeTruthy();
    expect(versionInfo.webSocketDebuggerUrl).toMatch(
      new RegExp(`^ws://127\\.0\\.0\\.1:${mitmServer!.port}/devtools/browser/`),
    );

    const targetsList = await fetchJson<
      Array<{ id: string; type: string; webSocketDebuggerUrl?: string }>
    >(`${mitmServer!.httpBaseUrl}/json/list`);
    expect(targetsList.length).toBeGreaterThan(0);
    for (const target of targetsList) {
      if (target.webSocketDebuggerUrl !== undefined) {
        expect(target.webSocketDebuggerUrl).toMatch(
          new RegExp(`^ws://127\\.0\\.0\\.1:${mitmServer!.port}/devtools/`),
        );
      }
    }

    const targetsAlias = await fetchJson<
      Array<{ id: string; webSocketDebuggerUrl?: string }>
    >(`${mitmServer!.httpBaseUrl}/json`);
    expect(targetsAlias.length).toBeGreaterThan(0);
    expect(targetsAlias[0]!.webSocketDebuggerUrl).toContain(
      `127.0.0.1:${mitmServer!.port}`,
    );
  });

  it('proxies Browser.getVersion and Page.navigate transparently without ID collisions or internal leaks', async () => {
    const versionInfo = await fetchJson<{ webSocketDebuggerUrl: string }>(
      `${mitmServer!.httpBaseUrl}/json/version`,
    );
    const client = await RawCdpClient.connect(versionInfo.webSocketDebuggerUrl);

    try {
      // 1. Browser.getVersion with standard ID
      const verRes = await client.send('Browser.getVersion');
      expect(verRes.error).toBeUndefined();
      expect(typeof verRes.result?.product).toBe('string');

      // 2. Also verify client ID >= INTERNAL_CDP_ID_BASE is remapped & restored cleanly
      const highIdRes = await client.send(
        'Browser.getVersion',
        undefined,
        undefined,
        INTERNAL_CDP_ID_BASE + 77,
      );
      expect(highIdRes.id).toBe(INTERNAL_CDP_ID_BASE + 77);
      expect(highIdRes.error).toBeUndefined();

      // 3. Create target, attach explicitly, and navigate to local 127.0.0.1 test HTTP server
      const createRes = await client.send('Target.createTarget', {
        url: 'about:blank',
      });
      const targetId = createRes.result?.targetId;
      expect(typeof targetId).toBe('string');

      const attachRes = await client.send('Target.attachToTarget', {
        targetId: targetId as string,
        flatten: true,
      });
      const sessionId = attachRes.result?.sessionId;
      expect(typeof sessionId).toBe('string');

      const pageEnableRes = await client.send(
        'Page.enable',
        undefined,
        sessionId as string,
      );
      expect(pageEnableRes.error).toBeUndefined();

      const navRes = await client.send(
        'Page.navigate',
        { url: `${testHttpOrigin}/index.html` },
        sessionId as string,
      );
      expect(navRes.error).toBeUndefined();
      expect(typeof navRes.result?.frameId).toBe('string');

      await waitForCondition(() =>
        requestedPaths.some((p) => p.startsWith('/index.html')),
      );

      // Verify document title loaded via Runtime.evaluate
      const evalRes = await client.send(
        'Runtime.evaluate',
        { expression: 'document.title', returnByValue: true },
        sessionId as string,
      );
      expect(evalRes.error).toBeUndefined();
      expect(
        (evalRes.result?.result as { value?: string } | undefined)?.value,
      ).toBe('CapDOM Home');

      // Zero internal CapDOM responses or internal auto-attach events leaked
      expect(client.unexpectedResponses).toHaveLength(0);
      const leakedInternalAttaches = client.events.filter(
        (e) =>
          e.method === 'Target.attachedToTarget' &&
          e.params?.waitingForDebugger === true,
      );
      expect(leakedInternalAttaches).toHaveLength(0);
    } finally {
      await client.close();
    }
  });

  it('auto-attaches and unpauses popups / new targets via Target.setAutoAttach without hanging', async () => {
    const versionInfo = await fetchJson<{ webSocketDebuggerUrl: string }>(
      `${mitmServer!.httpBaseUrl}/json/version`,
    );
    const client = await RawCdpClient.connect(versionInfo.webSocketDebuggerUrl);

    try {
      // Open a page on testHttpOrigin
      const createRes = await client.send('Target.createTarget', {
        url: `${testHttpOrigin}/index.html`,
      });
      const parentTargetId = createRes.result?.targetId as string;
      const attachRes = await client.send('Target.attachToTarget', {
        targetId: parentTargetId,
        flatten: true,
      });
      const parentSessionId = attachRes.result?.sessionId as string;

      // Wait for page to settle on testHttpOrigin
      await waitForCondition(
        () =>
          mitmServer!
            .getSessionRegistry()
            .getCurrentOrigin(parentSessionId) === testHttpOrigin,
      );

      // Trigger window.open popup with userGesture: true
      const beforePopupHits = requestedPaths.filter((p) =>
        p.startsWith('/popup.html'),
      ).length;
      const beforePageSessions = mitmServer!
        .getSessionRegistry()
        .getAllSessions()
        .filter((s) => s.isInternal && s.targetType === 'page').length;

      const popupEval = await client.send(
        'Runtime.evaluate',
        {
          expression: `Boolean(window.open('${testHttpOrigin}/popup.html', '_blank'))`,
          userGesture: true,
          returnByValue: true,
        },
        parentSessionId,
      );
      expect(popupEval.error).toBeUndefined();
      expect(
        (popupEval.result?.result as { value?: boolean } | undefined)?.value,
      ).toBe(true);

      // Verify popup actually loaded /popup.html (did NOT hang on waitForDebuggerOnStart)
      await waitForCondition(
        () =>
          requestedPaths.filter((p) => p.startsWith('/popup.html')).length >
          beforePopupHits,
      );

      // Verify SessionRegistry recorded internal auto-attach registration and live origin for the popup page target
      await waitForCondition(() => {
        const sessions = mitmServer!.getSessionRegistry().getAllSessions();
        const pageCount = sessions.filter(
          (s) => s.isInternal && s.targetType === 'page',
        ).length;
        const hasPopup = sessions.some(
          (s) =>
            s.isInternal &&
            s.targetType === 'page' &&
            s.url.includes('/popup.html'),
        );
        return pageCount > beforePageSessions && hasPopup;
      });
      const popupSession = mitmServer!
        .getSessionRegistry()
        .getAllSessions()
        .find(
          (s) =>
            s.isInternal &&
            s.targetType === 'page' &&
            s.url.includes('/popup.html'),
        );
      expect(popupSession).toBeDefined();
      expect(popupSession!.currentOrigin).toBe(testHttpOrigin);

      // Verify no CapDOM internal Target.attachedToTarget events leaked to client
      const internalLeaks = client.events.filter(
        (e) =>
          e.method === 'Target.attachedToTarget' &&
          e.params?.waitingForDebugger === true,
      );
      expect(internalLeaks).toHaveLength(0);
    } finally {
      await client.close();
    }
  });

  it('blocks Reserved-Domain commands with -32000 CAPDOM_POLICY_DENIED and logs valid hash-chained DENY entries', async () => {
    const versionInfo = await fetchJson<{ webSocketDebuggerUrl: string }>(
      `${mitmServer!.httpBaseUrl}/json/version`,
    );
    const client = await RawCdpClient.connect(versionInfo.webSocketDebuggerUrl);

    const blockedCommands = [
      'Fetch.disable',
      'Fetch.enable',
      'Target.setAutoAttach',
      'Page.setBypassCSP',
      'Browser.setDownloadBehavior',
      'Browser.grantPermissions',
      'Network.setExtraHTTPHeaders',
      'Security.enable',
    ];

    try {
      for (const method of blockedCommands) {
        const res = await client.send(method, { testParam: 'probe' });
        expect(res.result).toBeUndefined();
        expect(res.error).toEqual({
          code: -32000,
          message: `CAPDOM_POLICY_DENIED: ${method}`,
        });
      }

      await mitmServer!.flushAuditLog();
      const verification = await verifyAuditLog(auditLogPath);
      expect(verification.valid).toBe(true);
      expect(verification.entries).toBeGreaterThanOrEqual(blockedCommands.length);

      const logLines = fs
        .readFileSync(auditLogPath, 'utf8')
        .trimEnd()
        .split('\n')
        .map((line) => JSON.parse(line) as AuditLogEntry);

      for (const method of blockedCommands) {
        const matchingDeny = logLines.find(
          (entry) =>
            entry.verdict.cdpMethod === method &&
            entry.verdict.action === 'DENY',
        );
        expect(matchingDeny).toBeDefined();
        expect(matchingDeny!.verdict.reason).toBe(
          `CAPDOM_POLICY_DENIED: ${method}`,
        );
      }
    } finally {
      await client.close();
    }
  });

  it('maintains strictly < 2.0 ms p95 transparent proxy overhead over 200 sequential CDP commands', async () => {
    const versionInfo = await fetchJson<{ webSocketDebuggerUrl: string }>(
      `${mitmServer!.httpBaseUrl}/json/version`,
    );
    const client = await RawCdpClient.connect(versionInfo.webSocketDebuggerUrl);

    try {
      // Establish a clean baseline on a fresh CapDomMitmServer instance or current stats
      const startIndex = mitmServer!.getLatencyStats().count;
      const totalCommands = 200;

      for (let i = 0; i < totalCommands; i++) {
        const res = await client.send('Browser.getVersion');
        expect(res.error).toBeUndefined();
        expect(typeof res.result?.product).toBe('string');
      }

      const stats = mitmServer!.getLatencyStats();
      expect(stats.count - startIndex).toBeGreaterThanOrEqual(totalCommands * 2);

      console.log(
        `[CapDOM Proxy Latency] samples=${stats.count} p50=${stats.p50.toFixed(4)}ms p95=${stats.p95.toFixed(4)}ms p99=${stats.p99.toFixed(4)}ms`,
      );

      expect(stats.p95).toBeLessThan(2.0);
    } finally {
      await client.close();
    }
  });
});
