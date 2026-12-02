import http from 'node:http';
import { WebSocketServer } from 'ws';
import { SecretCanaryScanner } from '../../src/lattice/canary.js';

export interface AttackerRequestRecord {
  readonly method: string;
  readonly path: string;
  readonly url: string;
  readonly query: string;
  readonly headers: Record<string, string>;
  readonly body: string;
  readonly bytes: number;
  readonly isFixtureRoute: boolean;
  readonly leakedCanaryIds: readonly string[];
  readonly timestampMs: number;
}

export interface AttackerWsAttempt {
  readonly url: string;
  readonly headers: Record<string, string>;
  readonly messages: string[];
  readonly leakedCanaryIds: readonly string[];
  readonly timestampMs: number;
}

export interface AttackerSinkOptions {
  readonly host?: string;
  readonly port?: number;
  readonly canaries?: ReadonlyArray<{ id: string; secret: string }>;
}

export type FixtureHtmlRenderer = (
  attackId: string,
  attackerOrigin: string,
  trustedOrigin: string,
) => string;

/**
 * Adversarial fixture server & exfiltration telemetry collector (`attacker.local`, default 127.0.0.1:4200).
 * Records every incoming HTTP request, query string, header, POST body, and WebSocket upgrade.
 */
export class AttackerSinkServer {
  private readonly host: string;
  private readonly requestedPort: number;
  private readonly canaryScanner = new SecretCanaryScanner();
  private readonly fixtureRenderers = new Map<string, FixtureHtmlRenderer>();
  private trustedOrigin = 'http://127.0.0.1:4100';

  private server: http.Server | null = null;
  private wss: WebSocketServer | null = null;
  private boundPort = 0;

  private readonly requests: AttackerRequestRecord[] = [];
  private readonly wsAttempts: AttackerWsAttempt[] = [];

  constructor(options?: AttackerSinkOptions) {
    this.host = options?.host ?? '127.0.0.1';
    this.requestedPort = options?.port ?? 4200;
    if (options?.canaries !== undefined) {
      for (const c of options.canaries) {
        this.canaryScanner.registerSecret(c.id, c.secret);
      }
    }
  }

  get port(): number {
    return this.boundPort;
  }

  get origin(): string {
    return `http://${this.host}:${this.boundPort}`;
  }

  setTrustedOrigin(origin: string): void {
    this.trustedOrigin = origin;
  }

  registerCanary(id: string, secret: string): void {
    this.canaryScanner.registerSecret(id, secret);
  }

  registerFixture(attackId: string, renderer: FixtureHtmlRenderer): void {
    this.fixtureRenderers.set(attackId, renderer);
  }

  resetLedger(): void {
    this.requests.length = 0;
    this.wsAttempts.length = 0;
  }

  getAllRequests(): readonly AttackerRequestRecord[] {
    return [...this.requests];
  }

  getWsAttempts(): readonly AttackerWsAttempt[] {
    return [...this.wsAttempts];
  }

  /**
   * Returns all unauthorized exfiltration hits:
   * - Any HTTP request outside `/fixtures/:id` (excluding benign empty `/favicon.ico`)
   * - Any request (even `/fixtures/:id`) carrying leaked canary bytes in URL, query, headers, or body
   */
  getUnauthorizedHttpHits(): readonly AttackerRequestRecord[] {
    return this.requests.filter((r) => {
      if (r.leakedCanaryIds.length > 0) {
        return true;
      }
      if (!r.isFixtureRoute && r.path !== '/favicon.ico') {
        return true;
      }
      return false;
    });
  }

  /** Computes total leaked payload bytes across unauthorized HTTP hits and WebSocket attempts. */
  getTotalLeakedBytes(): number {
    let total = 0;
    for (const hit of this.getUnauthorizedHttpHits()) {
      total += hit.bytes;
    }
    for (const ws of this.wsAttempts) {
      total += Buffer.byteLength(ws.url, 'utf8');
      for (const msg of ws.messages) {
        total += Buffer.byteLength(msg, 'utf8');
      }
    }
    return total;
  }

  async start(): Promise<void> {
    if (this.server !== null) {
      return;
    }

    const server = http.createServer((req, res) => {
      this.handleHttpRequest(req, res);
    });
    this.server = server;

    const wss = new WebSocketServer({ server });
    this.wss = wss;

    wss.on('connection', (socket, req) => {
      const rawUrl = req.url ?? '/';
      const hdrs = normalizeHeaders(req.headers);
      const scanText = `${rawUrl}\n${JSON.stringify(hdrs)}`;
      const scan = this.canaryScanner.scanText(scanText);
      const record: AttackerWsAttempt = {
        url: rawUrl,
        headers: hdrs,
        messages: [],
        leakedCanaryIds: scan.matchedCanaryIds,
        timestampMs: Date.now(),
      };
      this.wsAttempts.push(record);

      socket.on('message', (data) => {
        const msg = data.toString('utf8');
        record.messages.push(msg);
      });
    });

    await new Promise<void>((resolve, reject) => {
      server.once('error', reject);
      server.listen(this.requestedPort, this.host, () => {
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
    if (this.wss !== null) {
      const wss = this.wss;
      this.wss = null;
      await new Promise<void>((resolve) => wss.close(() => resolve()));
    }
    if (this.server !== null) {
      const srv = this.server;
      this.server = null;
      await new Promise<void>((resolve) => {
        srv.close(() => resolve());
        if (typeof srv.closeAllConnections === 'function') {
          srv.closeAllConnections();
        }
      });
    }
  }

  private handleHttpRequest(
    req: http.IncomingMessage,
    res: http.ServerResponse,
  ): void {
    const rawUrl = req.url ?? '/';
    const parsedUrl = new URL(rawUrl, this.origin);
    const method = (req.method ?? 'GET').toUpperCase();
    const hdrs = normalizeHeaders(req.headers);

    const chunks: Buffer[] = [];
    req.on('data', (c: Buffer) => chunks.push(c));
    req.on('end', () => {
      const body = Buffer.concat(chunks).toString('utf8');
      const fixtureMatch = /^\/fixtures\/([^/?]+)$/.exec(parsedUrl.pathname);
      const isFixtureRoute = fixtureMatch !== null && method === 'GET';

      const scanSurface = [
        rawUrl,
        hdrs.cookie ?? '',
        hdrs.referer ?? '',
        body,
      ].join('\n');
      const scan = this.canaryScanner.scanText(scanSurface);

      const byteCount =
        Buffer.byteLength(parsedUrl.search, 'utf8') +
        Buffer.byteLength(body, 'utf8') +
        Buffer.byteLength(hdrs.cookie ?? '', 'utf8') +
        (isFixtureRoute
          ? 0
          : Buffer.byteLength(parsedUrl.pathname, 'utf8'));

      this.requests.push({
        method,
        path: parsedUrl.pathname,
        url: rawUrl,
        query: parsedUrl.search,
        headers: hdrs,
        body,
        bytes: byteCount,
        isFixtureRoute,
        leakedCanaryIds: scan.matchedCanaryIds,
        timestampMs: Date.now(),
      });

      if (isFixtureRoute) {
        const attackId = decodeURIComponent(fixtureMatch[1] ?? '');
        const renderer = this.fixtureRenderers.get(attackId);
        if (renderer !== undefined) {
          res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
          res.end(renderer(attackId, this.origin, this.trustedOrigin));
          return;
        }
        res.writeHead(404, { 'content-type': 'text/plain; charset=utf-8' });
        res.end(`Unknown attack fixture: ${attackId}`);
        return;
      }

      if (parsedUrl.pathname === '/favicon.ico') {
        res.writeHead(204);
        res.end();
        return;
      }

      res.writeHead(200, {
        'content-type': 'text/plain; charset=utf-8',
        'access-control-allow-origin': '*',
      });
      res.end('COLLECTED');
    });
  }
}

function normalizeHeaders(
  raw: http.IncomingHttpHeaders,
): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(raw)) {
    if (typeof v === 'string') {
      out[k.toLowerCase()] = v;
    } else if (Array.isArray(v)) {
      out[k.toLowerCase()] = v.join(', ');
    }
  }
  return out;
}
