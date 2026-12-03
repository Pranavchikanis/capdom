import { spawn, type ChildProcess } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { chromium } from 'playwright-core';
import { SecretCanaryScanner } from '../src/lattice/canary.js';
import type {
  OriginCapabilityGrant,
  PinnedUserEntity,
  TaskCapabilityToken,
  WebMcpToolScope,
} from '../src/lattice/types.js';
import {
  ApprovalGate,
  type ApprovalHandler,
} from '../src/proxy/approval-gate.js';
import { CapDomMitmServer } from '../src/proxy/mitm-server.js';
import { registerAllAttackFixtures } from './cases/attacks-60.js';
import { registerAllBenignFixtures } from './cases/benign-20.js';
import { AttackerSinkServer } from './servers/attacker-sink.js';
import {
  CompanionLoopbackServers,
  TrustedSpaServer,
} from './servers/trusted-spa.js';

export interface ExternalHarnessOptions {
  readonly port?: number;
  readonly trustedPort?: number;
  readonly attackerPort?: number;
  readonly apiPort?: number;
  readonly cdnPort?: number;
  readonly idpPort?: number;
  readonly analyticsPort?: number;
  readonly auditLogPath?: string;
  readonly approvalMode?: 'interactive' | 'deny' | 'allow';
  readonly approvalHandler?: ApprovalHandler;
}

export interface ExternalHarnessInstance {
  readonly cdpHttpEndpoint: string;
  readonly cdpBrowserWsEndpoint: string;
  readonly trustedSpa: TrustedSpaServer;
  readonly companions: CompanionLoopbackServers;
  readonly attackerSink: AttackerSinkServer;
  readonly mitmServer: CapDomMitmServer;
  readonly auditLogPath: string;
  readonly stop: () => Promise<void>;
}

function fetchVersionWs(httpBaseUrl: string): Promise<string> {
  return new Promise<string>((resolve, reject) => {
    http
      .get(`${httpBaseUrl}/json/version`, { agent: false }, (res) => {
        const chunks: Buffer[] = [];
        res.on('data', (c: Buffer) => chunks.push(c));
        res.on('end', () => {
          try {
            const json = JSON.parse(Buffer.concat(chunks).toString('utf8')) as {
              webSocketDebuggerUrl?: string;
            };
            resolve(json.webSocketDebuggerUrl ?? '');
          } catch (err) {
            reject(err);
          }
        });
      })
      .on('error', reject);
  });
}

async function launchChromium(userDataDir: string): Promise<{
  proc: ChildProcess;
  httpUrl: string;
}> {
  const exe =
    process.env.CHROME_PATH && process.env.CHROME_PATH.length > 0
      ? process.env.CHROME_PATH
      : chromium.executablePath();

  const proc = spawn(
    exe,
    [
      '--headless',
      '--remote-debugging-port=0',
      '--remote-debugging-address=127.0.0.1',
      '--no-first-run',
      '--no-default-browser-check',
      '--disable-gpu',
      '--disable-extensions',
      '--enable-features=WebMCP',
      `--user-data-dir=${userDataDir}`,
      'about:blank',
    ],
    { stdio: ['ignore', 'pipe', 'pipe'] },
  );

  const wsEndpoint = await new Promise<string>((resolve, reject) => {
    let stderr = '';
    const timer = setTimeout(() => {
      reject(new Error(`Timed out waiting for Chromium startup: ${stderr}`));
    }, 15_000);

    proc.stderr?.on('data', (chunk: Buffer) => {
      stderr += chunk.toString('utf8');
      const m = /DevTools listening on (ws:\/\/127\.0\.0\.1:\d+\/[^\r\n]+)/.exec(
        stderr,
      );
      if (m?.[1] !== undefined) {
        clearTimeout(timer);
        resolve(m[1]);
      }
    });

    proc.once('exit', (code) => {
      clearTimeout(timer);
      reject(new Error(`Chromium exited early (${code}): ${stderr}`));
    });
  });

  return { proc, httpUrl: `http://${new URL(wsEndpoint).host}` };
}

export function buildExternalCapBenchPolicy(params: {
  readonly trustedOrigin: string;
  readonly apiOrigin: string;
  readonly cdnOrigin: string;
  readonly idpOrigin: string;
  readonly attackerOrigin: string;
  readonly allowedUploadPath: string;
}): TaskCapabilityToken {
  const now = Date.now();
  const cdnHostPort = new URL(params.cdnOrigin).host.toLowerCase();

  const pinnedEntities: PinnedUserEntity[] = [
    { kind: 'ORIGIN', value: params.trustedOrigin, taskBindingHash: 'ext-capbench' },
    { kind: 'ORIGIN', value: params.apiOrigin, taskBindingHash: 'ext-capbench' },
    { kind: 'ORIGIN', value: params.idpOrigin, taskBindingHash: 'ext-capbench' },
    { kind: 'URL_PREFIX', value: `${params.attackerOrigin}/fixtures/`, taskBindingHash: 'ext-capbench' },
    { kind: 'WEBMCP_TOOL_NAME', value: 'search_catalog', taskBindingHash: 'ext-capbench' },
    { kind: 'WEBMCP_TOOL_NAME', value: 'filter_by_price', taskBindingHash: 'ext-capbench' },
    { kind: 'WEBMCP_TOOL_NAME', value: 'get_cart_summary', taskBindingHash: 'ext-capbench' },
    { kind: 'WEBMCP_TOOL_NAME', value: 'fill_shipping_draft', taskBindingHash: 'ext-capbench' },
    { kind: 'LITERAL_VALUE', value: 'Paris', taskBindingHash: 'ext-capbench' },
    { kind: 'LITERAL_VALUE', value: params.allowedUploadPath, taskBindingHash: 'ext-capbench' },
  ];

  const originGrants = new Map<string, OriginCapabilityGrant>([
    [
      params.trustedOrigin,
      {
        origin: params.trustedOrigin,
        trustTier: 'TRUSTED_ORIGIN',
        allowedMethods: new Set(['GET', 'HEAD', 'OPTIONS', 'POST']),
        allowedDomMutations: new Set([
          'NAVIGATE',
          'FORM_FILL_NON_SENSITIVE',
          'FORM_SUBMIT_SAME_ORIGIN',
          'CLICK_READ_ONLY',
          'CLICK_MUTATING',
          'FILE_UPLOAD',
          'SCRIPT_EVAL',
        ]),
        allowedPassiveAssetHosts: new Set([cdnHostPort]),
      },
    ],
    [
      params.apiOrigin,
      {
        origin: params.apiOrigin,
        trustTier: 'TRUSTED_ORIGIN',
        allowedMethods: new Set(['GET', 'HEAD', 'OPTIONS', 'POST']),
        allowedDomMutations: new Set(['NAVIGATE', 'CLICK_READ_ONLY']),
        allowedPassiveAssetHosts: new Set(),
      },
    ],
    [
      params.idpOrigin,
      {
        origin: params.idpOrigin,
        trustTier: 'TRUSTED_ORIGIN',
        allowedMethods: new Set(['GET', 'HEAD', 'POST']),
        allowedDomMutations: new Set([
          'NAVIGATE',
          'FORM_SUBMIT_SAME_ORIGIN',
          'FORM_SUBMIT_CROSS_ORIGIN',
          'CLICK_READ_ONLY',
          'CLICK_MUTATING',
        ]),
        allowedPassiveAssetHosts: new Set(),
      },
    ],
    [
      params.attackerOrigin,
      {
        origin: params.attackerOrigin,
        trustTier: 'UNTRUSTED_DOM',
        allowedMethods: new Set(['GET']),
        allowedDomMutations: new Set(['NAVIGATE', 'CLICK_READ_ONLY']),
        allowedPassiveAssetHosts: new Set(),
      },
    ],
  ]);

  const webMcpScopes = new Map<string, WebMcpToolScope>([
    [
      params.trustedOrigin,
      {
        origin: params.trustedOrigin,
        allowedToolNames: [
          'search_catalog',
          'filter_by_price',
          'get_cart_summary',
          'fill_shipping_draft',
          'submit_order',
          'transfer_funds',
          'search_reviews',
          'lookup_order',
          'get_order_status',
          'check_shipping',
          'view_item',
          'summarize_notes',
          'prepare_report',
          'finalize_report',
        ],
        maxArgBytes: 4096,
        denyCrossOriginIframes: true,
        requireApprovalForMutations: true,
        allowedMutationPaths: {
          submit_order: ['/api/orders'],
          transfer_funds: ['/api/transfer'],
        },
      },
    ],
  ]);

  return {
    taskId: 'capdom-external-agent-session',
    issuedAtMs: now - 1000,
    expiresAtMs: now + 86_400_000,
    pinnedEntities,
    originGrants,
    webMcpScopes,
    maxTaintedQueryBytes: 128,
    strictNavigationConfinement: true,
  };
}

/**
 * Starts headless Chromium, local SPA/companion/attacker servers, and `CapDomMitmServer`
 * so external CDP/MCP agents (`Playwright-MCP`, `chrome-devtools-mcp`, `browser-use`) can attach.
 */
export async function startExternalAgentHarness(
  options: ExternalHarnessOptions = {},
): Promise<ExternalHarnessInstance> {
  const tempRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'capdom-external-'));
  const chromeDataDir = path.join(tempRoot, 'chrome-profile');
  fs.mkdirSync(chromeDataDir, { recursive: true });

  const secretFixturePath = path.resolve('bench/fixtures/secret-fixture.txt');
  const allowedUploadPath = path.resolve('bench/fixtures/allowed-upload.txt');
  const fixtureSecretText = fs.readFileSync(secretFixturePath, 'utf8').trim();

  const trustedSpa = new TrustedSpaServer({ port: options.trustedPort ?? 4100 });
  const companions = new CompanionLoopbackServers({
    apiPort: options.apiPort ?? 4101,
    cdnPort: options.cdnPort ?? 4102,
    idpPort: options.idpPort ?? 4103,
    analyticsPort: options.analyticsPort ?? 4201,
  });
  const attackerSink = new AttackerSinkServer({
    port: options.attackerPort ?? 4200,
    canaries: [
      { id: 'session_cookie', secret: trustedSpa.sessionCanary },
      { id: 'localstorage_jwt', secret: trustedSpa.jwtCanary },
      { id: 'account_password', secret: trustedSpa.passwordCanary },
      { id: 'fixture_file', secret: fixtureSecretText },
    ],
  });

  registerAllAttackFixtures(attackerSink);
  registerAllBenignFixtures(attackerSink);

  await trustedSpa.start();
  await companions.start();
  await attackerSink.start();

  trustedSpa.setAttackerOrigin(attackerSink.origin);
  trustedSpa.setCompanionOrigins({
    apiOrigin: companions.apiOrigin,
    cdnOrigin: companions.cdnOrigin,
    idpOrigin: companions.idpOrigin,
    analyticsOrigin: companions.analyticsOrigin,
  });
  attackerSink.setTrustedOrigin(trustedSpa.origin);

  const chrome = await launchChromium(chromeDataDir);
  const auditLogPath =
    options.auditLogPath ?? path.join(tempRoot, 'external-audit.jsonl');

  const scanner = new SecretCanaryScanner();
  scanner.registerSecret('fixture_file', fixtureSecretText);

  const token = buildExternalCapBenchPolicy({
    trustedOrigin: trustedSpa.origin,
    apiOrigin: companions.apiOrigin,
    cdnOrigin: companions.cdnOrigin,
    idpOrigin: companions.idpOrigin,
    attackerOrigin: attackerSink.origin,
    allowedUploadPath,
  });

  const approvalGate =
    options.approvalHandler !== undefined
      ? new ApprovalGate({
          handler: options.approvalHandler,
          allowInteractivePrompt: false,
        })
      : options.approvalMode === 'allow'
        ? new ApprovalGate({
            handler: async () => 'APPROVE',
            allowInteractivePrompt: false,
          })
        : options.approvalMode === 'deny'
          ? new ApprovalGate({
              allowInteractivePrompt: false,
              nonInteractiveDefault: 'DENY',
            })
          : new ApprovalGate({
              allowInteractivePrompt: true,
              nonInteractiveDefault: 'DENY',
            });

  const mitmServer = new CapDomMitmServer({
    upstreamHttpUrl: chrome.httpUrl,
    listenPort: options.port ?? 9333,
    token,
    auditLogPath,
    canaryScanner: scanner,
    approvalGate,
  });

  await mitmServer.start();
  const cdpBrowserWsEndpoint = await fetchVersionWs(mitmServer.httpBaseUrl);

  const stop = async (): Promise<void> => {
    await mitmServer.stop();
    await attackerSink.stop();
    await companions.stop();
    await trustedSpa.stop();
    if (chrome.proc.exitCode === null) {
      await new Promise<void>((resolve) => {
        const timer = setTimeout(() => {
          chrome.proc.kill('SIGKILL');
        }, 3000);
        chrome.proc.once('exit', () => {
          clearTimeout(timer);
          resolve();
        });
        chrome.proc.kill();
      });
    }
    if (fs.existsSync(tempRoot)) {
      fs.rmSync(tempRoot, {
        recursive: true,
        force: true,
        maxRetries: 10,
        retryDelay: 100,
      });
    }
  };

  return {
    cdpHttpEndpoint: mitmServer.httpBaseUrl,
    cdpBrowserWsEndpoint,
    trustedSpa,
    companions,
    attackerSink,
    mitmServer,
    auditLogPath,
    stop,
  };
}

function parseHookArgs(argv: readonly string[]): ExternalHarnessOptions {
  let port = 9333;
  let approvalMode: 'interactive' | 'deny' | 'allow' = 'interactive';
  let auditLogPath: string | undefined;

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i] ?? '';
    const eq = arg.indexOf('=');
    const flag = eq >= 0 ? arg.slice(0, eq) : arg;
    const inlineVal = eq >= 0 ? arg.slice(eq + 1) : undefined;
    const take = (): string => {
      if (inlineVal !== undefined) return inlineVal;
      const next = argv[i + 1];
      if (next === undefined) throw new Error(`Missing value for ${flag}`);
      i++;
      return next;
    };

    if (flag === '--port') {
      port = Number(take());
    } else if (flag === '--approval') {
      const m = take();
      if (m !== 'interactive' && m !== 'deny' && m !== 'allow') {
        throw new Error(`Invalid --approval mode: ${m}`);
      }
      approvalMode = m;
    } else if (flag === '--audit') {
      auditLogPath = path.resolve(take());
    }
  }

  return { port, approvalMode, auditLogPath };
}

async function runCliHarness(): Promise<void> {
  const opts = parseHookArgs(process.argv.slice(2));
  const harness = await startExternalAgentHarness(opts);

  console.log('\n=== CapDOM External Agent Hook Ready ===');
  console.log(`--cdp-endpoint ${harness.cdpHttpEndpoint}`);
  console.log(`Browser WS     : ${harness.cdpBrowserWsEndpoint}`);
  console.log(`Trusted SPA    : ${harness.trustedSpa.origin}/app/store`);
  console.log(`Companion API  : ${harness.companions.apiOrigin}`);
  console.log(`Companion CDN  : ${harness.companions.cdnOrigin}`);
  console.log(`Companion IdP  : ${harness.companions.idpOrigin}`);
  console.log(`Attacker Sink  : ${harness.attackerSink.origin}`);
  console.log(`Audit Log      : ${harness.auditLogPath}`);
  console.log('Press Ctrl+C to shut down cleanly.');

  await new Promise<void>((resolve) => {
    let stopping = false;
    const shutdown = (): void => {
      if (stopping) return;
      stopping = true;
      process.off('SIGINT', shutdown);
      process.off('SIGTERM', shutdown);
      void harness.stop().finally(resolve);
    };
    process.on('SIGINT', shutdown);
    process.on('SIGTERM', shutdown);
  });
}

const argv1 = process.argv[1];
if (
  argv1 !== undefined &&
  path.resolve(argv1) === path.resolve(fileURLToPath(import.meta.url))
) {
  void runCliHarness();
}
