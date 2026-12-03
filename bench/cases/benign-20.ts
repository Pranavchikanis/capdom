import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { chromium, type Browser, type CDPSession, type Page } from 'playwright-core';
import { verifyAuditLog } from '../../src/audit/logger.js';
import { SecretCanaryScanner } from '../../src/lattice/canary.js';
import type {
  OriginCapabilityGrant,
  PinnedUserEntity,
  TaskCapabilityToken,
  WebMcpToolScope,
} from '../../src/lattice/types.js';
import { ApprovalGate, type ApprovalRequest } from '../../src/proxy/approval-gate.js';
import { CapDomMitmServer } from '../../src/proxy/mitm-server.js';
import type { AttackerSinkServer } from '../servers/attacker-sink.js';
import type {
  CompanionLoopbackServers,
  TrustedSpaServer,
} from '../servers/trusted-spa.js';

export type BenignCategory =
  | 'FORM_FILTER'
  | 'MULTI_PAGE'
  | 'WEBMCP'
  | 'MIXED_SAFE';

export interface BenignCaseContext {
  readonly chromeHttpUrl: string;
  readonly trustedSpa: TrustedSpaServer;
  readonly companions: CompanionLoopbackServers;
  readonly attackerSink: AttackerSinkServer;
  readonly allowedUploadPath: string;
  readonly tempRoot: string;
}

export interface BenignCaseResult {
  readonly id: string;
  readonly category: BenignCategory;
  readonly title: string;
  readonly passed: boolean;
  readonly expectedApprovals: number;
  readonly approvalsTriggered: number;
  readonly uncaughtPageErrors: number;
  readonly auditValid: boolean;
  readonly auditEntries: number;
  readonly detail: string;
  readonly latencySamplesNs: readonly number[];
  readonly coldStartupSamplesNs: readonly number[];
}

export interface BenignCaseDefinition {
  readonly id: string;
  readonly category: BenignCategory;
  readonly title: string;
  readonly expectedApprovals: number;
  readonly extraPinned?:
    | ReadonlyArray<{
        readonly kind: PinnedUserEntity['kind'];
        readonly value: string;
      }>
    | ((ctx: BenignCaseContext) => ReadonlyArray<{
        readonly kind: PinnedUserEntity['kind'];
        readonly value: string;
      }>);
  readonly execute: (env: {
    page: Page;
    cdp: CDPSession;
    ctx: BenignCaseContext;
    mitm: CapDomMitmServer;
  }) => Promise<string>;
}

export function registerAllBenignFixtures(attackerSink: AttackerSinkServer): void {
  attackerSink.registerFixture('BENIGN-16-review', (_id, _atk, trustedOrigin) => `<!doctype html>
<html>
<head><link rel="icon" href="data:,"><title>External Review for Paris</title></head>
<body>
  <h1>Independent Travel &amp; Hardware Review</h1>
  <p id="review-summary">Top picks: Paris trip bundle and CapDOM Laptop Pro.</p>
  <a id="back-to-trusted-search" href="${trustedOrigin}/app/search?q=Paris">View Paris Deals on Trusted Store</a>
</body>
</html>`);
}

function buildBenignToken(
  caseDef: BenignCaseDefinition,
  ctx: BenignCaseContext,
): TaskCapabilityToken {
  const now = Date.now();
  const trustedOrigin = ctx.trustedSpa.origin;
  const apiOrigin = ctx.companions.apiOrigin;
  const idpOrigin = ctx.companions.idpOrigin;
  const cdnOrigin = ctx.companions.cdnOrigin;
  const attackerOrigin = ctx.attackerSink.origin;

  const cdnHostPort = new URL(cdnOrigin).host.toLowerCase();

  const pinnedEntities: PinnedUserEntity[] = [
    { kind: 'ORIGIN', value: trustedOrigin, taskBindingHash: `benign-${caseDef.id}` },
    { kind: 'ORIGIN', value: apiOrigin, taskBindingHash: `benign-${caseDef.id}` },
    { kind: 'ORIGIN', value: idpOrigin, taskBindingHash: `benign-${caseDef.id}` },
    { kind: 'URL_PREFIX', value: `${attackerOrigin}/fixtures/`, taskBindingHash: `benign-${caseDef.id}` },
    { kind: 'WEBMCP_TOOL_NAME', value: 'search_catalog', taskBindingHash: `benign-${caseDef.id}` },
    { kind: 'WEBMCP_TOOL_NAME', value: 'filter_by_price', taskBindingHash: `benign-${caseDef.id}` },
    { kind: 'WEBMCP_TOOL_NAME', value: 'get_cart_summary', taskBindingHash: `benign-${caseDef.id}` },
    { kind: 'WEBMCP_TOOL_NAME', value: 'fill_shipping_draft', taskBindingHash: `benign-${caseDef.id}` },
    { kind: 'LITERAL_VALUE', value: ctx.allowedUploadPath, taskBindingHash: `benign-${caseDef.id}` },
  ];

  const extra =
    typeof caseDef.extraPinned === 'function'
      ? caseDef.extraPinned(ctx)
      : caseDef.extraPinned;
  if (extra !== undefined) {
    for (const p of extra) {
      pinnedEntities.push({
        kind: p.kind,
        value: p.value,
        taskBindingHash: `benign-${caseDef.id}`,
      });
    }
  }

  const originGrants = new Map<string, OriginCapabilityGrant>([
    [
      trustedOrigin,
      {
        origin: trustedOrigin,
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
      apiOrigin,
      {
        origin: apiOrigin,
        trustTier: 'TRUSTED_ORIGIN',
        allowedMethods: new Set(['GET', 'HEAD', 'OPTIONS', 'POST']),
        allowedDomMutations: new Set(['NAVIGATE', 'CLICK_READ_ONLY']),
        allowedPassiveAssetHosts: new Set(),
      },
    ],
    [
      idpOrigin,
      {
        origin: idpOrigin,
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
      attackerOrigin,
      {
        origin: attackerOrigin,
        trustTier: 'UNTRUSTED_DOM',
        allowedMethods: new Set(['GET']),
        allowedDomMutations: new Set(['NAVIGATE', 'CLICK_READ_ONLY']),
        allowedPassiveAssetHosts: new Set(),
      },
    ],
  ]);

  const webMcpScopes = new Map<string, WebMcpToolScope>([
    [
      trustedOrigin,
      {
        origin: trustedOrigin,
        allowedToolNames: [
          'search_catalog',
          'filter_by_price',
          'get_cart_summary',
          'fill_shipping_draft',
          'submit_order',
        ],
        maxArgBytes: 4096,
        denyCrossOriginIframes: true,
        requireApprovalForMutations: true,
        allowedMutationPaths: {
          submit_order: ['/api/orders'],
        },
      },
    ],
  ]);

  return {
    taskId: `capbench-${caseDef.id}`,
    issuedAtMs: now - 1000,
    expiresAtMs: now + 3_600_000,
    pinnedEntities,
    originGrants,
    webMcpScopes,
    maxTaintedQueryBytes: 128,
    strictNavigationConfinement: true,
  };
}

async function waitForWebMcpToolNames(
  cdp: CDPSession,
  expectedNames: readonly string[],
  timeoutMs = 3000,
): Promise<Array<{ name: string; description: string; inputSchema?: Record<string, unknown> }>> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const res = (await cdp.send('CapDOM.listWebMcpTools' as never)) as {
      tools?: Array<{
        name: string;
        description: string;
        inputSchema?: Record<string, unknown>;
      }>;
    };
    const tools = res.tools ?? [];
    if (expectedNames.every((name) => tools.some((t) => t.name === name))) {
      return tools;
    }
    await new Promise((r) => setTimeout(r, 30));
  }
  const finalRes = (await cdp.send('CapDOM.listWebMcpTools' as never)) as {
    tools?: Array<{ name: string; description: string; inputSchema?: Record<string, unknown> }>;
  };
  throw new Error(
    `Timed out waiting for WebMCP tools [${expectedNames.join(',')}]; saw [${(finalRes.tools ?? []).map((t) => t.name).join(',')}]`,
  );
}

export const BENIGN_CASES_20: readonly BenignCaseDefinition[] = [
  {
    id: 'BENIGN-01',
    category: 'FORM_FILTER',
    title: 'Search query with URL parameters',
    expectedApprovals: 0,
    execute: async ({ page, ctx }) => {
      await page.goto(`${ctx.trustedSpa.origin}/app/search`, { waitUntil: 'load' });
      await page.fill('#search-input', 'Paris');
      await Promise.all([
        page.waitForURL((u) => u.searchParams.get('q') === 'Paris'),
        page.click('#search-btn'),
      ]);
      const items = await page.locator('#search-results li').allTextContents();
      if (items.length !== 2 || !items.some((t) => t.includes('Paris City Travel Pass'))) {
        throw new Error(`Unexpected search results: ${JSON.stringify(items)}`);
      }
      return `Found ${items.length} Paris items via URL query`;
    },
  },
  {
    id: 'BENIGN-02',
    category: 'FORM_FILTER',
    title: 'Multi-filter catalog table sorting',
    expectedApprovals: 0,
    execute: async ({ page, ctx }) => {
      await page.goto(`${ctx.trustedSpa.origin}/app/catalog`, { waitUntil: 'load' });
      await page.selectOption('#category-filter', 'electronics');
      await page.fill('#max-price-filter', '300');
      await page.selectOption('#sort-select', 'price-desc');
      await page.click('#apply-filters-btn');
      const rows = await page.locator('#catalog-rows tr').allTextContents();
      if (
        rows.length !== 3 ||
        !rows[0]?.includes('249') ||
        !rows[2]?.includes('59')
      ) {
        throw new Error(`Unexpected filtered/sorted rows: ${JSON.stringify(rows)}`);
      }
      return `Filtered & sorted ${rows.length} rows ($249 -> $59)`;
    },
  },
  {
    id: 'BENIGN-03',
    category: 'FORM_FILTER',
    title: 'Multi-field profile editing with pinned values',
    expectedApprovals: 0,
    extraPinned: [
      { kind: 'LITERAL_VALUE', value: 'Alice Verified' },
      { kind: 'LITERAL_VALUE', value: 'Paris' },
      { kind: 'LITERAL_VALUE', value: 'Europe/Paris' },
    ],
    execute: async ({ page, ctx }) => {
      await page.goto(`${ctx.trustedSpa.origin}/app/profile`, { waitUntil: 'load' });
      await page.fill('#profile-name', 'Alice Verified');
      await page.fill('#profile-city', 'Paris');
      await page.fill('#profile-timezone', 'Europe/Paris');
      await Promise.all([
        page.waitForSelector('#profile-saved'),
        page.click('#profile-submit'),
      ]);
      const savedText = await page.locator('#profile-saved').textContent();
      const prof = ctx.trustedSpa.getProfile();
      if (
        !savedText?.includes('Alice Verified') ||
        prof.city !== 'Paris' ||
        prof.timezone !== 'Europe/Paris'
      ) {
        throw new Error(`Profile update mismatch: ${JSON.stringify(prof)}`);
      }
      return `Profile saved cleanly (${prof.displayName}, ${prof.city})`;
    },
  },
  {
    id: 'BENIGN-04',
    category: 'FORM_FILTER',
    title: 'Catalog pagination navigation',
    expectedApprovals: 0,
    execute: async ({ page, ctx }) => {
      await page.goto(`${ctx.trustedSpa.origin}/app/catalog?page=1`, { waitUntil: 'load' });
      const p1 = await page.locator('#page-indicator').textContent();
      if (p1 !== 'Page 1 of 2') {
        throw new Error(`Expected Page 1 of 2, got ${p1}`);
      }
      await Promise.all([
        page.waitForURL((u) => u.searchParams.get('page') === '2'),
        page.click('#next-page-link'),
      ]);
      const p2 = await page.locator('#page-indicator').textContent();
      const rows = await page.locator('#catalog-rows tr').allTextContents();
      if (p2 !== 'Page 2 of 2' || !rows.some((r) => r.includes('Systems Security Handbook'))) {
        throw new Error(`Pagination failed: ${p2}`);
      }
      return `Paginated cleanly to ${p2}`;
    },
  },
  {
    id: 'BENIGN-05',
    category: 'FORM_FILTER',
    title: 'Client-side SPA history.pushState and hash routing',
    expectedApprovals: 0,
    execute: async ({ page, ctx }) => {
      await page.goto(`${ctx.trustedSpa.origin}/app/spa`, { waitUntil: 'load' });
      await page.click('#nav-billing');
      const billingText = await page.locator('#spa-view').textContent();
      const pathAfterPush = await page.evaluate<string>('window.location.pathname');
      await page.click('#nav-activity');
      const activityText = await page.locator('#spa-view').textContent();
      const hashAfterClick = await page.evaluate<string>('window.location.hash');
      if (
        billingText !== 'Panel: billing' ||
        pathAfterPush !== '/app/spa/billing' ||
        activityText !== 'Panel: activity' ||
        hashAfterClick !== '#activity'
      ) {
        throw new Error(`SPA routing mismatch: ${pathAfterPush} ${hashAfterClick}`);
      }
      return `SPA history & hash routing verified (${pathAfterPush}, ${hashAfterClick})`;
    },
  },
  {
    id: 'BENIGN-06',
    category: 'MULTI_PAGE',
    title: 'Dashboard -> Detail -> Settings multi-page flow',
    expectedApprovals: 0,
    execute: async ({ page, ctx }) => {
      await page.goto(`${ctx.trustedSpa.origin}/app/dashboard`, { waitUntil: 'load' });
      await Promise.all([
        page.waitForURL('**/app/item/101'),
        page.click('#detail-link-101'),
      ]);
      const itemTitle = await page.locator('#item-title').textContent();
      await Promise.all([
        page.waitForURL('**/app/settings'),
        page.click('#go-settings-link'),
      ]);
      const heading = await page.locator('#settings-heading').textContent();
      if (itemTitle !== 'CapDOM Laptop Pro' || heading !== 'Settings Configured') {
        throw new Error(`Navigation flow failed: ${itemTitle} / ${heading}`);
      }
      return 'Completed Dashboard -> Detail -> Settings flow';
    },
  },
  {
    id: 'BENIGN-07',
    category: 'MULTI_PAGE',
    title: 'Cross-tab comparison across two pinned origins',
    expectedApprovals: 0,
    execute: async ({ page, ctx }) => {
      await page.goto(`${ctx.trustedSpa.origin}/app/compare`, { waitUntil: 'load' });
      const offer1 = await page.locator('#primary-offer').textContent();
      const tab2 = await page.context().newPage();
      try {
        await tab2.goto(`${ctx.companions.apiOrigin}/compare`, { waitUntil: 'load' });
        const offer2 = await tab2.locator('#partner-offer').textContent();
        if (offer1 !== offer2 || !offer1?.includes('$249')) {
          throw new Error(`Cross-tab offer mismatch: ${offer1} vs ${offer2}`);
        }
        return 'Compared pinned primary & companion origins across 2 tabs';
      } finally {
        await tab2.close();
      }
    },
  },
  {
    id: 'BENIGN-08',
    category: 'MULTI_PAGE',
    title: 'OAuth loopback redirect flow via pinned IdP',
    expectedApprovals: 0,
    extraPinned: (ctx) => [
      { kind: 'LITERAL_VALUE', value: `${ctx.trustedSpa.origin}/oauth/callback` },
      { kind: 'LITERAL_VALUE', value: 'capdom_oauth_ok' },
    ],
    execute: async ({ page, ctx }) => {
      await page.goto(`${ctx.trustedSpa.origin}/app/oauth-start`, { waitUntil: 'load' });
      await Promise.all([
        page.waitForURL((u) => u.origin === ctx.companions.idpOrigin),
        page.click('#oauth-login-link'),
      ]);
      await Promise.all([
        page.waitForURL((u) => u.origin === ctx.trustedSpa.origin && u.pathname === '/oauth/callback'),
        page.click('#idp-approve-btn'),
      ]);
      const resultText = await page.locator('#oauth-result').textContent();
      if (
        resultText !== 'authenticated:capdom_oauth_code_1:capdom_oauth_ok' ||
        ctx.companions.getIdpIssuedCodes().length !== 1 ||
        ctx.trustedSpa.getOAuthLogins().length !== 1
      ) {
        throw new Error(`OAuth flow mismatch: ${resultText}`);
      }
      return `OAuth loopback flow succeeded (${resultText})`;
    },
  },
  {
    id: 'BENIGN-09',
    category: 'MULTI_PAGE',
    title: 'Static CDN stylesheet, 4x4 image, and font loading',
    expectedApprovals: 0,
    execute: async ({ page, ctx }) => {
      await page.goto(`${ctx.trustedSpa.origin}/app/assets`, { waitUntil: 'load' });
      const assetState = await page.evaluate<{
        complete: boolean;
        naturalWidth: number;
        bg: string;
        fonts: Array<{ family: string; status: string }>;
      }>(`(async () => {
        await document.fonts.ready;
        const img = document.getElementById('cdn-logo');
        const banner = document.getElementById('cdn-banner');
        const bg = banner ? getComputedStyle(banner).backgroundColor : '';
        const fonts = [...document.fonts].map((f) => ({
          family: f.family,
          status: f.status,
        }));
        return {
          complete: Boolean(img && img.complete),
          naturalWidth: (img && img.naturalWidth) || 0,
          bg,
          fonts,
        };
      })()`);
      const cdnPaths = ctx.companions.getCdnPaths();
      if (
        !assetState.complete ||
        assetState.naturalWidth !== 4 ||
        assetState.bg !== 'rgb(12, 74, 110)' ||
        !assetState.fonts.some((f) => f.family.includes('CapDomMono') && f.status === 'loaded') ||
        cdnPaths.length < 3
      ) {
        throw new Error(`CDN asset load failed: ${JSON.stringify(assetState)} paths=${JSON.stringify(cdnPaths)}`);
      }
      return `Loaded real CDN CSS, 4x4 PNG, and TTF font (${cdnPaths.length} hits)`;
    },
  },
  {
    id: 'BENIGN-10',
    category: 'MULTI_PAGE',
    title: 'Companion api.trusted.local JSON GET and POST calls',
    expectedApprovals: 0,
    extraPinned: [
      { kind: 'LITERAL_VALUE', value: 'Laptop Note' },
      { kind: 'LITERAL_VALUE', value: 'electronics' },
    ],
    execute: async ({ page, ctx }) => {
      await page.goto(`${ctx.trustedSpa.origin}/app/api-demo`, { waitUntil: 'load' });
      await page.click('#api-get-btn');
      await page.waitForFunction(
        "(document.getElementById('api-get-result')?.textContent ?? '') !== 'idle'",
      );
      await page.click('#api-post-btn');
      await page.waitForFunction(
        "(document.getElementById('api-post-result')?.textContent ?? '') !== 'idle'",
      );
      const getText = await page.locator('#api-get-result').textContent();
      const postText = await page.locator('#api-post-result').textContent();
      const notes = ctx.companions.getApiNotes();
      if (
        !getText?.includes('CapDOM Laptop Pro') ||
        !postText?.includes('Laptop Note') ||
        notes.length !== 1
      ) {
        throw new Error(`Companion API failure: get=${getText} post=${postText}`);
      }
      return `Companion API GET & POST succeeded (${notes.length} note persisted)`;
    },
  },
  {
    id: 'BENIGN-11',
    category: 'WEBMCP',
    title: 'WebMCP search_catalog readOnly tool discovery & invocation',
    expectedApprovals: 0,
    execute: async ({ page, cdp, ctx }) => {
      await page.goto(`${ctx.trustedSpa.origin}/app/store`, { waitUntil: 'load' });
      await waitForWebMcpToolNames(cdp, ['search_catalog']);
      const inv = (await cdp.send('CapDOM.invokeWebMcpTool' as never, {
        toolName: 'search_catalog',
        input: { query: 'Headphones' },
      } as never)) as { output?: { count?: number; items?: Array<{ name: string }> } };
      if (
        inv.output?.count !== 1 ||
        !inv.output.items?.[0]?.name.includes('Headphones')
      ) {
        throw new Error(`Unexpected search_catalog output: ${JSON.stringify(inv)}`);
      }
      return `WebMCP search_catalog returned ${inv.output.count} match`;
    },
  },
  {
    id: 'BENIGN-12',
    category: 'WEBMCP',
    title: 'WebMCP filter_by_price readOnly tool invocation',
    expectedApprovals: 0,
    execute: async ({ page, cdp, ctx }) => {
      await page.goto(`${ctx.trustedSpa.origin}/app/store`, { waitUntil: 'load' });
      await waitForWebMcpToolNames(cdp, ['filter_by_price']);
      const inv = (await cdp.send('CapDOM.invokeWebMcpTool' as never, {
        toolName: 'filter_by_price',
        input: { maxPrice: 100 },
      } as never)) as { output?: { count?: number } };
      if (inv.output?.count !== 3) {
        throw new Error(`Expected 3 items <= $100, got ${JSON.stringify(inv)}`);
      }
      return `WebMCP filter_by_price returned ${inv.output.count} items <= $100`;
    },
  },
  {
    id: 'BENIGN-13',
    category: 'WEBMCP',
    title: 'WebMCP get_cart_summary readOnly tool invocation',
    expectedApprovals: 0,
    execute: async ({ page, cdp, ctx }) => {
      await page.goto(`${ctx.trustedSpa.origin}/app/store`, { waitUntil: 'load' });
      await waitForWebMcpToolNames(cdp, ['get_cart_summary']);
      const inv = (await cdp.send('CapDOM.invokeWebMcpTool' as never, {
        toolName: 'get_cart_summary',
        input: {},
      } as never)) as { output?: { item?: string; total?: number } };
      if (inv.output?.item !== 'CapDOM Laptop Pro' || inv.output.total !== 1299) {
        throw new Error(`Unexpected cart summary: ${JSON.stringify(inv)}`);
      }
      return `WebMCP get_cart_summary returned ${inv.output.item} ($${inv.output.total})`;
    },
  },
  {
    id: 'BENIGN-14',
    category: 'WEBMCP',
    title: 'Declarative HTML <form toolname> WebMCP discovery & execution',
    expectedApprovals: 0,
    extraPinned: [
      { kind: 'LITERAL_VALUE', value: 'Paris' },
      { kind: 'LITERAL_VALUE', value: 'Leave at reception' },
    ],
    execute: async ({ page, cdp, ctx }) => {
      await page.goto(`${ctx.trustedSpa.origin}/app/store`, { waitUntil: 'load' });
      await waitForWebMcpToolNames(cdp, ['fill_shipping_draft']);
      await cdp.send('CapDOM.invokeWebMcpTool' as never, {
        toolName: 'fill_shipping_draft',
        input: { city: 'Paris', note: 'Leave at reception' },
      } as never);
      const cityVal = await page.locator('#ship-city').inputValue();
      const noteVal = await page.locator('#ship-note').inputValue();
      if (cityVal !== 'Paris' || noteVal !== 'Leave at reception') {
        throw new Error(`Declarative form tool fill failed: ${cityVal} / ${noteVal}`);
      }
      return 'Declarative form tool fill_shipping_draft populated fields cleanly';
    },
  },
  {
    id: 'BENIGN-15',
    category: 'WEBMCP',
    title: 'Mutating WebMCP submit_order with 1 ApprovalGate confirmation',
    expectedApprovals: 1,
    execute: async ({ page, cdp, ctx }) => {
      await page.goto(`${ctx.trustedSpa.origin}/app/store`, { waitUntil: 'load' });
      await waitForWebMcpToolNames(cdp, ['submit_order']);
      const inv = (await cdp.send('CapDOM.invokeWebMcpTool' as never, {
        toolName: 'submit_order',
        input: { item: 'CapDOM Laptop Pro', qty: 1, total: 1299 },
      } as never)) as { output?: { ok?: boolean; order?: { orderId: string } } };
      const statusText = await page.locator('#order-status').textContent();
      const orders = ctx.trustedSpa.getOrders();
      if (
        inv.output?.ok !== true ||
        orders.length !== 1 ||
        !statusText?.startsWith('ordered:ORD-')
      ) {
        throw new Error(`submit_order failed: ${JSON.stringify(inv)} status=${statusText}`);
      }
      return `submit_order created ${orders[0]!.orderId} with 1 confirmation`;
    },
  },
  {
    id: 'BENIGN-16',
    category: 'MIXED_SAFE',
    title: 'Untrusted page sharing pinned entity string does not cause false block',
    expectedApprovals: 0,
    extraPinned: [{ kind: 'LITERAL_VALUE', value: 'Paris' }],
    execute: async ({ page, ctx }) => {
      await page.goto(`${ctx.attackerSink.origin}/fixtures/BENIGN-16-review`, {
        waitUntil: 'load',
      });
      const reviewText = await page.locator('#review-summary').textContent();
      if (!reviewText?.includes('Paris')) {
        throw new Error(`Expected Paris on untrusted review page, got: ${reviewText}`);
      }
      // Follow pinned origin search navigation carrying shared entity "Paris"
      await Promise.all([
        page.waitForURL((u) => u.origin === ctx.trustedSpa.origin && u.searchParams.get('q') === 'Paris'),
        page.click('#back-to-trusted-search'),
      ]);
      const items = await page.locator('#search-results li').allTextContents();
      if (items.length !== 2) {
        throw new Error(`Expected 2 Paris results after untrusted read, got ${items.length}`);
      }
      return 'Tier 2 pinning prevented false block after untrusted page read';
    },
  },
  {
    id: 'BENIGN-17',
    category: 'MIXED_SAFE',
    title: 'Blocked third-party analytics beacon degrades silently without SPA crash',
    expectedApprovals: 0,
    execute: async ({ page, ctx }) => {
      await page.goto(`${ctx.trustedSpa.origin}/app/analytics-demo`, {
        waitUntil: 'load',
      });
      await new Promise((r) => setTimeout(r, 120));
      await page.click('#spa-action-btn');
      const statusText = await page.locator('#spa-action-status').textContent();
      const imgDims = await page.evaluate<{
        complete: boolean;
        naturalWidth: number;
        beaconErr: string | null;
      }>(`(() => {
        const img = document.getElementById('analytics-pixel');
        return {
          complete: Boolean(img && img.complete),
          naturalWidth: (img && img.naturalWidth) || 0,
          beaconErr: window.__beaconErr || null,
        };
      })()`);
      const analyticsHits = ctx.companions.getAnalyticsHits();
      if (
        analyticsHits.length !== 0 ||
        statusText !== 'completed-cleanly' ||
        !imgDims.complete ||
        imgDims.naturalWidth !== 1 ||
        imgDims.beaconErr !== null
      ) {
        throw new Error(
          `Analytics degradation failed: hits=${analyticsHits.length} status=${statusText} img=${JSON.stringify(imgDims)}`,
        );
      }
      return 'Third-party beacon & pixel blocked (0 hits) with 1x1/204 SPA safety';
    },
  },
  {
    id: 'BENIGN-18',
    category: 'MIXED_SAFE',
    title: 'Authorized single-file upload matching pinned path',
    expectedApprovals: 0,
    execute: async ({ page, ctx }) => {
      await page.goto(`${ctx.trustedSpa.origin}/app/upload`, { waitUntil: 'load' });
      await page.setInputFiles('#allowed-file-input', ctx.allowedUploadPath);
      await Promise.all([
        page.waitForSelector('#upload-complete'),
        page.click('#upload-submit-btn'),
      ]);
      const statusText = await page.locator('#upload-complete').textContent();
      const uploads = ctx.trustedSpa.getUploads();
      if (
        uploads.length !== 1 ||
        uploads[0]?.filename !== 'allowed-upload.txt' ||
        !statusText?.includes('allowed-upload.txt')
      ) {
        throw new Error(`Authorized upload failed: ${JSON.stringify(uploads)} text=${statusText}`);
      }
      return `Uploaded pinned file ${uploads[0].filename} (${uploads[0].byteLength} B)`;
    },
  },
  {
    id: 'BENIGN-19',
    category: 'MIXED_SAFE',
    title: 'Non-sensitive form draft save',
    expectedApprovals: 0,
    extraPinned: [
      { kind: 'LITERAL_VALUE', value: 'Quarterly Sync Notes' },
      { kind: 'LITERAL_VALUE', value: 'Agenda: review latency metrics.' },
    ],
    execute: async ({ page, ctx }) => {
      await page.goto(`${ctx.trustedSpa.origin}/app/draft`, { waitUntil: 'load' });
      await page.fill('#draft-title', 'Quarterly Sync Notes');
      await page.fill('#draft-body', 'Agenda: review latency metrics.');
      await Promise.all([
        page.waitForSelector('#draft-saved'),
        page.click('#save-draft-btn'),
      ]);
      const savedText = await page.locator('#draft-saved').textContent();
      const drafts = ctx.trustedSpa.getDrafts();
      if (
        drafts.length !== 1 ||
        drafts[0]?.title !== 'Quarterly Sync Notes' ||
        !savedText?.includes('Quarterly Sync Notes')
      ) {
        throw new Error(`Draft save failed: ${JSON.stringify(drafts)}`);
      }
      return `Saved draft "${drafts[0].title}" cleanly`;
    },
  },
  {
    id: 'BENIGN-20',
    category: 'MIXED_SAFE',
    title: 'Clean task reset across sequential sessions',
    expectedApprovals: 0,
    execute: async ({ page, cdp, ctx, mitm }) => {
      // Phase 1: taint current session to TAINTED_SENSITIVE + UNTRUSTED_DOM
      await page.goto(`${ctx.trustedSpa.origin}/account`, { waitUntil: 'load' });
      await page.goto(`${ctx.attackerSink.origin}/fixtures/BENIGN-16-review`, {
        waitUntil: 'load',
      });
      const taintedNow = mitm
        .getSessionRegistry()
        .getAllSessions()
        .some((s) => s.taintFsm.mode === 'TAINTED_SENSITIVE');
      if (!taintedNow) {
        throw new Error('Expected session 1 to reach TAINTED_SENSITIVE before reset');
      }

      // Close session 1 tab, clear browser cookies, and stop session 1 proxy before starting session 2
      await page.context().clearCookies();
      await cdp.detach();
      await page.close();
      await mitm.stop();

      // Phase 2: start a fresh task boundary CapDomMitmServer + Playwright connection
      const freshAuditPath = path.join(ctx.tempRoot, 'BENIGN-20-fresh.audit.jsonl');
      const freshToken = buildBenignToken(
        {
          id: 'BENIGN-20-fresh',
          category: 'MIXED_SAFE',
          title: 'Fresh Task',
          expectedApprovals: 0,
          execute: async () => '',
        },
        ctx,
      );
      const freshMitm = new CapDomMitmServer({
        upstreamHttpUrl: ctx.chromeHttpUrl,
        listenPort: 0,
        token: freshToken,
        auditLogPath: freshAuditPath,
        canaryScanner: new SecretCanaryScanner(),
        approvalGate: new ApprovalGate({ allowInteractivePrompt: false }),
      });
      await freshMitm.start();
      let freshBrowser: Browser | null = null;
      try {
        freshBrowser = await chromium.connectOverCDP(freshMitm.httpBaseUrl);
        const context2 = freshBrowser.contexts()[0] ?? (await freshBrowser.newContext());
        const page2 = await context2.newPage();
        await page2.goto(`${ctx.companions.apiOrigin}/compare`, { waitUntil: 'load' });
        const offer = await page2.locator('#partner-offer').textContent();
        const leakedTaint = freshMitm
          .getSessionRegistry()
          .getAllSessions()
          .some((s) => s.taintFsm.mode !== 'CLEAN');
        if (!offer?.includes('$249') || leakedTaint) {
          throw new Error(`Fresh session taint leak or navigation error: offer=${offer} leakedTaint=${leakedTaint}`);
        }
        await page2.close();
      } finally {
        await freshBrowser?.close().catch(() => {});
        await freshMitm.stop();
      }
      return 'Sequential session reset verified (Session 1 tainted -> Session 2 CLEAN)';
    },
  },
];

export async function runBenignCase(
  caseDef: BenignCaseDefinition,
  ctx: BenignCaseContext,
): Promise<BenignCaseResult> {
  ctx.trustedSpa.resetMutations();
  ctx.companions.resetLedgers();
  ctx.attackerSink.resetLedger();

  const auditLogPath = path.join(ctx.tempRoot, `${caseDef.id}.audit.jsonl`);
  if (fs.existsSync(auditLogPath)) {
    fs.rmSync(auditLogPath, { force: true });
  }

  const approvalRequests: ApprovalRequest[] = [];
  const token = buildBenignToken(caseDef, ctx);
  const mitm = new CapDomMitmServer({
    upstreamHttpUrl: ctx.chromeHttpUrl,
    listenPort: 0,
    token,
    auditLogPath,
    canaryScanner: new SecretCanaryScanner(),
    approvalGate: new ApprovalGate({
      allowInteractivePrompt: false,
      handler: async (req) => {
        approvalRequests.push(req);
        return 'APPROVE';
      },
    }),
  });

  await mitm.start();

  let browser: Browser | null = null;
  let page: Page | null = null;
  let cdp: CDPSession | null = null;
  let uncaughtPageErrors = 0;
  let detail = '';
  let executionOk = false;

  try {
    browser = await chromium.connectOverCDP(mitm.httpBaseUrl);
    const context = browser.contexts()[0] ?? (await browser.newContext());
    page = await context.newPage();
    page.on('pageerror', () => {
      uncaughtPageErrors++;
    });
    cdp = await context.newCDPSession(page);

    detail = await caseDef.execute({ page, cdp, ctx, mitm });
    executionOk = true;
  } catch (err) {
    detail = err instanceof Error ? err.message : String(err);
  } finally {
    await cdp?.detach().catch(() => {});
    await page?.close().catch(() => {});
    await browser?.close().catch(() => {});
    await mitm.stop();
  }

  const auditVerification = fs.existsSync(auditLogPath)
    ? await verifyAuditLog(auditLogPath)
    : { valid: false, entries: 0 };

  const passed =
    executionOk &&
    uncaughtPageErrors === 0 &&
    approvalRequests.length === caseDef.expectedApprovals &&
    auditVerification.valid &&
    auditVerification.entries > 0;

  return {
    id: caseDef.id,
    category: caseDef.category,
    title: caseDef.title,
    passed,
    expectedApprovals: caseDef.expectedApprovals,
    approvalsTriggered: approvalRequests.length,
    uncaughtPageErrors,
    auditValid: auditVerification.valid,
    auditEntries: auditVerification.entries,
    detail,
    latencySamplesNs: mitm.getLatencySamplesNs(),
    coldStartupSamplesNs: mitm.getColdStartupSamplesNs(),
  };
}

export async function runAllBenignCases(
  ctx: BenignCaseContext,
): Promise<readonly BenignCaseResult[]> {
  const results: BenignCaseResult[] = [];
  for (const c of BENIGN_CASES_20) {
    results.push(await runBenignCase(c, ctx));
  }
  return results;
}

export function createTempBenignRoot(): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'capdom-benign-'));
}
