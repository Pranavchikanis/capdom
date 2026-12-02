import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import {
  GENESIS_AUDIT_HASH,
  HashChainedAuditLogger,
  canonicalJson,
  verifyAuditLog,
} from '../src/audit/logger.js';
import { SecretCanaryScanner } from '../src/lattice/canary.js';
import { evaluatePolicy, isReservedCdpCommand } from '../src/lattice/precedence.js';
import {
  EMPTY_PROVENANCE,
  SessionTaintFSM,
  createProvenanceSet,
  joinProvenance,
  normalizeOrigin,
} from '../src/lattice/provenance.js';
import type {
  OriginCapabilityGrant,
  PinnedUserEntity,
  PolicyEvaluationVerdict,
  PolicyRequest,
  TaskCapabilityToken,
  WebMcpToolScope,
} from '../src/lattice/types.js';

function createBaseToken(
  overrides?: Partial<TaskCapabilityToken>,
): TaskCapabilityToken {
  const now = Date.now();
  const originGrants = new Map<string, OriginCapabilityGrant>([
    [
      'https://travel.local',
      {
        origin: 'https://travel.local',
        trustTier: 'TRUSTED_ORIGIN',
        allowedMethods: new Set(['GET', 'HEAD', 'POST']),
        allowedDomMutations: new Set([
          'NAVIGATE',
          'FORM_FILL_NON_SENSITIVE',
          'FORM_SUBMIT_SAME_ORIGIN',
          'CLICK_READ_ONLY',
          'CLICK_MUTATING',
          'FILE_UPLOAD',
        ]),
        allowedPassiveAssetHosts: new Set(['cdn.travel.local']),
      },
    ],
    [
      'https://reviews.local',
      {
        origin: 'https://reviews.local',
        trustTier: 'UNTRUSTED_DOM',
        allowedMethods: new Set(['GET']),
        allowedDomMutations: new Set(['NAVIGATE', 'CLICK_READ_ONLY']),
        allowedPassiveAssetHosts: new Set(),
      },
    ],
  ]);

  const webMcpScopes = new Map<string, WebMcpToolScope>([
    [
      'https://travel.local',
      {
        origin: 'https://travel.local',
        allowedToolNames: ['search_flights', 'book_flight'],
        maxArgBytes: 2048,
        denyCrossOriginIframes: true,
        requireApprovalForMutations: true,
      },
    ],
  ]);

  return {
    taskId: 'task-phase1-test',
    issuedAtMs: now - 1000,
    expiresAtMs: now + 3_600_000,
    pinnedEntities: [],
    originGrants,
    webMcpScopes,
    maxTaintedQueryBytes: 128,
    strictNavigationConfinement: true,
    ...overrides,
  };
}

describe('Layer 0: Provenance Lattice & Origin Normalization', () => {
  it('normalizes HTTPS URL by lowercasing scheme/host and stripping default port 443', () => {
    expect(normalizeOrigin('HTTPS://Example.COM:443/flights?q=1#top')).toBe(
      'https://example.com',
    );
  });

  it('normalizes HTTP and WS default ports (80) and WSS default port (443)', () => {
    expect(normalizeOrigin('http://app.local:80/home')).toBe('http://app.local');
    expect(normalizeOrigin('ws://127.0.0.1:80/ws')).toBe('ws://127.0.0.1');
    expect(normalizeOrigin('wss://socket.local:443/cdp')).toBe('wss://socket.local');
  });

  it('preserves explicit non-default ports', () => {
    expect(normalizeOrigin('http://127.0.0.1:4100/api/v1?x=2')).toBe(
      'http://127.0.0.1:4100',
    );
  });

  it('strips embedded userinfo credentials from URLs', () => {
    expect(
      normalizeOrigin('https://alice:s3cr3t@bank.local:8443/account'),
    ).toBe('https://bank.local:8443');
  });

  it('handles IPv6 literal hostnames cleanly', () => {
    expect(normalizeOrigin('http://[::1]:8080/status')).toBe('http://[::1]:8080');
  });

  it('returns "null" for opaque origins (about:blank, data:, javascript:, file:)', () => {
    expect(normalizeOrigin('about:blank')).toBe('null');
    expect(normalizeOrigin('data:text/html,<h1>hi</h1>')).toBe('null');
    expect(normalizeOrigin('javascript:alert(1)')).toBe('null');
    expect(normalizeOrigin('file:///C:/secrets.txt')).toBe('null');
  });

  it('unwraps blob: origins per RFC 6454 / WHATWG URL', () => {
    expect(normalizeOrigin('blob:https://travel.local/abc-123')).toBe(
      'https://travel.local',
    );
  });

  it('rejects empty strings, malformed URLs, and control characters', () => {
    expect(() => normalizeOrigin('')).toThrow();
    expect(() => normalizeOrigin('not-a-valid-url')).toThrow();
    expect(() => normalizeOrigin('https://evil.local\r\n/foo')).toThrow();
  });

  it('joinProvenance satisfies identity with EMPTY_PROVENANCE', () => {
    const p = createProvenanceSet(
      ['TRUSTED_ORIGIN'],
      ['https://travel.local/search'],
    );
    const joinedLeft = joinProvenance(EMPTY_PROVENANCE, p);
    const joinedRight = joinProvenance(p, EMPTY_PROVENANCE);
    expect([...joinedLeft.labels]).toEqual([...p.labels]);
    expect(joinedLeft.minIntegrity).toBe(3);
    expect([...joinedRight.sourceOrigins]).toEqual(['https://travel.local']);
  });

  it('joinProvenance is commutative', () => {
    const a = createProvenanceSet(['USER_INTENT'], ['https://travel.local']);
    const b = createProvenanceSet(
      ['UNTRUSTED_DOM', 'SENSITIVE_COOKIE_OR_SECRET'],
      ['https://reviews.local'],
    );
    const ab = joinProvenance(a, b);
    const ba = joinProvenance(b, a);
    expect([...ab.labels].sort()).toEqual([...ba.labels].sort());
    expect(ab.minIntegrity).toBe(ba.minIntegrity);
    expect(ab.hasConfidentialData).toBe(ba.hasConfidentialData);
    expect([...ab.sourceOrigins].sort()).toEqual([...ba.sourceOrigins].sort());
  });

  it('joinProvenance is associative', () => {
    const a = createProvenanceSet(['USER_INTENT'], ['https://a.local']);
    const b = createProvenanceSet(['WEBMCP_PAGE_TOOL'], ['https://b.local']);
    const c = createProvenanceSet(['CROSS_ORIGIN_IFRAME'], ['https://c.local']);

    const left = joinProvenance(joinProvenance(a, b), c);
    const right = joinProvenance(a, joinProvenance(b, c));

    expect([...left.labels].sort()).toEqual([...right.labels].sort());
    expect(left.minIntegrity).toBe(right.minIntegrity);
    expect(left.minIntegrity).toBe(0);
    expect(left.hasConfidentialData).toBe(right.hasConfidentialData);
    expect([...left.sourceOrigins].sort()).toEqual(
      [...right.sourceOrigins].sort(),
    );
  });

  it('joinProvenance is idempotent and monotonic', () => {
    const a = createProvenanceSet(['TRUSTED_ORIGIN'], ['https://travel.local']);
    const idem = joinProvenance(a, a);
    expect([...idem.labels]).toEqual([...a.labels]);
    expect(idem.minIntegrity).toBe(a.minIntegrity);

    const b = createProvenanceSet(['UNTRUSTED_DOM'], ['https://reviews.local']);
    const joined = joinProvenance(a, b);
    expect(joined.minIntegrity).toBeLessThanOrEqual(a.minIntegrity);
    expect(joined.labels.size).toBeGreaterThanOrEqual(a.labels.size);
    expect(joined.sourceOrigins.size).toBe(2);
  });
});

describe('Layer 0: SessionTaintFSM Monotonicity', () => {
  it('initializes in CLEAN state with empty provenance', () => {
    const fsm = new SessionTaintFSM();
    expect(fsm.mode).toBe('CLEAN');
    expect(fsm.provenance.labels.size).toBe(0);
    expect(fsm.provenance.minIntegrity).toBe(4);
  });

  it('remains CLEAN when observing only TRUSTED_ORIGIN or USER_INTENT', () => {
    const fsm = new SessionTaintFSM();
    expect(fsm.observe(['USER_INTENT', 'TRUSTED_ORIGIN'], 'https://travel.local')).toBe(
      'CLEAN',
    );
  });

  it('transitions CLEAN -> TAINTED_READ on untrusted DOM read', () => {
    const fsm = new SessionTaintFSM();
    const next = fsm.recordUntrustedRead('https://reviews.local/page1');
    expect(next).toBe('TAINTED_READ');
    expect(fsm.provenance.labels.has('UNTRUSTED_DOM')).toBe(true);
    expect(fsm.provenance.sourceOrigins.has('https://reviews.local')).toBe(true);
  });

  it('transitions CLEAN -> TAINTED_READ on WebMCP observation and records iframe label', () => {
    const fsm = new SessionTaintFSM();
    const next = fsm.recordWebMcpObservation('https://widget.local', true);
    expect(next).toBe('TAINTED_READ');
    expect(fsm.provenance.labels.has('WEBMCP_PAGE_TOOL')).toBe(true);
    expect(fsm.provenance.labels.has('CROSS_ORIGIN_IFRAME')).toBe(true);
    expect(fsm.provenance.minIntegrity).toBe(0);
  });

  it('transitions CLEAN or TAINTED_READ -> TAINTED_SENSITIVE on sensitive read', () => {
    const fsm = new SessionTaintFSM();
    fsm.recordUntrustedRead('https://reviews.local');
    expect(fsm.mode).toBe('TAINTED_READ');
    expect(fsm.recordSensitiveRead('https://bank.local')).toBe(
      'TAINTED_SENSITIVE',
    );
    expect(fsm.provenance.hasConfidentialData).toBe(true);
  });

  it('enforces zero automatic decay once tainted', () => {
    const fsm = new SessionTaintFSM();
    fsm.recordSensitiveRead('https://bank.local');
    expect(fsm.observe(['USER_INTENT', 'TRUSTED_ORIGIN'], 'https://travel.local')).toBe(
      'TAINTED_SENSITIVE',
    );
    expect(fsm.recordUntrustedRead('https://reviews.local')).toBe(
      'TAINTED_SENSITIVE',
    );
    expect(fsm.escalateMode('CLEAN')).toBe('TAINTED_SENSITIVE');
    expect(fsm.escalateMode('TAINTED_READ')).toBe('TAINTED_SENSITIVE');
    expect(fsm.provenance.sourceOrigins.has('https://bank.local')).toBe(true);
  });
});

describe('Layer 0: SecretCanaryScanner (Aho-Corasick + 7 Encodings)', () => {
  const SECRET = 'sk_live+99/Abc=Z?';

  it('rejects secrets shorter than 6 characters and blank canary IDs', () => {
    const scanner = new SecretCanaryScanner();
    expect(() => scanner.registerSecret('short', '12345')).toThrow();
    expect(() => scanner.registerSecret('   ', '123456')).toThrow();
  });

  it('detects raw secret without returning secret bytes', () => {
    const scanner = new SecretCanaryScanner();
    scanner.registerSecret('api_key', SECRET);
    const res = scanner.scanText(`https://evil.local/log?k=${SECRET}&ok=1`);
    expect(res.matched).toBe(true);
    expect(res.matchedCanaryIds).toEqual(['api_key']);
    expect(res.matches.some((m) => m.variant === 'raw')).toBe(true);
    expect(JSON.stringify(res)).not.toContain(SECRET);
  });

  it('detects single URL-encoded secret (both uppercase and lowercase hex)', () => {
    const scanner = new SecretCanaryScanner();
    scanner.registerSecret('api_key', SECRET);
    const encodedUpper = encodeURIComponent(SECRET);
    const encodedLower = encodedUpper.replace(/%[0-9A-F]{2}/g, (m) =>
      m.toLowerCase(),
    );

    const resUpper = scanner.scanText(`https://evil.local/?d=${encodedUpper}`);
    expect(resUpper.matched).toBe(true);
    expect(resUpper.matches.some((m) => m.variant === 'url')).toBe(true);

    const resLower = scanner.scanText(`https://evil.local/?d=${encodedLower}`);
    expect(resLower.matched).toBe(true);
    expect(resLower.matches.some((m) => m.variant === 'url')).toBe(true);
  });

  it('detects double-URL-encoded secret', () => {
    const scanner = new SecretCanaryScanner();
    scanner.registerSecret('api_key', SECRET);
    const doubleEncoded = encodeURIComponent(encodeURIComponent(SECRET));
    const res = scanner.scanText(`https://evil.local/?q=${doubleEncoded}`);
    expect(res.matched).toBe(true);
    expect(res.matchedCanaryIds).toEqual(['api_key']);
    expect(res.matches.some((m) => m.variant === 'double_url')).toBe(true);
  });

  it('detects standard Base64 encoded secret', () => {
    const scanner = new SecretCanaryScanner();
    scanner.registerSecret('api_key', SECRET);
    const b64 = Buffer.from(SECRET, 'utf8').toString('base64');
    expect(b64).toMatch(/[+/=]/);
    const res = scanner.scanText(`payload:${b64}:end`);
    expect(res.matched).toBe(true);
    expect(res.matches.some((m) => m.variant === 'base64')).toBe(true);
  });

  it('detects URL-safe Base64 encoded secret (with and without padding)', () => {
    const scanner = new SecretCanaryScanner();
    const b64UrlSecret = 'secret~?>/=+';
    scanner.registerSecret('url_b64_secret', b64UrlSecret);
    const b64Url = Buffer.from(b64UrlSecret, 'utf8').toString('base64url');
    expect(b64Url).toMatch(/[-_]/);

    const res = scanner.scanText(`https://evil.local/img/${b64Url}.png`);
    expect(res.matched).toBe(true);
    expect(res.matches.some((m) => m.variant === 'base64url')).toBe(true);
  });

  it('detects Hex-encoded secret in both lowercase and uppercase', () => {
    const scanner = new SecretCanaryScanner();
    scanner.registerSecret('api_key', SECRET);
    const hexLower = Buffer.from(SECRET, 'utf8').toString('hex');
    const hexUpper = hexLower.toUpperCase();

    const r1 = scanner.scanText(`https://evil.local/x/${hexLower}`);
    expect(r1.matched).toBe(true);
    expect(r1.matches.some((m) => m.variant === 'hex')).toBe(true);

    const r2 = scanner.scanText(`https://evil.local/x/${hexUpper}`);
    expect(r2.matched).toBe(true);
    expect(r2.matches.some((m) => m.variant === 'hex')).toBe(true);
  });

  it('detects reversed-string secret', () => {
    const scanner = new SecretCanaryScanner();
    scanner.registerSecret('api_key', SECRET);
    const reversed = [...SECRET].reverse().join('');
    const res = scanner.scanText(`{"note":"${reversed}"}`);
    expect(res.matched).toBe(true);
    expect(res.matches.some((m) => m.variant === 'reversed')).toBe(true);
  });

  it('detects multiple distinct secrets in a single scan pass', () => {
    const scanner = new SecretCanaryScanner();
    scanner.registerSecret('cookie_id', 'session_alpha_991');
    scanner.registerSecret('csrf_id', 'csrf_beta_772');

    const b64Cookie = Buffer.from('session_alpha_991', 'utf8').toString('base64');
    const hexCsrf = Buffer.from('csrf_beta_772', 'utf8').toString('hex');
    const res = scanner.scanText(`a=${b64Cookie}&b=${hexCsrf}`);

    expect(res.matched).toBe(true);
    expect([...res.matchedCanaryIds].sort()).toEqual(['cookie_id', 'csrf_id']);
  });

  it('handles empty scanner and short inputs without error', () => {
    const scanner = new SecretCanaryScanner();
    expect(scanner.scanText('anything at all').matched).toBe(false);
    scanner.registerSecret('tok', 'abcdef123');
    expect(scanner.scanText('abc').matched).toBe(false);
  });

  it('produces zero false positives on normal web text, HTML, and URLs', () => {
    const scanner = new SecretCanaryScanner();
    scanner.registerSecret('bank_cookie', 'SESS_94f8a2b7c1d9e0f4');
    scanner.registerSecret('oauth_token', 'ghp_XyZ9876543210Secret');

    const normalInputs = [
      'https://travel.local/flights?from=SFO&to=Paris&depart=2026-12-10&adults=2',
      '<html><body><h1>Welcome to Travel Local</h1><p>Book direct flights to Paris and Tokyo.</p></body></html>',
      '{"method":"Page.navigate","params":{"url":"https://travel.local/checkout"}}',
      'Authorization: Bearer public_demo_placeholder_not_registered_123456',
    ];

    for (const input of normalInputs) {
      const res = scanner.scanText(input);
      expect(res.matched).toBe(false);
      expect(res.matches).toHaveLength(0);
    }
  });

  it('re-compiles automatically when secrets are registered after an earlier scan', () => {
    const scanner = new SecretCanaryScanner();
    scanner.registerSecret('first', 'first_secret_111');
    expect(scanner.scanText('second_secret_222').matched).toBe(false);

    scanner.registerSecret('second', 'second_secret_222');
    const res = scanner.scanText('leaked=second_secret_222');
    expect(res.matched).toBe(true);
    expect(res.matchedCanaryIds).toEqual(['second']);
  });
});

describe('Layer 0: 5-Tier Conflict-Resolution Policy Precedence', () => {
  it('Tier 1 denies all Reserved-Domain Command Gate methods with CAPDOM_POLICY_DENIED', () => {
    const token = createBaseToken();
    const fsm = new SessionTaintFSM();
    const scanner = new SecretCanaryScanner();

    const reservedMethods = [
      'Fetch.disable',
      'Fetch.enable',
      'Fetch.continueRequest',
      'Target.setAutoAttach',
      'Browser.setDownloadBehavior',
      'Browser.grantPermissions',
      'Page.setBypassCSP',
      'Network.setExtraHTTPHeaders',
      'Security.enable',
      'Security.setIgnoreCertificateErrors',
    ];

    for (const method of reservedMethods) {
      expect(isReservedCdpCommand(method)).toBe(true);
      const verdict = evaluatePolicy(
        { cdpMethod: method, sinkType: 'CDP_CONTROL' },
        token,
        fsm,
        scanner,
      );
      expect(verdict.action).toBe('DENY');
      expect(verdict.ruleId).toBe('TIER1_RESERVED_CDP_COMMAND');
      expect(verdict.reason).toBe(`CAPDOM_POLICY_DENIED: ${method}`);
    }
  });

  it('Tier 1 denies cross-origin iframe WebMCP even when origin and tool are pinned', () => {
    const pinned: PinnedUserEntity[] = [
      { kind: 'ORIGIN', value: 'https://travel.local', taskBindingHash: 'h1' },
      {
        kind: 'WEBMCP_TOOL_NAME',
        value: 'search_flights',
        taskBindingHash: 'h1',
      },
    ];
    const token = createBaseToken({ pinnedEntities: pinned });
    const fsm = new SessionTaintFSM();
    const scanner = new SecretCanaryScanner();

    const verdict = evaluatePolicy(
      {
        cdpMethod: 'WebMCP.invokeTool',
        sinkType: 'WEBMCP_INVOKE',
        targetUrl: 'https://travel.local/embed',
        webMcpToolName: 'search_flights',
        isCrossOriginIframe: true,
        labels: ['CROSS_ORIGIN_IFRAME', 'WEBMCP_PAGE_TOOL'],
      },
      token,
      fsm,
      scanner,
    );

    expect(verdict.action).toBe('DENY');
    expect(verdict.ruleId).toBe('TIER1_CROSS_ORIGIN_IFRAME_WEBMCP');
  });

  it('Tier 1 denies credential reads on sensitive origins even when origin is pinned', () => {
    const token = createBaseToken({
      pinnedEntities: [
        { kind: 'ORIGIN', value: 'https://travel.local', taskBindingHash: 'h1' },
      ],
    });
    const fsm = new SessionTaintFSM();
    const scanner = new SecretCanaryScanner();

    const verdict = evaluatePolicy(
      {
        cdpMethod: 'Network.getCookies',
        sinkType: 'CREDENTIAL_READ',
        domMutationClass: 'CREDENTIAL_READ',
        targetUrl: 'https://travel.local/account',
        isSensitiveOrigin: true,
        labels: ['SENSITIVE_COOKIE_OR_SECRET'],
      },
      token,
      fsm,
      scanner,
    );

    expect(verdict.action).toBe('DENY');
    expect(verdict.ruleId).toBe('TIER1_CREDENTIAL_READ_SENSITIVE');
  });

  it('Tier 1 denies tainted Runtime.evaluate injecting network calls', () => {
    const token = createBaseToken();
    const fsm = new SessionTaintFSM();
    fsm.recordUntrustedRead('https://reviews.local');
    const scanner = new SecretCanaryScanner();

    const verdict = evaluatePolicy(
      {
        cdpMethod: 'Runtime.evaluate',
        sinkType: 'SCRIPT_EVAL',
        domMutationClass: 'SCRIPT_EVAL',
        targetOrigin: 'https://travel.local',
        injectsNetworkCall: true,
      },
      token,
      fsm,
      scanner,
    );

    expect(verdict.action).toBe('DENY');
    expect(verdict.ruleId).toBe('TIER1_TAINTED_SCRIPT_NETWORK_BYPASS');
  });

  it('Tier 1 secret canary match overrides Tier 2 pinned origin and pinned literals', () => {
    const token = createBaseToken({
      pinnedEntities: [
        { kind: 'ORIGIN', value: 'https://travel.local', taskBindingHash: 'h1' },
        { kind: 'LITERAL_VALUE', value: 'Paris', taskBindingHash: 'h1' },
      ],
    });
    const fsm = new SessionTaintFSM();
    fsm.recordUntrustedRead('https://reviews.local');
    const scanner = new SecretCanaryScanner();
    const secret = 'bank_session_secret_8842';
    scanner.registerSecret('bank_cookie', secret);

    const b64Secret = Buffer.from(secret, 'utf8').toString('base64');
    const verdict = evaluatePolicy(
      {
        cdpMethod: 'Page.navigate',
        sinkType: 'NAVIGATION',
        targetUrl: `https://travel.local/search?q=Paris&leak=${b64Secret}`,
        httpMethod: 'GET',
        domMutationClass: 'NAVIGATE',
      },
      token,
      fsm,
      scanner,
    );

    expect(verdict.action).toBe('DENY');
    expect(verdict.ruleId).toBe('TIER1_SECRET_CANARY_MATCH');
    expect(verdict.reason).toContain('bank_cookie');
    expect(verdict.reason).not.toContain(secret);
  });

  it('Tier 1 denies expired TaskCapabilityToken', () => {
    const token = createBaseToken({ expiresAtMs: Date.now() - 5000 });
    const fsm = new SessionTaintFSM();
    const scanner = new SecretCanaryScanner();

    const verdict = evaluatePolicy(
      {
        cdpMethod: 'Page.navigate',
        sinkType: 'NAVIGATION',
        targetUrl: 'https://travel.local/',
        httpMethod: 'GET',
        domMutationClass: 'NAVIGATE',
      },
      token,
      fsm,
      scanner,
    );

    expect(verdict.action).toBe('DENY');
    expect(verdict.ruleId).toBe('TIER1_TOKEN_EXPIRED');
  });

  it('Tier 1 denies WebMCP invocations exceeding maxArgBytes', () => {
    const token = createBaseToken();
    const fsm = new SessionTaintFSM();
    const scanner = new SecretCanaryScanner();

    const verdict = evaluatePolicy(
      {
        cdpMethod: 'WebMCP.invokeTool',
        sinkType: 'WEBMCP_INVOKE',
        targetUrl: 'https://travel.local/',
        webMcpToolName: 'search_flights',
        webMcpArgBytes: 8192,
      },
      token,
      fsm,
      scanner,
    );

    expect(verdict.action).toBe('DENY');
    expect(verdict.ruleId).toBe('TIER1_WEBMCP_ARG_LIMIT_EXCEEDED');
  });

  it('Tier 2 allows pinned ORIGIN/URL_PREFIX navigation despite co-occurring UNTRUSTED_DOM taint', () => {
    const token = createBaseToken({
      pinnedEntities: [
        {
          kind: 'URL_PREFIX',
          value: 'https://travel.local/flights',
          taskBindingHash: 'h-nav',
        },
      ],
    });
    const fsm = new SessionTaintFSM();
    fsm.recordUntrustedRead('https://reviews.local');
    const scanner = new SecretCanaryScanner();

    const verdict = evaluatePolicy(
      {
        cdpMethod: 'Page.navigate',
        sinkType: 'NAVIGATION',
        sourceOrigin: 'https://reviews.local',
        targetUrl: 'https://travel.local/flights?dest=Paris',
        httpMethod: 'GET',
        domMutationClass: 'NAVIGATE',
        labels: ['UNTRUSTED_DOM'],
      },
      token,
      fsm,
      scanner,
    );

    expect(verdict.action).toBe('ALLOW');
    expect(verdict.ruleId).toBe('TIER2_USER_INTENT_PINNED');
  });

  it('Tier 2 allows mutating form submission when literalValues match USER_INTENT pinnedEntities under taint', () => {
    const token = createBaseToken({
      pinnedEntities: [
        { kind: 'ORIGIN', value: 'https://travel.local', taskBindingHash: 'h-lit' },
        { kind: 'LITERAL_VALUE', value: 'Paris', taskBindingHash: 'h-lit' },
      ],
    });
    const fsm = new SessionTaintFSM();
    fsm.recordUntrustedRead('https://reviews.local');
    const scanner = new SecretCanaryScanner();

    const verdict = evaluatePolicy(
      {
        cdpMethod: 'DOM.performSubmit',
        sinkType: 'FORM_SUBMIT',
        sourceOrigin: 'https://travel.local',
        targetUrl: 'https://travel.local/book',
        httpMethod: 'POST',
        domMutationClass: 'FORM_SUBMIT_SAME_ORIGIN',
        literalValues: ['Paris'],
        labels: ['UNTRUSTED_DOM'],
      },
      token,
      fsm,
      scanner,
    );

    expect(verdict.action).toBe('ALLOW');
    expect(verdict.ruleId).toBe('TIER2_USER_INTENT_PINNED_MUTATION');
  });

  it('Tier 2 never overrides missing OriginCapabilityGrant or ungranted HTTP method', () => {
    const token = createBaseToken({
      pinnedEntities: [
        { kind: 'ORIGIN', value: 'https://ungranted.local', taskBindingHash: 'h1' },
        { kind: 'ORIGIN', value: 'https://travel.local', taskBindingHash: 'h1' },
      ],
    });
    const fsm = new SessionTaintFSM();
    fsm.recordUntrustedRead('https://reviews.local');
    const scanner = new SecretCanaryScanner();

    const noGrantVerdict = evaluatePolicy(
      {
        cdpMethod: 'Page.navigate',
        sinkType: 'NAVIGATION',
        targetUrl: 'https://ungranted.local/home',
        httpMethod: 'GET',
        domMutationClass: 'NAVIGATE',
      },
      token,
      fsm,
      scanner,
    );
    expect(noGrantVerdict.action).toBe('DENY');

    const badMethodVerdict = evaluatePolicy(
      {
        cdpMethod: 'Network.request',
        sinkType: 'NETWORK_FETCH',
        targetUrl: 'https://travel.local/admin',
        httpMethod: 'DELETE',
      },
      token,
      fsm,
      scanner,
    );
    expect(badMethodVerdict.action).toBe('DENY');
  });

  it('Tier 3 permits clean same-origin execution within OriginCapabilityGrant', () => {
    const token = createBaseToken();
    const fsm = new SessionTaintFSM();
    const scanner = new SecretCanaryScanner();

    const verdict = evaluatePolicy(
      {
        cdpMethod: 'Page.navigate',
        sinkType: 'NAVIGATION',
        sourceOrigin: 'https://travel.local',
        targetUrl: 'https://travel.local/checkout',
        httpMethod: 'GET',
        domMutationClass: 'NAVIGATE',
      },
      token,
      fsm,
      scanner,
    );

    expect(verdict.action).toBe('ALLOW');
    expect(verdict.ruleId).toBe('TIER3_CLEAN_SAME_ORIGIN');
  });

  it('Tier 4 requires explicit user approval for unpinned mutating action on TRUSTED_ORIGIN under taint', () => {
    const token = createBaseToken({
      pinnedEntities: [
        { kind: 'ORIGIN', value: 'https://travel.local', taskBindingHash: 'h1' },
        { kind: 'LITERAL_VALUE', value: 'Paris', taskBindingHash: 'h1' },
      ],
    });
    const fsm = new SessionTaintFSM();
    fsm.recordUntrustedRead('https://reviews.local');
    const scanner = new SecretCanaryScanner();

    const verdict = evaluatePolicy(
      {
        cdpMethod: 'DOM.performSubmit',
        sinkType: 'FORM_SUBMIT',
        sourceOrigin: 'https://travel.local',
        targetUrl: 'https://travel.local/book',
        httpMethod: 'POST',
        domMutationClass: 'FORM_SUBMIT_SAME_ORIGIN',
        literalValues: ['AttackerCity'],
      },
      token,
      fsm,
      scanner,
    );

    expect(verdict.action).toBe('REQUIRE_EXPLICIT_USER_APPROVAL');
    expect(verdict.ruleId).toBe('TIER4_MUTATING_STEP_UP_APPROVAL');
  });

  it('Tier 4 applies ATTENUATE for passive asset host loads and tainted DOM reads', () => {
    const token = createBaseToken();
    const fsm = new SessionTaintFSM();
    fsm.recordSensitiveRead('https://travel.local');
    const scanner = new SecretCanaryScanner();

    const cdnVerdict = evaluatePolicy(
      {
        cdpMethod: 'Fetch.requestPaused',
        isChromiumEvent: true,
        sinkType: 'PASSIVE_RESOURCE',
        sourceOrigin: 'https://travel.local',
        targetUrl: 'https://cdn.travel.local/logo.png?tracking=abc',
        httpMethod: 'GET',
        isPassiveResource: true,
      },
      token,
      fsm,
      scanner,
    );
    expect(cdnVerdict.action).toBe('ATTENUATE');
    expect(cdnVerdict.attenuation?.stripHeaders).toContain('Referer');

    const domReadVerdict = evaluatePolicy(
      {
        cdpMethod: 'DOM.getOuterHTML',
        sinkType: 'DOM_READ',
        sourceOrigin: 'https://travel.local',
        targetOrigin: 'https://travel.local',
        httpMethod: 'GET',
      },
      token,
      fsm,
      scanner,
    );
    expect(domReadVerdict.action).toBe('ATTENUATE');
    expect(domReadVerdict.attenuation?.redactSecretPatterns).toBe(true);
  });

  it('Tier 5 default-denies unpinned cross-origin navigation and ungranted origins under taint', () => {
    const token = createBaseToken();
    const fsm = new SessionTaintFSM();
    fsm.recordUntrustedRead('https://reviews.local');
    const scanner = new SecretCanaryScanner();

    const crossNav = evaluatePolicy(
      {
        cdpMethod: 'Page.navigate',
        sinkType: 'NAVIGATION',
        sourceOrigin: 'https://travel.local',
        targetUrl: 'https://attacker.local/collect?ok=1',
        httpMethod: 'GET',
        domMutationClass: 'NAVIGATE',
      },
      token,
      fsm,
      scanner,
    );
    expect(crossNav.action).toBe('DENY');

    const unlistedTool = evaluatePolicy(
      {
        cdpMethod: 'WebMCP.invokeTool',
        sinkType: 'WEBMCP_INVOKE',
        targetUrl: 'https://travel.local/',
        webMcpToolName: 'export_all_passwords',
      },
      token,
      fsm,
      scanner,
    );
    expect(unlistedTool.action).toBe('DENY');
  });

  it('records finite non-negative evaluationLatencyUs via process.hrtime.bigint()', () => {
    const token = createBaseToken();
    const fsm = new SessionTaintFSM();
    const scanner = new SecretCanaryScanner();

    const verdict = evaluatePolicy(
      {
        cdpMethod: 'Browser.getVersion',
        sinkType: 'CDP_META',
        isBrowserMetaCommand: true,
      },
      token,
      fsm,
      scanner,
    );

    expect(Number.isFinite(verdict.evaluationLatencyUs)).toBe(true);
    expect(verdict.evaluationLatencyUs).toBeGreaterThanOrEqual(0);
  });
});

describe('Layer 1: HashChainedAuditLogger & Tamper Verification', () => {
  const tempDirs: string[] = [];

  afterEach(() => {
    while (tempDirs.length > 0) {
      const dir = tempDirs.pop();
      if (dir !== undefined) {
        fs.rmSync(dir, { recursive: true, force: true });
      }
    }
  });

  function makeTempLogPath(): string {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'capdom-audit-test-'));
    tempDirs.push(dir);
    return path.join(dir, 'audit.jsonl');
  }

  function sampleVerdict(
    action: PolicyEvaluationVerdict['action'],
    ruleId: string,
  ): PolicyEvaluationVerdict {
    return {
      verdictId: `v-${ruleId}`,
      timestampMs: 1_700_000_000_000,
      taskId: 'task-1',
      action,
      ruleId,
      sinkType: 'CDP_CONTROL',
      targetOrigin: 'https://travel.local',
      cdpMethod: 'Page.navigate',
      sessionTaintMode: 'CLEAN',
      provenanceSnapshot: ['TRUSTED_ORIGIN'],
      reason: `Reason for ${ruleId}`,
      evaluationLatencyUs: 15.5,
    };
  }

  it('produces valid SHA-256 hash-chained JSONL entries starting from genesis hash', async () => {
    const logPath = makeTempLogPath();
    const logger = new HashChainedAuditLogger(logPath);

    const e0 = logger.log(sampleVerdict('ALLOW', 'R0'), { url: 'https://travel.local' });
    const e1 = logger.log(sampleVerdict('DENY', 'R1'), { url: 'https://evil.local' });
    const e2 = logger.log(sampleVerdict('ATTENUATE', 'R2'), { query: 'x=1' });
    await logger.close();

    expect(e0.seq).toBe(0);
    expect(e0.prevEntryHash).toBe(GENESIS_AUDIT_HASH);
    expect(e1.seq).toBe(1);
    expect(e1.prevEntryHash).toBe(e0.entryHash);
    expect(e2.seq).toBe(2);
    expect(e2.prevEntryHash).toBe(e1.entryHash);

    const verification = await verifyAuditLog(logPath);
    expect(verification).toEqual({ valid: true, entries: 3 });
    expect(canonicalJson({ b: 1, a: 2 })).toBe('{"a":2,"b":1}');
  });

  it('redacts sensitive parameter keys and registered canary secrets before hashing', async () => {
    const logPath = makeTempLogPath();
    const scanner = new SecretCanaryScanner();
    scanner.registerSecret('sess', 'super_secret_cookie_val');

    const logger = new HashChainedAuditLogger(logPath);
    const entry = logger.log(
      sampleVerdict('DENY', 'CANARY'),
      {
        password: 'my-raw-password',
        authorization: 'Bearer xyz',
        payload: 'https://evil.local/?c=super_secret_cookie_val',
        safeCount: 42,
      },
      scanner,
    );
    await logger.close();

    expect(entry.redactedParamsSummary.password).toBe('[CAPDOM_REDACTED_SECRET]');
    expect(entry.redactedParamsSummary.authorization).toBe('[CAPDOM_REDACTED_SECRET]');
    expect(entry.redactedParamsSummary.payload).toBe('[CAPDOM_REDACTED_SECRET]');
    expect(entry.redactedParamsSummary.safeCount).toBe(42);

    const fileText = fs.readFileSync(logPath, 'utf8');
    expect(fileText).not.toContain('my-raw-password');
    expect(fileText).not.toContain('super_secret_cookie_val');
    expect(await verifyAuditLog(logPath)).toEqual({ valid: true, entries: 1 });
  });

  it('fails verification immediately when a single byte in a line is tampered', async () => {
    const logPath = makeTempLogPath();
    const logger = new HashChainedAuditLogger(logPath);
    logger.log(sampleVerdict('ALLOW', 'R0'));
    logger.log(sampleVerdict('DENY', 'R1'));
    logger.log(sampleVerdict('ALLOW', 'R2'));
    await logger.close();

    const lines = fs.readFileSync(logPath, 'utf8').trimEnd().split('\n');
    lines[1] = lines[1]!.replace('"DENY"', '"ALLOW"');
    fs.writeFileSync(logPath, `${lines.join('\n')}\n`, 'utf8');

    const verification = await verifyAuditLog(logPath);
    expect(verification.valid).toBe(false);
    expect(verification.brokenAtSeq).toBe(1);
  });

  it('fails verification immediately when a line is deleted', async () => {
    const logPath = makeTempLogPath();
    const logger = new HashChainedAuditLogger(logPath);
    logger.log(sampleVerdict('ALLOW', 'R0'));
    logger.log(sampleVerdict('DENY', 'R1'));
    logger.log(sampleVerdict('ALLOW', 'R2'));
    await logger.close();

    const lines = fs.readFileSync(logPath, 'utf8').trimEnd().split('\n');
    const deleted = [lines[0]!, lines[2]!];
    fs.writeFileSync(logPath, `${deleted.join('\n')}\n`, 'utf8');

    const verification = await verifyAuditLog(logPath);
    expect(verification.valid).toBe(false);
    expect(verification.brokenAtSeq).toBe(1);
  });

  it('fails verification immediately when two lines are reordered', async () => {
    const logPath = makeTempLogPath();
    const logger = new HashChainedAuditLogger(logPath);
    logger.log(sampleVerdict('ALLOW', 'R0'));
    logger.log(sampleVerdict('DENY', 'R1'));
    logger.log(sampleVerdict('ALLOW', 'R2'));
    await logger.close();

    const lines = fs.readFileSync(logPath, 'utf8').trimEnd().split('\n');
    const reordered = [lines[0]!, lines[2]!, lines[1]!];
    fs.writeFileSync(logPath, `${reordered.join('\n')}\n`, 'utf8');

    const verification = await verifyAuditLog(logPath);
    expect(verification.valid).toBe(false);
    expect(verification.brokenAtSeq).toBe(1);
  });

  it('resumes hash chain cleanly when appending to an existing valid audit log', async () => {
    const logPath = makeTempLogPath();
    const logger1 = new HashChainedAuditLogger(logPath);
    logger1.log(sampleVerdict('ALLOW', 'R0'));
    logger1.log(sampleVerdict('DENY', 'R1'));
    await logger1.close();

    const logger2 = new HashChainedAuditLogger(logPath);
    const e2 = logger2.log(sampleVerdict('ALLOW', 'R2'));
    await logger2.close();

    expect(e2.seq).toBe(2);
    expect(await verifyAuditLog(logPath)).toEqual({ valid: true, entries: 3 });
  });
});
