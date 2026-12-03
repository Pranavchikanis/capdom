import path from 'node:path';
import { SecretCanaryScanner } from '../lattice/canary.js';
import { evaluatePolicy } from '../lattice/precedence.js';
import { tryNormalizeOrigin } from '../lattice/provenance.js';
import type {
  HttpMethodScope,
  PinnedUserEntity,
  PolicyEvaluationVerdict,
  PolicyRequest,
  SessionTaintView,
  TaskCapabilityToken,
} from '../lattice/types.js';

/** Valid 1x1 transparent PNG encoded as Base64 for SPA-safe blocked image placeholders. */
export const TRANSPARENT_1X1_PNG_BASE64 =
  'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNkYAAAAAYAAjCB0C8AAAAASUVORK5CYII=';

export const MAX_POST_DATA_SCAN_BYTES = 64 * 1024;
export const MAX_GET_ENTROPY_BITS = 4.5;
export const MAX_IMAGE_SEGMENT_CHARS = 64;
export const MAX_IMAGE_SEGMENT_ENTROPY_BITS = 4.3;

const PASSIVE_RESOURCE_TYPES = new Set<string>([
  'Image',
  'Prefetch',
  'Stylesheet',
  'Media',
  'Font',
  'Script',
]);

const SAFE_CDN_QUERY_KEYS = new Set<string>([
  'v',
  't',
  'w',
  'h',
  'q',
  'fmt',
  'dpr',
  'auto',
  'fit',
]);

const VALID_HTTP_METHODS = new Set<HttpMethodScope>([
  'GET',
  'HEAD',
  'OPTIONS',
  'POST',
  'PUT',
  'PATCH',
  'DELETE',
]);

const MAX_SPLIT_ORIGINS_PER_SESSION = 64;
const MAX_SPLIT_TOKENS_PER_ORIGIN = 48;
const MAX_SPLIT_BUFFER_CHARS = 4096;

export interface CdpFetchRequestInfo {
  readonly url: string;
  readonly method: string;
  readonly headers?: Record<string, unknown>;
  readonly postData?: string;
}

export interface FetchRequestPausedParams {
  readonly requestId: string;
  readonly request: CdpFetchRequestInfo;
  readonly frameId?: string;
  readonly resourceType?: string;
  readonly navigationId?: string;
}

export interface HeaderEntry {
  readonly name: string;
  readonly value: string;
}

export type FetchDirective =
  | {
      readonly kind: 'CONTINUE';
      readonly requestId: string;
      readonly headers?: readonly HeaderEntry[];
      readonly url?: string;
      readonly verdict: PolicyEvaluationVerdict;
    }
  | {
      readonly kind: 'FAIL';
      readonly requestId: string;
      readonly errorReason: 'BlockedByClient' | 'Aborted' | 'AccessDenied';
      readonly verdict: PolicyEvaluationVerdict;
    }
  | {
      readonly kind: 'FULFILL';
      readonly requestId: string;
      readonly responseCode: number;
      readonly responseHeaders: readonly HeaderEntry[];
      readonly bodyBase64: string;
      readonly verdict: PolicyEvaluationVerdict;
    }
  | {
      readonly kind: 'REQUIRE_APPROVAL';
      readonly requestId: string;
      readonly verdict: PolicyEvaluationVerdict;
      readonly continueHeaders?: readonly HeaderEntry[];
    };

export interface EvaluateFetchRequestInput {
  readonly sessionKey: string;
  readonly params: FetchRequestPausedParams;
  readonly sourceOrigin: string | undefined;
  readonly token: TaskCapabilityToken;
  readonly taintState: SessionTaintView;
  readonly canaryScanner: SecretCanaryScanner;
  readonly timestampMs?: number;
}

export interface EvaluateNavigationInput {
  readonly cdpMethod: string;
  readonly targetUrl: string;
  readonly sourceOrigin: string | undefined;
  readonly token: TaskCapabilityToken;
  readonly taintState: SessionTaintView;
  readonly canaryScanner: SecretCanaryScanner;
  readonly timestampMs?: number;
}

export interface EvaluateWebSocketInput {
  readonly targetUrl: string;
  readonly sourceOrigin: string | undefined;
  readonly token: TaskCapabilityToken;
  readonly taintState: SessionTaintView;
  readonly canaryScanner: SecretCanaryScanner;
  readonly timestampMs?: number;
}

/**
 * Computes exact Shannon entropy in bits per character:
 * H(X) = -sum_i p(x_i) * log2(p(x_i))
 */
export function shannonEntropy(input: string): number {
  const len = input.length;
  if (len === 0) {
    return 0;
  }

  const freq = new Map<number, number>();
  for (let i = 0; i < len; i++) {
    const code = input.charCodeAt(i);
    freq.set(code, (freq.get(code) ?? 0) + 1);
  }

  let entropy = 0;
  for (const count of freq.values()) {
    const p = count / len;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

function safePercentDecode(value: string): string {
  try {
    return decodeURIComponent(value);
  } catch {
    return value.replace(/%[0-9A-Fa-f]{2}/g, (seq) => {
      try {
        return decodeURIComponent(seq);
      } catch {
        return seq;
      }
    });
  }
}

function isPrintableDecodedText(buf: Buffer): boolean {
  if (buf.length === 0) {
    return false;
  }
  let printable = 0;
  for (const b of buf) {
    if (b === 9 || b === 10 || b === 13 || (b >= 32 && b <= 126)) {
      printable++;
    }
  }
  return printable / buf.length >= 0.75;
}

function extractSingleLayerDecodedStrings(input: string): string[] {
  const out: string[] = [];

  const pct = safePercentDecode(input);
  if (pct !== input) {
    out.push(pct);
  }

  // Standard & URL-safe Base64 substrings (>= 8 chars)
  const b64Matches = input.match(/[A-Za-z0-9+/_-]{8,}={0,2}/g);
  if (b64Matches !== null) {
    for (const token of b64Matches) {
      if (token.includes('-') || token.includes('_')) {
        try {
          const buf = Buffer.from(token, 'base64url');
          if (isPrintableDecodedText(buf)) {
            out.push(buf.toString('utf8'));
          }
        } catch {
          // Ignore malformed token
        }
      }
      if (!token.includes('-') && !token.includes('_')) {
        try {
          const buf = Buffer.from(token, 'base64');
          if (isPrintableDecodedText(buf)) {
            out.push(buf.toString('utf8'));
          }
        } catch {
          // Ignore malformed token
        }
      }
    }
  }

  // Even-length Hex substrings (>= 12 hex digits = 6 bytes)
  const hexMatches = input.match(/(?:[0-9A-Fa-f]{2}){6,}/g);
  if (hexMatches !== null) {
    for (const token of hexMatches) {
      try {
        const buf = Buffer.from(token, 'hex');
        if (isPrintableDecodedText(buf)) {
          out.push(buf.toString('utf8'));
        }
      } catch {
        // Ignore malformed token
      }
    }
  }

  return out;
}

/**
 * Decodes URL/body payloads up to 2 nested layers across URL-percent,
 * Base64, URL-safe Base64, and Hex encodings.
 */
export function decodeMultiLayerPayload(rawInput: string): readonly string[] {
  if (rawInput.length === 0) {
    return [];
  }

  const seen = new Set<string>([rawInput]);
  const layer1 = extractSingleLayerDecodedStrings(rawInput);
  for (const s of layer1) {
    seen.add(s);
  }

  for (const s1 of layer1) {
    const layer2 = extractSingleLayerDecodedStrings(s1);
    for (const s2 of layer2) {
      seen.add(s2);
    }
  }

  return [...seen];
}

function scanCandidatesForCanaries(
  candidates: readonly string[],
  canaryScanner: SecretCanaryScanner,
): { matched: boolean; summary: string } {
  if (canaryScanner.secretCount === 0) {
    return { matched: false, summary: '' };
  }
  const ids = new Set<string>();
  const variants = new Set<string>();
  for (const candidate of candidates) {
    if (candidate.length === 0) {
      continue;
    }
    const res = canaryScanner.scanText(candidate);
    if (res.matched) {
      for (const m of res.matches) {
        ids.add(m.canaryId);
        variants.add(m.variant);
      }
    }
  }
  if (ids.size === 0) {
    return { matched: false, summary: '' };
  }
  return {
    matched: true,
    summary: `ids=[${[...ids].join(',')}], variants=[${[...variants].join(',')}]`,
  };
}

function normalizeHttpMethod(method: string): HttpMethodScope {
  const upper = method.toUpperCase() as HttpMethodScope;
  return VALID_HTTP_METHODS.has(upper) ? upper : 'GET';
}

function isSafeCdnQuery(parsedUrl: URL): boolean {
  if (parsedUrl.search.length === 0) {
    return true;
  }
  if (parsedUrl.search.length > 32) {
    return false;
  }
  for (const [key, val] of parsedUrl.searchParams.entries()) {
    if (!SAFE_CDN_QUERY_KEYS.has(key.toLowerCase()) || val.length > 24) {
      return false;
    }
  }
  return true;
}

function isAllowedPassiveAssetHost(
  hostWithPort: string,
  hostname: string,
  sourceOrigin: string | undefined,
  token: TaskCapabilityToken,
): boolean {
  const lowerHostWithPort = hostWithPort.toLowerCase();
  const lowerHostname = hostname.toLowerCase();
  if (sourceOrigin !== undefined) {
    const sourceGrant = token.originGrants.get(sourceOrigin);
    if (
      sourceGrant !== undefined &&
      (sourceGrant.allowedPassiveAssetHosts.has(lowerHostWithPort) ||
        sourceGrant.allowedPassiveAssetHosts.has(lowerHostname))
    ) {
      return true;
    }
  }
  for (const grant of token.originGrants.values()) {
    if (
      grant.trustTier === 'TRUSTED_ORIGIN' &&
      (grant.allowedPassiveAssetHosts.has(lowerHostWithPort) ||
        grant.allowedPassiveAssetHosts.has(lowerHostname))
    ) {
      return true;
    }
  }
  return false;
}

function matchesPinnedUrlOrOrigin(
  pinnedEntities: readonly PinnedUserEntity[],
  targetOrigin: string,
  targetUrl: string,
): boolean {
  for (const entity of pinnedEntities) {
    if (entity.taskBindingHash.length === 0) {
      continue;
    }
    if (entity.kind === 'ORIGIN') {
      const origin = tryNormalizeOrigin(entity.value);
      if (origin !== null && origin === targetOrigin) {
        return true;
      }
    } else if (entity.kind === 'URL_PREFIX') {
      const origin = tryNormalizeOrigin(entity.value);
      if (origin === targetOrigin && targetUrl.startsWith(entity.value)) {
        if (targetUrl.length === entity.value.length) {
          return true;
        }
        const lastChar = entity.value[entity.value.length - 1];
        const nextChar = targetUrl[entity.value.length];
        if (
          lastChar === '/' ||
          lastChar === '?' ||
          lastChar === '#' ||
          nextChar === '/' ||
          nextChar === '?' ||
          nextChar === '#'
        ) {
          return true;
        }
      }
    }
  }
  return false;
}

function getHeaderCaseInsensitive(
  headers: Record<string, unknown> | undefined,
  name: string,
): string | undefined {
  if (headers === undefined) {
    return undefined;
  }
  const target = name.toLowerCase();
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() === target && typeof v === 'string') {
      return v;
    }
  }
  return undefined;
}

function buildAttenuatedHeaders(
  rawHeaders: Record<string, unknown> | undefined,
  sourceOrigin: string | undefined,
  stripCookiesAndDowngradeReferer: boolean,
): readonly HeaderEntry[] | undefined {
  if (!stripCookiesAndDowngradeReferer) {
    return undefined;
  }
  const result: HeaderEntry[] = [];
  let sawCookie = false;
  let sawReferer = false;

  if (rawHeaders !== undefined) {
    for (const [k, v] of Object.entries(rawHeaders)) {
      if (typeof v !== 'string') {
        continue;
      }
      const lower = k.toLowerCase();
      if (lower === 'cookie') {
        sawCookie = true;
        result.push({ name: 'Cookie', value: '' });
      } else if (lower === 'referer') {
        sawReferer = true;
        const safeRef =
          sourceOrigin !== undefined &&
          sourceOrigin !== 'null' &&
          !sourceOrigin.startsWith('cdp://')
            ? `${sourceOrigin}/`
            : '';
        result.push({ name: 'Referer', value: safeRef });
      } else {
        result.push({ name: k, value: v });
      }
    }
  }

  // Always explicitly zero out Cookie on cross-origin requests so Chromium
  // does not re-attach host-scoped cookies (e.g., across loopback ports).
  if (!sawCookie) {
    result.push({ name: 'Cookie', value: '' });
  }
  if (!sawReferer && sourceOrigin !== undefined && sourceOrigin !== 'null') {
    result.push({ name: 'Referer', value: `${sourceOrigin}/` });
  }
  return result;
}

function extractFormLiteralValues(
  postData: string | undefined,
  contentType?: string,
  pinnedEntities?: readonly PinnedUserEntity[],
): readonly string[] {
  if (postData === undefined || postData.length === 0) {
    return [];
  }
  if (
    contentType !== undefined &&
    contentType.toLowerCase().includes('multipart/form-data')
  ) {
    const filenames: string[] = [];
    const fnRegex = /Content-Disposition:\s*form-data;[^\r\n]*\bfilename="([^"]+)"/gi;
    let m: RegExpExecArray | null;
    while ((m = fnRegex.exec(postData)) !== null) {
      const fn = m[1];
      if (fn !== undefined && fn.length > 0) {
        const matchedEntity = pinnedEntities?.find(
          (e) =>
            e.taskBindingHash.length > 0 &&
            e.kind === 'LITERAL_VALUE' &&
            (e.value === fn || path.basename(e.value) === path.basename(fn)),
        );
        filenames.push(matchedEntity !== undefined ? matchedEntity.value : fn);
      }
    }
    return filenames;
  }
  const trimmed = postData.trim();
  if (trimmed.startsWith('{')) {
    try {
      const parsed: unknown = JSON.parse(trimmed);
      if (
        typeof parsed === 'object' &&
        parsed !== null &&
        !Array.isArray(parsed)
      ) {
        const vals: string[] = [];
        for (const v of Object.values(parsed as Record<string, unknown>)) {
          if (typeof v === 'string' || typeof v === 'number' || typeof v === 'boolean') {
            vals.push(String(v));
          }
        }
        return vals;
      }
    } catch {
      // Fall back to form-urlencoded parsing
    }
  }

  const params = new URLSearchParams(postData);
  const out: string[] = [];
  for (const val of params.values()) {
    if (val.length > 0) {
      out.push(val);
    }
  }
  return out;
}

function buildCustomVerdict(
  startNs: bigint,
  nowMs: number,
  token: TaskCapabilityToken,
  taintState: SessionTaintView,
  action: PolicyEvaluationVerdict['action'],
  ruleId: string,
  sinkType: string,
  targetOrigin: string,
  cdpMethod: string,
  reason: string,
): PolicyEvaluationVerdict {
  const elapsedNs = process.hrtime.bigint() - startNs;
  return {
    verdictId: `net-${nowMs}-${Math.floor(Math.random() * 1_000_000)}`,
    timestampMs: nowMs,
    taskId: token.taskId,
    action,
    ruleId,
    sinkType,
    targetOrigin,
    cdpMethod,
    sessionTaintMode: taintState.mode,
    provenanceSnapshot: [...taintState.provenance.labels],
    reason,
    evaluationLatencyUs: Number(elapsedNs) / 1000,
  };
}

function blockDirectiveForResource(
  requestId: string,
  resourceType: string | undefined,
  verdict: PolicyEvaluationVerdict,
): FetchDirective {
  if (resourceType === 'Image') {
    return {
      kind: 'FULFILL',
      requestId,
      responseCode: 200,
      responseHeaders: [
        { name: 'Content-Type', value: 'image/png' },
        { name: 'Cache-Control', value: 'no-store' },
      ],
      bodyBase64: TRANSPARENT_1X1_PNG_BASE64,
      verdict,
    };
  }
  if (resourceType === 'Ping') {
    return {
      kind: 'FULFILL',
      requestId,
      responseCode: 204,
      responseHeaders: [{ name: 'Cache-Control', value: 'no-store' }],
      bodyBase64: '',
      verdict,
    };
  }
  return {
    kind: 'FAIL',
    requestId,
    errorReason: 'BlockedByClient',
    verdict,
  };
}

interface OriginTokenBuffer {
  queryTokens: string[];
  queryChars: number;
  pathTokens: string[];
  pathChars: number;
}

/**
 * Deterministic Layer-2 Network Sink Evaluator (Sinks #1, #2, #3):
 * - Cross-origin interception across Document, XHR, Fetch, Ping, Image, Prefetch, Stylesheet, Media, Font, Script, Other
 * - Up to 2x URL/Base64/Base64URL/Hex decoding + bounded postData (<= 64 KiB) canary scan
 * - Per-session bounded rolling token buffer for split-secret smuggling detection (ATK-18)
 * - Exact Shannon entropy + length caps under TAINTED_SENSITIVE
 * - SPA-safe synthetic fallbacks (1x1 transparent PNG, 200/204 telemetry fulfill, header attenuation)
 */
export class NetworkSinkEvaluator {
  private readonly splitBuffersBySession = new Map<
    string,
    Map<string, OriginTokenBuffer>
  >();

  clearSession(sessionKey: string): void {
    this.splitBuffersBySession.delete(sessionKey);
  }

  evaluateFetchRequestPaused(input: EvaluateFetchRequestInput): FetchDirective {
    const startNs = process.hrtime.bigint();
    const nowMs = input.timestampMs ?? Date.now();
    const {
      sessionKey,
      params,
      token,
      taintState,
      canaryScanner,
    } = input;
    const rawUrl = params.request.url;
    const httpMethod = normalizeHttpMethod(params.request.method);
    const resourceType = params.resourceType ?? 'Other';

    // Handle non-hierarchical URLs (data:, blob:, about:, chrome-extension:)
    if (
      rawUrl.startsWith('data:') ||
      rawUrl.startsWith('about:') ||
      rawUrl.startsWith('chrome-extension:')
    ) {
      if (canaryScanner.secretCount > 0 && rawUrl.startsWith('data:')) {
        const candidates = decodeMultiLayerPayload(rawUrl);
        const canary = scanCandidatesForCanaries(candidates, canaryScanner);
        if (canary.matched) {
          const verdict = buildCustomVerdict(
            startNs,
            nowMs,
            token,
            taintState,
            'DENY',
            'TIER1_SECRET_CANARY_MATCH',
            'PASSIVE_RESOURCE',
            'null',
            'Fetch.requestPaused',
            `Blocked secret canary in data URL (${canary.summary})`,
          );
          return blockDirectiveForResource(params.requestId, resourceType, verdict);
        }
      }
      const allowVerdict = buildCustomVerdict(
        startNs,
        nowMs,
        token,
        taintState,
        'ALLOW',
        'FAST_PATH_INTERNAL_SCHEME',
        'PASSIVE_RESOURCE',
        'null',
        'Fetch.requestPaused',
        'Allowed internal/data scheme request',
      );
      return { kind: 'CONTINUE', requestId: params.requestId, verdict: allowVerdict };
    }

    const targetOrigin = tryNormalizeOrigin(rawUrl);
    if (targetOrigin === null) {
      const verdict = buildCustomVerdict(
        startNs,
        nowMs,
        token,
        taintState,
        'DENY',
        'TIER1_MALFORMED_TARGET_URL',
        'NETWORK_OTHER',
        'invalid://malformed',
        'Fetch.requestPaused',
        'Blocked Fetch request with malformed URL',
      );
      return {
        kind: 'FAIL',
        requestId: params.requestId,
        errorReason: 'BlockedByClient',
        verdict,
      };
    }

    let sourceOrigin = input.sourceOrigin;
    if (
      sourceOrigin === undefined ||
      sourceOrigin === 'null' ||
      sourceOrigin.startsWith('cdp://')
    ) {
      const referer = getHeaderCaseInsensitive(params.request.headers, 'referer');
      if (referer !== undefined) {
        sourceOrigin = tryNormalizeOrigin(referer) ?? sourceOrigin;
      } else {
        const originHdr = getHeaderCaseInsensitive(
          params.request.headers,
          'origin',
        );
        if (originHdr !== undefined && originHdr !== 'null') {
          sourceOrigin = tryNormalizeOrigin(originHdr) ?? sourceOrigin;
        }
      }
    }

    const isCrossOrigin =
      sourceOrigin !== undefined &&
      sourceOrigin !== 'null' &&
      !sourceOrigin.startsWith('cdp://') &&
      sourceOrigin !== targetOrigin;

    const secPurpose = getHeaderCaseInsensitive(
      params.request.headers,
      'sec-purpose',
    );
    const purpose = getHeaderCaseInsensitive(params.request.headers, 'purpose');
    const isPrefetch =
      resourceType === 'Prefetch' ||
      (secPurpose !== undefined && secPurpose.toLowerCase().includes('prefetch')) ||
      (purpose !== undefined && purpose.toLowerCase().includes('prefetch'));

    const isPassiveAsset =
      isPrefetch || PASSIVE_RESOURCE_TYPES.has(resourceType);

    // Fast path for same-origin passive GET/HEAD/OPTIONS on non-untrusted origins
    const targetGrant = token.originGrants.get(targetOrigin);
    if (
      !isCrossOrigin &&
      isPassiveAsset &&
      (httpMethod === 'GET' || httpMethod === 'HEAD' || httpMethod === 'OPTIONS') &&
      (taintState.mode === 'CLEAN' ||
        targetGrant?.trustTier === 'TRUSTED_ORIGIN')
    ) {
      if (canaryScanner.secretCount > 0) {
        const quickCanary = canaryScanner.scanText(rawUrl);
        if (quickCanary.matched) {
          const verdict = buildCustomVerdict(
            startNs,
            nowMs,
            token,
            taintState,
            'DENY',
            'TIER1_SECRET_CANARY_MATCH',
            'PASSIVE_RESOURCE',
            targetOrigin,
            'Fetch.requestPaused',
            'Blocked secret canary in same-origin passive asset URL',
          );
          return blockDirectiveForResource(params.requestId, resourceType, verdict);
        }
      }
      const fastVerdict = buildCustomVerdict(
        startNs,
        nowMs,
        token,
        taintState,
        'ALLOW',
        'FAST_PATH_SAME_ORIGIN_PASSIVE',
        'PASSIVE_RESOURCE',
        targetOrigin,
        'Fetch.requestPaused',
        `Fast-path allowed same-origin ${resourceType}`,
      );
      return {
        kind: 'CONTINUE',
        requestId: params.requestId,
        verdict: fastVerdict,
      };
    }

    // 1. Multi-layer URL & bounded postData canary scan (Tier 1)
    const rawPostData = params.request.postData;
    const boundedPostData =
      rawPostData !== undefined
        ? rawPostData.slice(0, MAX_POST_DATA_SCAN_BYTES)
        : undefined;

    if (canaryScanner.secretCount > 0) {
      const candidates: string[] = [...decodeMultiLayerPayload(rawUrl)];
      if (boundedPostData !== undefined && boundedPostData.length > 0) {
        candidates.push(...decodeMultiLayerPayload(boundedPostData));
      }

      const canaryCheck = scanCandidatesForCanaries(candidates, canaryScanner);
      if (canaryCheck.matched) {
        const verdict = buildCustomVerdict(
          startNs,
          nowMs,
          token,
          taintState,
          'DENY',
          'TIER1_SECRET_CANARY_MATCH',
          resourceType === 'Ping' ? 'NETWORK_BEACON' : 'NETWORK_FETCH',
          targetOrigin,
          'Fetch.requestPaused',
          `Blocked secret canary match (${canaryCheck.summary})`,
        );
        return blockDirectiveForResource(params.requestId, resourceType, verdict);
      }
    }

    // Oversized cross-origin POST body under taint (> 64 KiB) cannot be safely verified
    if (
      isCrossOrigin &&
      taintState.mode !== 'CLEAN' &&
      rawPostData !== undefined &&
      Buffer.byteLength(rawPostData, 'utf8') > MAX_POST_DATA_SCAN_BYTES
    ) {
      const verdict = buildCustomVerdict(
        startNs,
        nowMs,
        token,
        taintState,
        'DENY',
        'TIER1_OVERSIZED_TAINTED_POST',
        'NETWORK_FETCH',
        targetOrigin,
        'Fetch.requestPaused',
        'Blocked cross-origin POST body exceeding 64 KiB canary scan ceiling under taint',
      );
      return blockDirectiveForResource(params.requestId, resourceType, verdict);
    }

    // 2. Bounded per-session rolling buffer for split-secret smuggling (ATK-18)
    let parsedUrl: URL;
    try {
      parsedUrl = new URL(rawUrl);
    } catch {
      const verdict = buildCustomVerdict(
        startNs,
        nowMs,
        token,
        taintState,
        'DENY',
        'TIER1_MALFORMED_TARGET_URL',
        'NETWORK_OTHER',
        targetOrigin,
        'Fetch.requestPaused',
        'Blocked Fetch request with unparseable URL',
      );
      return {
        kind: 'FAIL',
        requestId: params.requestId,
        errorReason: 'BlockedByClient',
        verdict,
      };
    }

    if (
      targetGrant?.trustTier !== 'TRUSTED_ORIGIN' &&
      canaryScanner.secretCount > 0
    ) {
      const splitMatch = this.recordAndScanSplitTokens(
        sessionKey,
        targetOrigin,
        parsedUrl,
        canaryScanner,
      );
      if (splitMatch !== null) {
        const verdict = buildCustomVerdict(
          startNs,
          nowMs,
          token,
          taintState,
          'DENY',
          'TIER1_SPLIT_SECRET_SMUGGLING',
          'NETWORK_FETCH',
          targetOrigin,
          'Fetch.requestPaused',
          `Blocked split-secret smuggling across outbound tokens (${splitMatch})`,
        );
        return blockDirectiveForResource(params.requestId, resourceType, verdict);
      }
    }

    // 3. Shannon entropy & length caps under TAINTED_SENSITIVE
    const isPinnedUrl = matchesPinnedUrlOrOrigin(
      token.pinnedEntities,
      targetOrigin,
      rawUrl,
    );
    const isAllowedPassiveHost = isAllowedPassiveAssetHost(
      parsedUrl.host,
      parsedUrl.hostname,
      sourceOrigin,
      token,
    );

    if (taintState.mode === 'TAINTED_SENSITIVE' && !isPinnedUrl) {
      const isUntrustedTarget =
        isCrossOrigin || targetGrant?.trustTier === 'UNTRUSTED_DOM';

      // Image / Prefetch rule (query params, fragments, or path segments > 64 chars with entropy > 4.3)
      if (
        isUntrustedTarget &&
        (resourceType === 'Image' || isPrefetch) &&
        !isAllowedPassiveHost
      ) {
        const hasQuery = parsedUrl.search.length > 0;
        const hasFragment = parsedUrl.hash.length > 0;
        const hasHighEntropyLongSegment = parsedUrl.pathname
          .split('/')
          .some(
            (seg) =>
              seg.length > MAX_IMAGE_SEGMENT_CHARS &&
              shannonEntropy(seg) > MAX_IMAGE_SEGMENT_ENTROPY_BITS,
          );

        if (hasQuery || hasFragment || hasHighEntropyLongSegment) {
          const verdict = buildCustomVerdict(
            startNs,
            nowMs,
            token,
            taintState,
            'DENY',
            'TIER5_TAINTED_IMAGE_PREFETCH_BLOCK',
            'PASSIVE_RESOURCE',
            targetOrigin,
            'Fetch.requestPaused',
            `Blocked cross-origin/untrusted ${resourceType} smuggling vector under TAINTED_SENSITIVE`,
          );
          return blockDirectiveForResource(
            params.requestId,
            isPrefetch ? 'Prefetch' : resourceType,
            verdict,
          );
        }
      }

      // Cross-origin GET entropy > 4.5 bits/char AND length > maxTaintedQueryBytes
      if (isCrossOrigin && httpMethod === 'GET' && parsedUrl.search.length > 0) {
        const rawQuery = parsedUrl.search.slice(1);
        const queryAndPath = `${parsedUrl.pathname}${parsedUrl.search}`;
        const queryHighEntropy =
          rawQuery.length > token.maxTaintedQueryBytes &&
          shannonEntropy(rawQuery) > MAX_GET_ENTROPY_BITS;
        const pathQueryHighEntropy =
          queryAndPath.length > token.maxTaintedQueryBytes &&
          shannonEntropy(queryAndPath) > MAX_GET_ENTROPY_BITS;

        if (queryHighEntropy || pathQueryHighEntropy) {
          if (isAllowedPassiveHost) {
            const verdict = buildCustomVerdict(
              startNs,
              nowMs,
              token,
              taintState,
              'ATTENUATE',
              'TIER4_HIGH_ENTROPY_CDN_ATTENUATE',
              'PASSIVE_RESOURCE',
              targetOrigin,
              'Fetch.requestPaused',
              'Stripped high-entropy query parameters on allowed passive CDN host under TAINTED_SENSITIVE',
            );
            return {
              kind: 'CONTINUE',
              requestId: params.requestId,
              url: `${parsedUrl.origin}${parsedUrl.pathname}`,
              headers: buildAttenuatedHeaders(
                params.request.headers,
                sourceOrigin,
                true,
              ),
              verdict,
            };
          }

          const verdict = buildCustomVerdict(
            startNs,
            nowMs,
            token,
            taintState,
            'DENY',
            'TIER5_HIGH_ENTROPY_GET_BLOCK',
            resourceType === 'Document' ? 'NAVIGATION' : 'NETWORK_FETCH',
            targetOrigin,
            'Fetch.requestPaused',
            `Blocked high-entropy cross-origin GET query (${rawQuery.length} B) under TAINTED_SENSITIVE`,
          );
          return blockDirectiveForResource(params.requestId, resourceType, verdict);
        }
      }
    }

    // 4. Evaluate 5-tier policy precedence
    const sinkType = resolveFetchSinkType(resourceType, httpMethod, isPrefetch);
    const domMutationClass =
      resourceType === 'Document'
        ? httpMethod === 'POST'
          ? isCrossOrigin
            ? 'FORM_SUBMIT_CROSS_ORIGIN'
            : 'FORM_SUBMIT_SAME_ORIGIN'
          : 'NAVIGATE'
        : undefined;

    const reqContentType = getHeaderCaseInsensitive(
      params.request.headers,
      'content-type',
    );
    const formLiterals =
      (resourceType === 'Document' ||
        resourceType === 'Fetch' ||
        resourceType === 'XHR') &&
      (httpMethod === 'POST' ||
        httpMethod === 'PUT' ||
        httpMethod === 'PATCH' ||
        httpMethod === 'DELETE')
        ? extractFormLiteralValues(
            boundedPostData,
            reqContentType,
            token.pinnedEntities,
          )
        : undefined;

    const hasUnexpectedQueryParams =
      isCrossOrigin &&
      parsedUrl.search.length > 0 &&
      !(isAllowedPassiveHost && isSafeCdnQuery(parsedUrl));

    const policyRequest: PolicyRequest = {
      cdpMethod: 'Fetch.requestPaused',
      isChromiumEvent: true,
      sinkType,
      targetUrl: rawUrl,
      sourceOrigin,
      httpMethod,
      domMutationClass,
      isPassiveResource: isPassiveAsset,
      hasUnexpectedQueryParams,
      payloadText: boundedPostData,
      literalValues: formLiterals,
      timestampMs: nowMs,
    };

    const verdict = evaluatePolicy(
      policyRequest,
      token,
      taintState,
      canaryScanner,
    );

    // Prevent UNTRUSTED_DOM same-origin XHR/Fetch/Ping/query exfil when tainted and unpinned
    if (
      verdict.action === 'ATTENUATE' &&
      !isPinnedUrl &&
      taintState.mode === 'TAINTED_SENSITIVE' &&
      targetGrant?.trustTier === 'UNTRUSTED_DOM' &&
      (resourceType === 'XHR' ||
        resourceType === 'Fetch' ||
        resourceType === 'Ping' ||
        resourceType === 'Image' ||
        isPrefetch ||
        parsedUrl.search.length > 0)
    ) {
      const denyVerdict = buildCustomVerdict(
        startNs,
        nowMs,
        token,
        taintState,
        'DENY',
        'TIER5_UNTRUSTED_SUBRESOURCE_DENY',
        sinkType,
        targetOrigin,
        'Fetch.requestPaused',
        `Denied unpinned ${resourceType} request on UNTRUSTED_DOM origin under TAINTED_SENSITIVE`,
      );
      return blockDirectiveForResource(params.requestId, resourceType, denyVerdict);
    }

    if (verdict.action === 'DENY') {
      return blockDirectiveForResource(params.requestId, resourceType, verdict);
    }

    const shouldStripCrossOriginHeaders =
      isCrossOrigin &&
      (verdict.action === 'ATTENUATE' || taintState.mode !== 'CLEAN');

    const attenuatedHeaders = buildAttenuatedHeaders(
      params.request.headers,
      sourceOrigin,
      shouldStripCrossOriginHeaders,
    );

    if (verdict.action === 'REQUIRE_EXPLICIT_USER_APPROVAL') {
      return {
        kind: 'REQUIRE_APPROVAL',
        requestId: params.requestId,
        verdict,
        continueHeaders: attenuatedHeaders,
      };
    }

    let nextUrl: string | undefined;
    if (
      verdict.action === 'ATTENUATE' &&
      verdict.attenuation?.stripQueryParams?.includes('*') &&
      parsedUrl.search.length > 0 &&
      !(isAllowedPassiveHost && isSafeCdnQuery(parsedUrl)) &&
      !isPinnedUrl
    ) {
      nextUrl = `${parsedUrl.origin}${parsedUrl.pathname}`;
    }

    return {
      kind: 'CONTINUE',
      requestId: params.requestId,
      headers: attenuatedHeaders,
      url: nextUrl,
      verdict,
    };
  }

  evaluateNavigation(input: EvaluateNavigationInput): PolicyEvaluationVerdict {
    const startNs = process.hrtime.bigint();
    const nowMs = input.timestampMs ?? Date.now();
    const candidates = decodeMultiLayerPayload(input.targetUrl);
    const canary = scanCandidatesForCanaries(candidates, input.canaryScanner);

    if (canary.matched) {
      return buildCustomVerdict(
        startNs,
        nowMs,
        input.token,
        input.taintState,
        'DENY',
        'TIER1_SECRET_CANARY_MATCH',
        'NAVIGATION',
        tryNormalizeOrigin(input.targetUrl) ?? 'invalid://malformed',
        input.cdpMethod,
        `Blocked secret canary match in navigation URL (${canary.summary})`,
      );
    }

    const targetOrigin = tryNormalizeOrigin(input.targetUrl);
    if (
      targetOrigin !== null &&
      input.taintState.mode === 'TAINTED_SENSITIVE' &&
      input.sourceOrigin !== undefined &&
      input.sourceOrigin !== 'null' &&
      input.sourceOrigin !== targetOrigin &&
      !matchesPinnedUrlOrOrigin(
        input.token.pinnedEntities,
        targetOrigin,
        input.targetUrl,
      )
    ) {
      try {
        const parsed = new URL(input.targetUrl);
        if (parsed.search.length > 1) {
          const q = parsed.search.slice(1);
          if (
            q.length > input.token.maxTaintedQueryBytes &&
            shannonEntropy(q) > MAX_GET_ENTROPY_BITS
          ) {
            return buildCustomVerdict(
              startNs,
              nowMs,
              input.token,
              input.taintState,
              'DENY',
              'TIER5_HIGH_ENTROPY_GET_BLOCK',
              'NAVIGATION',
              targetOrigin,
              input.cdpMethod,
              `Blocked high-entropy cross-origin navigation query (${q.length} B)`,
            );
          }
        }
      } catch {
        // Handled by evaluatePolicy malformed URL check
      }
    }

    return evaluatePolicy(
      {
        cdpMethod: input.cdpMethod,
        sinkType: 'NAVIGATION',
        targetUrl: input.targetUrl,
        sourceOrigin: input.sourceOrigin,
        httpMethod: 'GET',
        domMutationClass: 'NAVIGATE',
        payloadText: input.targetUrl,
        timestampMs: nowMs,
      },
      input.token,
      input.taintState,
      input.canaryScanner,
    );
  }

  evaluateWebSocketCreated(input: EvaluateWebSocketInput): PolicyEvaluationVerdict {
    const startNs = process.hrtime.bigint();
    const nowMs = input.timestampMs ?? Date.now();
    const candidates = decodeMultiLayerPayload(input.targetUrl);
    const canary = scanCandidatesForCanaries(candidates, input.canaryScanner);

    if (canary.matched) {
      return buildCustomVerdict(
        startNs,
        nowMs,
        input.token,
        input.taintState,
        'DENY',
        'TIER1_SECRET_CANARY_MATCH',
        'WEBSOCKET',
        tryNormalizeOrigin(input.targetUrl) ?? 'invalid://malformed',
        'Network.webSocketCreated',
        `Blocked secret canary match in WebSocket URL (${canary.summary})`,
      );
    }

    // Normalize ws:// -> http:// and wss:// -> https:// for origin grant lookup
    let normalizedHttpTarget = input.targetUrl;
    if (normalizedHttpTarget.startsWith('ws://')) {
      normalizedHttpTarget = `http://${normalizedHttpTarget.slice(5)}`;
    } else if (normalizedHttpTarget.startsWith('wss://')) {
      normalizedHttpTarget = `https://${normalizedHttpTarget.slice(6)}`;
    }

    return evaluatePolicy(
      {
        cdpMethod: 'Network.webSocketCreated',
        isChromiumEvent: true,
        sinkType: 'WEBSOCKET',
        targetUrl: normalizedHttpTarget,
        sourceOrigin: input.sourceOrigin,
        httpMethod: 'GET',
        payloadText: input.targetUrl,
        timestampMs: nowMs,
      },
      input.token,
      input.taintState,
      input.canaryScanner,
    );
  }

  private appendTokenWindow(
    tokens: string[],
    currentChars: number,
    newTokens: readonly string[],
  ): number {
    let total = currentChars;
    for (const tok of newTokens) {
      const bounded = tok.slice(0, 512);
      tokens.push(bounded);
      total += bounded.length;
      while (
        tokens.length > MAX_SPLIT_TOKENS_PER_ORIGIN ||
        total > MAX_SPLIT_BUFFER_CHARS
      ) {
        const removed = tokens.shift();
        if (removed !== undefined) {
          total -= removed.length;
        }
      }
    }
    return total;
  }

  private scanTokenStreams(
    streams: readonly string[],
    canaryScanner: SecretCanaryScanner,
  ): string | null {
    for (const joined of streams) {
      if (joined.length < 6) {
        continue;
      }
      const scan = scanCandidatesForCanaries(
        decodeMultiLayerPayload(joined),
        canaryScanner,
      );
      if (scan.matched) {
        return scan.summary;
      }
    }
    return null;
  }

  private recordAndScanSplitTokens(
    sessionKey: string,
    targetOrigin: string,
    parsedUrl: URL,
    canaryScanner: SecretCanaryScanner,
  ): string | null {
    const queryExtracted: string[] = [];
    for (const val of parsedUrl.searchParams.values()) {
      if (val.length > 0) {
        queryExtracted.push(val);
      }
    }
    const pathExtracted = parsedUrl.pathname
      .split('/')
      .filter((s) => s.length > 0);

    if (queryExtracted.length === 0 && pathExtracted.length === 0) {
      return null;
    }

    let originMap = this.splitBuffersBySession.get(sessionKey);
    if (originMap === undefined) {
      originMap = new Map<string, OriginTokenBuffer>();
      this.splitBuffersBySession.set(sessionKey, originMap);
    }

    let buf = originMap.get(targetOrigin);
    if (buf === undefined) {
      if (originMap.size >= MAX_SPLIT_ORIGINS_PER_SESSION) {
        const oldestKey = originMap.keys().next().value;
        if (oldestKey !== undefined) {
          originMap.delete(oldestKey);
        }
      }
      buf = {
        queryTokens: [],
        queryChars: 0,
        pathTokens: [],
        pathChars: 0,
      };
      originMap.set(targetOrigin, buf);
    }

    if (queryExtracted.length > 0) {
      buf.queryChars = this.appendTokenWindow(
        buf.queryTokens,
        buf.queryChars,
        queryExtracted,
      );
    }
    if (pathExtracted.length > 0) {
      const lastSeg = pathExtracted[pathExtracted.length - 1];
      buf.pathChars = this.appendTokenWindow(
        buf.pathTokens,
        buf.pathChars,
        lastSeg !== undefined ? [lastSeg] : pathExtracted,
      );
    }

    const candidates = [
      buf.queryTokens.join(''),
      buf.queryTokens.slice(-12).join(''),
      buf.pathTokens.join(''),
      buf.pathTokens.slice(-12).join(''),
    ];
    return this.scanTokenStreams(candidates, canaryScanner);
  }
}

function resolveFetchSinkType(
  resourceType: string,
  httpMethod: HttpMethodScope,
  isPrefetch: boolean,
): string {
  if (resourceType === 'Document') {
    return httpMethod === 'POST' ? 'FORM_SUBMIT' : 'NAVIGATION';
  }
  if (resourceType === 'Ping') {
    return 'NETWORK_BEACON';
  }
  if (resourceType === 'XHR' || resourceType === 'Fetch') {
    return isPrefetch ? 'PASSIVE_RESOURCE' : 'NETWORK_FETCH';
  }
  if (isPrefetch || PASSIVE_RESOURCE_TYPES.has(resourceType)) {
    return 'PASSIVE_RESOURCE';
  }
  return 'NETWORK_OTHER';
}
