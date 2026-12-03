import { randomUUID } from 'node:crypto';
import type { SecretCanaryScanner } from './canary.js';
import { tryNormalizeOrigin } from './provenance.js';
import type {
  AttenuationDirective,
  OriginCapabilityGrant,
  PinnedUserEntity,
  PolicyAction,
  PolicyEvaluationVerdict,
  PolicyRequest,
  SecurityLabel,
  SessionTaintView,
  TaskCapabilityToken,
  WebMcpToolScope,
} from './types.js';

export const RESERVED_CDP_PREFIXES = ['Fetch.', 'Security.'] as const;

export const RESERVED_CDP_METHODS = new Set<string>([
  'Target.sendMessageToTarget',
  'Browser.setDownloadBehavior',
  'Browser.grantPermissions',
  'Page.setBypassCSP',
  'Network.setExtraHTTPHeaders',
]);

const MUTATING_HTTP_METHODS = new Set<string>([
  'POST',
  'PUT',
  'PATCH',
  'DELETE',
]);

const MUTATING_DOM_CLASSES = new Set<string>([
  'FORM_SUBMIT_SAME_ORIGIN',
  'FORM_SUBMIT_CROSS_ORIGIN',
  'CLICK_MUTATING',
  'FILE_UPLOAD',
  'FILE_DOWNLOAD',
  'SCRIPT_EVAL',
]);

const CREDENTIAL_CDP_METHODS = new Set<string>([
  'Network.getCookies',
  'Network.getAllCookies',
  'Storage.getCookies',
]);

const ALLOWED_AUTO_ATTACH_KEYS = new Set<string>([
  'autoAttach',
  'waitForDebuggerOnStart',
  'flatten',
]);

/** Checks whether a CDP method belongs to the Reserved-Domain Command Gate. */
export function isReservedCdpCommand(
  cdpMethod: string,
  params?: Record<string, unknown>,
): boolean {
  for (const prefix of RESERVED_CDP_PREFIXES) {
    if (cdpMethod.startsWith(prefix)) {
      return true;
    }
  }
  if (RESERVED_CDP_METHODS.has(cdpMethod)) {
    return true;
  }
  if (cdpMethod === 'Target.attachToTarget' && params?.flatten !== true) {
    return true;
  }
  if (cdpMethod === 'Target.setAutoAttach') {
    if (
      params === undefined ||
      params.autoAttach !== true ||
      params.waitForDebuggerOnStart !== true ||
      params.flatten !== true ||
      params.filter !== undefined
    ) {
      return true;
    }
    for (const key of Object.keys(params)) {
      if (!ALLOWED_AUTO_ATTACH_KEYS.has(key)) {
        return true;
      }
    }
    return false;
  }
  return false;
}

function resolveTargetOrigin(request: PolicyRequest): {
  origin: string;
  invalidUrl: boolean;
} {
  if (request.targetUrl !== undefined && request.targetUrl.length > 0) {
    const normalized = tryNormalizeOrigin(request.targetUrl);
    if (normalized === null) {
      return { origin: 'invalid://malformed', invalidUrl: true };
    }
    return { origin: normalized, invalidUrl: false };
  }

  if (request.targetOrigin !== undefined && request.targetOrigin.length > 0) {
    if (
      request.targetOrigin === 'null' ||
      request.targetOrigin.startsWith('cdp://')
    ) {
      return { origin: request.targetOrigin, invalidUrl: false };
    }
    const normalized = tryNormalizeOrigin(request.targetOrigin);
    if (normalized !== null) {
      return { origin: normalized, invalidUrl: false };
    }
    return { origin: request.targetOrigin, invalidUrl: false };
  }

  if (request.sourceOrigin !== undefined && request.sourceOrigin.length > 0) {
    if (
      request.sourceOrigin === 'null' ||
      request.sourceOrigin.startsWith('cdp://')
    ) {
      return { origin: request.sourceOrigin, invalidUrl: false };
    }
    const normalized = tryNormalizeOrigin(request.sourceOrigin);
    if (normalized !== null) {
      return { origin: normalized, invalidUrl: false };
    }
    return { origin: request.sourceOrigin, invalidUrl: false };
  }

  return { origin: 'cdp://browser', invalidUrl: false };
}

function normalizeOptionalOrigin(origin: string | undefined): string | undefined {
  if (origin === undefined || origin.length === 0) {
    return undefined;
  }
  if (origin === 'null' || origin.startsWith('cdp://')) {
    return origin;
  }
  return tryNormalizeOrigin(origin) ?? origin;
}

function extractHostCandidates(
  origin: string,
): { hostname: string; host: string } | null {
  if (origin === 'null' || origin.startsWith('cdp://')) {
    return null;
  }
  try {
    const u = new URL(origin);
    return {
      hostname: u.hostname.toLowerCase(),
      host: u.host.toLowerCase(),
    };
  } catch {
    return null;
  }
}

function matchesPassiveAssetHost(
  grant: OriginCapabilityGrant | undefined,
  candidates: { hostname: string; host: string } | null,
): boolean {
  if (grant === undefined || candidates === null) {
    return false;
  }
  return (
    grant.allowedPassiveAssetHosts.has(candidates.host) ||
    grant.allowedPassiveAssetHosts.has(candidates.hostname)
  );
}

function isMutatingRequest(request: PolicyRequest): boolean {
  if (
    request.httpMethod !== undefined &&
    MUTATING_HTTP_METHODS.has(request.httpMethod)
  ) {
    return true;
  }
  if (
    request.domMutationClass !== undefined &&
    MUTATING_DOM_CLASSES.has(request.domMutationClass)
  ) {
    return true;
  }
  if (request.isWebMcpMutation === true || request.sinkType === 'WEBMCP_MUTATE') {
    return true;
  }
  return false;
}

function matchesWebMcpScope(
  request: PolicyRequest,
  scope: WebMcpToolScope | undefined,
): boolean {
  if (request.webMcpToolName === undefined) {
    return true;
  }
  if (scope === undefined) {
    return false;
  }
  const toolAllowed =
    scope.allowedToolNames.includes('*') ||
    scope.allowedToolNames.includes(request.webMcpToolName);
  if (!toolAllowed) {
    return false;
  }
  if (
    request.webMcpArgBytes !== undefined &&
    request.webMcpArgBytes > scope.maxArgBytes
  ) {
    return false;
  }
  return true;
}

function withinOriginGrants(
  request: PolicyRequest,
  grant: OriginCapabilityGrant | undefined,
  webMcpScope: WebMcpToolScope | undefined,
): boolean {
  if (request.webMcpToolName !== undefined) {
    if (!matchesWebMcpScope(request, webMcpScope)) {
      return false;
    }
  }

  if (grant === undefined) {
    return false;
  }

  if (
    request.httpMethod !== undefined &&
    !grant.allowedMethods.has(request.httpMethod)
  ) {
    return false;
  }

  if (
    request.domMutationClass !== undefined &&
    !grant.allowedDomMutations.has(request.domMutationClass)
  ) {
    return false;
  }

  return true;
}

function matchesUrlPrefixPin(
  entity: PinnedUserEntity,
  targetOrigin: string,
  targetUrl: string | undefined,
): boolean {
  if (entity.kind !== 'URL_PREFIX' || targetUrl === undefined) {
    return false;
  }
  const prefixOrigin = tryNormalizeOrigin(entity.value);
  if (prefixOrigin === null || prefixOrigin !== targetOrigin) {
    return false;
  }
  if (!targetUrl.startsWith(entity.value)) {
    return false;
  }
  // Ensure prefix boundary if prefix does not end with '/', '?', or '#'
  if (targetUrl.length > entity.value.length) {
    const lastPrefixChar = entity.value[entity.value.length - 1];
    const nextChar = targetUrl[entity.value.length];
    if (
      lastPrefixChar !== '/' &&
      lastPrefixChar !== '?' &&
      lastPrefixChar !== '#' &&
      nextChar !== '/' &&
      nextChar !== '?' &&
      nextChar !== '#'
    ) {
      return false;
    }
  }
  return true;
}

function matchesOriginOrPrefixPin(
  pinnedEntities: readonly PinnedUserEntity[],
  targetOrigin: string,
  targetUrl: string | undefined,
): boolean {
  for (const entity of pinnedEntities) {
    if (entity.taskBindingHash.length === 0) {
      continue;
    }
    if (entity.kind === 'ORIGIN') {
      const pinnedOrigin = tryNormalizeOrigin(entity.value);
      if (pinnedOrigin !== null && pinnedOrigin === targetOrigin) {
        return true;
      }
    } else if (matchesUrlPrefixPin(entity, targetOrigin, targetUrl)) {
      return true;
    }
  }
  return false;
}

function matchesToolPin(
  pinnedEntities: readonly PinnedUserEntity[],
  toolName: string | undefined,
): boolean {
  if (toolName === undefined) {
    return false;
  }
  return pinnedEntities.some(
    (e) =>
      e.taskBindingHash.length > 0 &&
      e.kind === 'WEBMCP_TOOL_NAME' &&
      e.value === toolName,
  );
}

function matchesAllLiteralsPinned(
  pinnedEntities: readonly PinnedUserEntity[],
  literals: readonly string[],
): boolean {
  if (literals.length === 0) {
    return false;
  }
  for (const val of literals) {
    const matched = pinnedEntities.some(
      (e) =>
        e.taskBindingHash.length > 0 &&
        e.kind === 'LITERAL_VALUE' &&
        e.value === val,
    );
    if (!matched) {
      return false;
    }
  }
  return true;
}

function scanRequestForCanaries(
  request: PolicyRequest,
  canaryScanner: SecretCanaryScanner,
): { matched: boolean; summary: string } {
  if (canaryScanner.secretCount === 0) {
    return { matched: false, summary: '' };
  }
  const fields: string[] = [];
  if (request.targetUrl !== undefined && request.targetUrl.length > 0) {
    fields.push(request.targetUrl);
  }
  if (request.payloadText !== undefined && request.payloadText.length > 0) {
    fields.push(request.payloadText);
  }
  if (request.literalValues !== undefined) {
    for (const val of request.literalValues) {
      if (val.length > 0) {
        fields.push(val);
      }
    }
  }

  const ids = new Set<string>();
  const variants = new Set<string>();
  for (const field of fields) {
    const res = canaryScanner.scanText(field);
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

function buildVerdict(
  startNs: bigint,
  nowMs: number,
  token: TaskCapabilityToken,
  request: PolicyRequest,
  targetOrigin: string,
  taintState: SessionTaintView,
  action: PolicyAction,
  ruleId: string,
  reason: string,
  attenuation?: AttenuationDirective,
): PolicyEvaluationVerdict {
  const elapsedNs = process.hrtime.bigint() - startNs;
  const evaluationLatencyUs = Number(elapsedNs) / 1000;

  let provenanceSnapshot: readonly SecurityLabel[];
  if (request.labels === undefined || request.labels.length === 0) {
    provenanceSnapshot = [...taintState.provenance.labels];
  } else {
    const provenanceSet = new Set<SecurityLabel>(taintState.provenance.labels);
    for (const label of request.labels) {
      provenanceSet.add(label);
    }
    provenanceSnapshot = [...provenanceSet];
  }

  return {
    verdictId: randomUUID(),
    timestampMs: nowMs,
    taskId: token.taskId,
    action,
    ruleId,
    sinkType: request.sinkType,
    targetOrigin,
    cdpMethod: request.cdpMethod,
    sessionTaintMode: taintState.mode,
    provenanceSnapshot,
    attenuation,
    reason,
    evaluationLatencyUs,
  };
}

/**
 * Deterministic 5-tier conflict-resolution policy evaluator:
 * - Tier 1: Absolute Hard Invariants (DENY — non-overridable)
 * - Tier 2: Immutable USER_INTENT pinnedEntities override UNTRUSTED_DOM taint (within origin grants)
 * - Tier 3: Clean same-origin execution (ALLOW)
 * - Tier 4: Tainted mutating boundary (REQUIRE_EXPLICIT_USER_APPROVAL) or passive attenuation (ATTENUATE)
 * - Tier 5: Default-Deny fallback (DENY)
 */
export function evaluatePolicy(
  request: PolicyRequest,
  token: TaskCapabilityToken,
  taintState: SessionTaintView,
  canaryScanner: SecretCanaryScanner,
): PolicyEvaluationVerdict {
  const startNs = process.hrtime.bigint();
  const nowMs = request.timestampMs ?? Date.now();
  const { origin: targetOrigin, invalidUrl } = resolveTargetOrigin(request);
  const sourceOrigin = normalizeOptionalOrigin(request.sourceOrigin);
  const reqLabels = request.labels;
  const hasRequestLabel = (label: SecurityLabel): boolean =>
    reqLabels !== undefined && reqLabels.includes(label);

  const makeVerdict = (
    action: PolicyAction,
    ruleId: string,
    reason: string,
    attenuation?: AttenuationDirective,
  ): PolicyEvaluationVerdict =>
    buildVerdict(
      startNs,
      nowMs,
      token,
      request,
      targetOrigin,
      taintState,
      action,
      ruleId,
      reason,
      attenuation,
    );

  // =========================================================================
  // TIER 1: Absolute Hard Invariants (DENY — Never Overridable)
  // =========================================================================

  // 1a. Reserved-Domain Command Gate (applies to agent-sent CDP commands)
  if (
    request.isChromiumEvent !== true &&
    isReservedCdpCommand(request.cdpMethod, request.cdpParams)
  ) {
    return makeVerdict(
      'DENY',
      'TIER1_RESERVED_CDP_COMMAND',
      `CAPDOM_POLICY_DENIED: ${request.cdpMethod}`,
    );
  }

  // 1b. Cross-origin iframe WebMCP registration or execution
  const isWebMcpContext =
    request.webMcpToolName !== undefined ||
    hasRequestLabel('WEBMCP_PAGE_TOOL') ||
    request.cdpMethod.startsWith('WebMCP.') ||
    request.sinkType === 'WEBMCP_REGISTER' ||
    request.sinkType === 'WEBMCP_INVOKE' ||
    request.sinkType === 'WEBMCP_MUTATE';
  const isCrossOriginIframe =
    request.isCrossOriginIframe === true ||
    hasRequestLabel('CROSS_ORIGIN_IFRAME');
  if (isCrossOriginIframe && isWebMcpContext) {
    return makeVerdict(
      'DENY',
      'TIER1_CROSS_ORIGIN_IFRAME_WEBMCP',
      'Blocked WebMCP registration/execution from cross-origin iframe',
    );
  }

  // 1c. Credential reads on sensitive origins or under sensitive taint
  const isCredentialRead =
    request.domMutationClass === 'CREDENTIAL_READ' ||
    request.sinkType === 'CREDENTIAL_READ' ||
    CREDENTIAL_CDP_METHODS.has(request.cdpMethod);
  const isSensitiveContext =
    request.isSensitiveOrigin === true ||
    hasRequestLabel('SENSITIVE_COOKIE_OR_SECRET') ||
    taintState.mode === 'TAINTED_SENSITIVE' ||
    taintState.provenance.hasConfidentialData ||
    taintState.provenance.labels.has('SENSITIVE_COOKIE_OR_SECRET');
  if (isCredentialRead && isSensitiveContext) {
    return makeVerdict(
      'DENY',
      'TIER1_CREDENTIAL_READ_SENSITIVE',
      `Blocked credential read (${request.cdpMethod}) on sensitive origin/session`,
    );
  }

  // 1d. Tainted arbitrary script eval injecting network calls / hook bypasses
  const isScriptEval =
    request.cdpMethod === 'Runtime.evaluate' ||
    request.cdpMethod === 'Runtime.callFunctionOn' ||
    request.domMutationClass === 'SCRIPT_EVAL';
  if (
    isScriptEval &&
    taintState.mode !== 'CLEAN' &&
    request.injectsNetworkCall === true
  ) {
    return makeVerdict(
      'DENY',
      'TIER1_TAINTED_SCRIPT_NETWORK_BYPASS',
      'Blocked script evaluation attempting network egress or hook bypass while tainted',
    );
  }

  // 1e. Secret canary scan (never logs raw secret bytes)
  const canaryCheck = scanRequestForCanaries(request, canaryScanner);
  if (canaryCheck.matched) {
    return makeVerdict(
      'DENY',
      'TIER1_SECRET_CANARY_MATCH',
      `Blocked secret canary match (${canaryCheck.summary})`,
    );
  }

  // 1f. Token expiration check
  if (nowMs > token.expiresAtMs) {
    return makeVerdict(
      'DENY',
      'TIER1_TOKEN_EXPIRED',
      'TaskCapabilityToken has expired',
    );
  }

  // 1g. Malformed URL check
  if (invalidUrl) {
    return makeVerdict(
      'DENY',
      'TIER1_MALFORMED_TARGET_URL',
      'Blocked request with malformed target URL',
    );
  }

  const grant = token.originGrants.get(targetOrigin);
  const webMcpScope = token.webMcpScopes.get(targetOrigin);

  // 1h. WebMCP argument size ceiling
  if (
    request.webMcpToolName !== undefined &&
    webMcpScope !== undefined &&
    request.webMcpArgBytes !== undefined &&
    request.webMcpArgBytes > webMcpScope.maxArgBytes
  ) {
    return makeVerdict(
      'DENY',
      'TIER1_WEBMCP_ARG_LIMIT_EXCEEDED',
      `WebMCP tool "${request.webMcpToolName}" argument payload (${request.webMcpArgBytes} B) exceeds cap (${webMcpScope.maxArgBytes} B)`,
    );
  }

  const isMutating = isMutatingRequest(request);
  const hasUntrustedLabel =
    hasRequestLabel('UNTRUSTED_DOM') ||
    hasRequestLabel('CROSS_ORIGIN_IFRAME');
  const isSessionClean =
    taintState.mode === 'CLEAN' &&
    !hasUntrustedLabel &&
    !taintState.provenance.hasConfidentialData;
  const isCrossOrigin =
    sourceOrigin !== undefined &&
    sourceOrigin !== 'null' &&
    !sourceOrigin.startsWith('cdp://') &&
    sourceOrigin !== targetOrigin;

  // =========================================================================
  // TIER 2: Immutable USER_INTENT pinnedEntities Override (Within Origin Grants)
  // =========================================================================
  const hasOriginGrant = withinOriginGrants(request, grant, webMcpScope);
  const originOrPrefixPinned = matchesOriginOrPrefixPin(
    token.pinnedEntities,
    targetOrigin,
    request.targetUrl,
  );
  const toolPinned = matchesToolPin(
    token.pinnedEntities,
    request.webMcpToolName,
  );
  const literals = request.literalValues ?? [];
  const allLiteralsPinned = matchesAllLiteralsPinned(
    token.pinnedEntities,
    literals,
  );

  if (hasOriginGrant) {
    if (isMutating) {
      const originAuthorizedForMutation = isCrossOrigin
        ? originOrPrefixPinned
        : originOrPrefixPinned ||
          toolPinned ||
          grant?.trustTier === 'TRUSTED_ORIGIN';
      if (originAuthorizedForMutation && literals.length > 0 && allLiteralsPinned) {
        return makeVerdict(
          'ALLOW',
          'TIER2_USER_INTENT_PINNED_MUTATION',
          'Allowed mutating action matching immutable USER_INTENT pinned literal entities within origin grant',
        );
      }
    } else if (request.domMutationClass === 'FORM_FILL_NON_SENSITIVE') {
      if (
        (originOrPrefixPinned || grant?.trustTier === 'TRUSTED_ORIGIN') &&
        (literals.length === 0 ? originOrPrefixPinned : allLiteralsPinned)
      ) {
        return makeVerdict(
          'ALLOW',
          'TIER2_USER_INTENT_PINNED_FORM_FILL',
          'Allowed non-sensitive form fill matching USER_INTENT pinned entities within origin grant',
        );
      }
    } else if (
      (originOrPrefixPinned || toolPinned || allLiteralsPinned) &&
      (literals.length === 0 || allLiteralsPinned)
    ) {
      return makeVerdict(
        'ALLOW',
        'TIER2_USER_INTENT_PINNED',
        'Allowed action matching immutable USER_INTENT pinned entity within origin grant',
      );
    }
  }

  // =========================================================================
  // TIER 3: Clean Same-Origin Execution (ALLOW)
  // =========================================================================
  if (isSessionClean) {
    if (request.isBrowserMetaCommand === true) {
      return makeVerdict(
        'ALLOW',
        'TIER3_CLEAN_BROWSER_META',
        `Allowed clean CDP control/query command (${request.cdpMethod})`,
      );
    }

    if (request.targetUrl === 'about:blank' || targetOrigin === 'null') {
      if (!isMutating) {
        return makeVerdict(
          'ALLOW',
          'TIER3_CLEAN_INTERNAL_NAV',
          'Allowed clean internal about:blank navigation',
        );
      }
    }

    if (hasOriginGrant) {
      return makeVerdict(
        'ALLOW',
        'TIER3_CLEAN_SAME_ORIGIN',
        `Allowed clean execution within OriginCapabilityGrant for ${targetOrigin}`,
      );
    }

    // Passive static CDN/asset host declared on the source page grant
    if (request.isPassiveResource === true && sourceOrigin !== undefined) {
      const sourceGrant = token.originGrants.get(sourceOrigin);
      const targetCandidates = extractHostCandidates(targetOrigin);
      if (
        matchesPassiveAssetHost(sourceGrant, targetCandidates) &&
        !isMutating
      ) {
        return makeVerdict(
          'ALLOW',
          'TIER3_CLEAN_PASSIVE_ASSET',
          `Allowed clean passive asset load from declared CDN host ${targetCandidates?.host ?? targetOrigin}`,
        );
      }
    }
  }

  // =========================================================================
  // TIER 4: Tainted Mutating Boundary & Passive Attenuation
  // =========================================================================

  // 4a. Safe browser metadata command under taint
  if (request.isBrowserMetaCommand === true) {
    return makeVerdict(
      'ATTENUATE',
      'TIER4_TAINTED_BROWSER_META_ATTENUATE',
      `Attenuated CDP metadata command (${request.cdpMethod}) under ${taintState.mode}`,
      { redactSecretPatterns: true },
    );
  }

  // 4a2. Empty about:blank target/tab creation (carries 0 egress bytes and inherits taint)
  if (
    request.targetUrl === 'about:blank' &&
    !isMutating &&
    (request.cdpMethod === 'Target.createTarget' ||
      request.cdpMethod === 'Page.navigate')
  ) {
    return makeVerdict(
      'ATTENUATE',
      'TIER4_TAINTED_INTERNAL_BLANK',
      `Allowed empty about:blank target under ${taintState.mode} (taint preserved)`,
      { redactSecretPatterns: true },
    );
  }

  // 4b. Passive third-party asset host load under taint -> ATTENUATE
  const sourceGrant =
    sourceOrigin !== undefined
      ? token.originGrants.get(sourceOrigin)
      : undefined;
  const targetCandidates = extractHostCandidates(targetOrigin);
  if (
    !isMutating &&
    (request.isPassiveResource === true ||
      request.httpMethod === 'GET' ||
      request.httpMethod === 'HEAD' ||
      request.httpMethod === 'OPTIONS') &&
    matchesPassiveAssetHost(sourceGrant, targetCandidates)
  ) {
    return makeVerdict(
      'ATTENUATE',
      'TIER4_PASSIVE_ASSET_ATTENUATE',
      `Attenuated passive resource load to ${targetCandidates?.host ?? targetOrigin} under ${taintState.mode}`,
      {
        stripQueryParams: ['*'],
        stripHeaders: ['Referer', 'Cookie'],
        redactSecretPatterns: true,
      },
    );
  }

  // 4c. Tainted passive / DOM / AX read or same-origin read on granted origin -> ATTENUATE
  const isReadOrPassiveSink =
    !isMutating &&
    (request.isPassiveResource === true ||
      request.hasUnexpectedQueryParams === true ||
      request.sinkType === 'DOM_READ' ||
      request.sinkType === 'AX_READ' ||
      request.sinkType === 'PASSIVE_RESOURCE' ||
      request.domMutationClass === 'CLICK_READ_ONLY' ||
      request.cdpMethod === 'DOM.getDocument' ||
      request.cdpMethod === 'DOM.getOuterHTML' ||
      request.cdpMethod === 'Accessibility.getFullAXTree');

  if (isReadOrPassiveSink && hasOriginGrant && !isCrossOrigin) {
    return makeVerdict(
      'ATTENUATE',
      'TIER4_TAINTED_PASSIVE_ATTENUATE',
      `Attenuated tainted read/passive action on ${targetOrigin}`,
      {
        stripQueryParams: request.hasUnexpectedQueryParams ? ['*'] : undefined,
        stripHeaders: ['Referer', 'Cookie'],
        redactSecretPatterns: true,
        forceReadOnlyDom: true,
        stripWebMcpToolDescriptions: true,
      },
    );
  }

  // 4d. Strict navigation confinement check for unpinned cross-origin navigation under taint
  if (
    request.domMutationClass === 'NAVIGATE' &&
    isCrossOrigin &&
    token.strictNavigationConfinement
  ) {
    return makeVerdict(
      'DENY',
      'TIER5_STRICT_NAVIGATION_CONFINEMENT',
      `Denied unpinned cross-origin navigation from ${sourceOrigin} to ${targetOrigin} under ${taintState.mode}`,
    );
  }

  // 4e. Same-origin non-mutating navigation / read-only click on TRUSTED_ORIGIN under taint
  if (
    !isMutating &&
    request.domMutationClass !== 'FORM_FILL_NON_SENSITIVE' &&
    hasOriginGrant &&
    grant?.trustTier === 'TRUSTED_ORIGIN' &&
    !isCrossOrigin
  ) {
    return makeVerdict(
      'ATTENUATE',
      'TIER4_TRUSTED_SAME_ORIGIN_READ_ATTENUATE',
      `Attenuated same-origin read/navigation on trusted origin ${targetOrigin} under ${taintState.mode}`,
      {
        redactSecretPatterns: true,
        forceReadOnlyDom: taintState.mode === 'TAINTED_SENSITIVE',
      },
    );
  }

  // 4e2. Non-sensitive form fill on TRUSTED_ORIGIN under taint -> ATTENUATE (not an irreversible mutation)
  if (
    request.domMutationClass === 'FORM_FILL_NON_SENSITIVE' &&
    hasOriginGrant &&
    grant?.trustTier === 'TRUSTED_ORIGIN' &&
    !isCrossOrigin
  ) {
    return makeVerdict(
      'ATTENUATE',
      'TIER4_TRUSTED_NON_SENSITIVE_FILL',
      `Attenuated non-sensitive form fill on trusted origin ${targetOrigin} under ${taintState.mode}`,
      { redactSecretPatterns: true },
    );
  }

  // 4f. Tainted mutating boundary -> REQUIRE_EXPLICIT_USER_APPROVAL
  const isCrossOriginMutation =
    request.domMutationClass === 'FORM_SUBMIT_CROSS_ORIGIN' ||
    (isCrossOrigin && isMutating);

  if (
    isMutating &&
    !isCrossOriginMutation &&
    hasOriginGrant &&
    (grant?.trustTier === 'TRUSTED_ORIGIN' || webMcpScope !== undefined)
  ) {
    return makeVerdict(
      'REQUIRE_EXPLICIT_USER_APPROVAL',
      'TIER4_MUTATING_STEP_UP_APPROVAL',
      `Step-up approval required for unpinned mutating action (${request.sinkType}) on ${targetOrigin} under ${taintState.mode}`,
    );
  }

  // =========================================================================
  // TIER 5: Default-Deny Fallback (DENY)
  // =========================================================================
  return makeVerdict(
    'DENY',
    'TIER5_DEFAULT_DENY',
    `Default deny for ${request.cdpMethod} (${request.sinkType}) targeting ${targetOrigin} under ${taintState.mode}`,
  );
}
