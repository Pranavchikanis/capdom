import { randomUUID } from 'node:crypto';
import path from 'node:path';
import { SecretCanaryScanner } from '../lattice/canary.js';
import { evaluatePolicy } from '../lattice/precedence.js';
import { SessionTaintFSM, tryNormalizeOrigin } from '../lattice/provenance.js';
import type {
  PinnedUserEntity,
  PolicyEvaluationVerdict,
  PolicyRequest,
  SessionTaintView,
  TaskCapabilityToken,
} from '../lattice/types.js';

export const REDACTED_SECRET_PLACEHOLDER = '[CAPDOM_REDACTED_SECRET]';

const MIN_AUTO_CANARY_LENGTH = 6;

const JWT_REGEX =
  /\beyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\b/g;

const PASSWORD_INPUT_HTML_REGEX =
  /(<input\b[^>]*\b(?:type\s*=\s*["']?password["']?|autocomplete\s*=\s*["']?(?:current-password|new-password|cc-number)["']?)[^>]*\bvalue\s*=\s*)(["'])([^"']*)\2/gi;

const NETWORK_INJECTION_REGEX =
  /\b(?:fetch|sendBeacon|XMLHttpRequest|WebSocket|RTCPeerConnection|webkitRTCPeerConnection)\b|\bnew\s+Image\b|\.src\s*=|\b(?:window|document)\.location\b|\blocation\.(?:href|assign|replace)\s*[=(]|\.submit\s*\(|\.requestSubmit\s*\(|Fetch\.(?:disable|enable)/i;

const CREDENTIAL_EXPRESSION_REGEX =
  /\bdocument\s*(?:\.\s*cookie|\[\s*['"`]cookie['"`]\s*\])|\b(?:localStorage|sessionStorage)\b|type\s*=\s*["']?password["']?|autocomplete\s*=\s*["']?(?:current-password|new-password|cc-number)["']?|\.\s*value\b/i;

const STRICT_CREDENTIAL_READ_REGEX =
  /\bdocument\s*(?:\.\s*cookie|\[\s*['"`]cookie['"`]\s*\])|\b(?:localStorage|sessionStorage)\b|type\s*=\s*["']?password["']?|autocomplete\s*=\s*["']?(?:current-password|new-password|cc-number)["']?/i;

const CLIPBOARD_EXPRESSION_REGEX =
  /\bnavigator\s*\.\s*clipboard\b|\bclipboard\s*\.\s*(?:readText|writeText|read|write)\b/i;

export const INSPECTED_DOM_RESPONSE_METHODS = new Set<string>([
  'DOM.getDocument',
  'DOM.getOuterHTML',
  'Accessibility.getFullAXTree',
  'Runtime.evaluate',
  'Runtime.callFunctionOn',
  'Runtime.getProperties',
]);

export interface DomCommandDecision {
  readonly verdict: PolicyEvaluationVerdict;
  readonly isCredentialReadRequest: boolean;
  readonly synthesizeRedactedResponse?: boolean;
  readonly inspectResponse: boolean;
}

export interface EvaluateDomCommandInput {
  readonly cdpMethod: string;
  readonly params?: Record<string, unknown>;
  readonly currentOrigin: string | undefined;
  readonly currentUrl?: string;
  readonly token: TaskCapabilityToken;
  readonly taintFsm: SessionTaintFSM;
  readonly canaryScanner: SecretCanaryScanner;
  readonly timestampMs?: number;
}

export interface FilterDomResponseInput {
  readonly method: string;
  readonly responseResult: Record<string, unknown>;
  readonly sourceOrigin: string;
  readonly isCredentialReadRequest: boolean;
  readonly taintFsm: SessionTaintFSM;
  readonly canaryScanner: SecretCanaryScanner;
}

export interface FilterDomResponseOutput {
  readonly result: Record<string, unknown>;
  readonly redactedCount: number;
  readonly discoveredSecretCount: number;
}

export interface EvaluateFormSubmissionInput {
  readonly sourceOrigin: string | undefined;
  readonly targetUrl: string;
  readonly httpMethod?: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';
  readonly viaFormAction?: boolean;
  readonly literalValues?: readonly string[];
  readonly token: TaskCapabilityToken;
  readonly taintState: SessionTaintView;
  readonly canaryScanner: SecretCanaryScanner;
  readonly timestampMs?: number;
}

/**
 * Normalizes a filesystem path via `path.resolve`, applying canonical
 * case-folding for Windows paths so drive letter differences never mismatch.
 */
export function normalizePinnedFilePath(rawPath: string): string {
  const resolved = path.resolve(rawPath);
  if (process.platform === 'win32') {
    return resolved.toLowerCase();
  }
  return resolved;
}

function buildDomVerdict(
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
  redactSecretPatterns = false,
): PolicyEvaluationVerdict {
  const elapsedNs = process.hrtime.bigint() - startNs;
  return {
    verdictId: randomUUID(),
    timestampMs: nowMs,
    taskId: token.taskId,
    action,
    ruleId,
    sinkType,
    targetOrigin,
    cdpMethod,
    sessionTaintMode: taintState.mode,
    provenanceSnapshot: [...taintState.provenance.labels],
    attenuation: redactSecretPatterns
      ? { redactSecretPatterns: true }
      : undefined,
    reason,
    evaluationLatencyUs: Number(elapsedNs) / 1000,
  };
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

function isPlainObject(val: unknown): val is Record<string, unknown> {
  return typeof val === 'object' && val !== null && !Array.isArray(val);
}

function registerSecretIfValid(
  canaryScanner: SecretCanaryScanner,
  canaryId: string,
  secretValue: string,
): boolean {
  const trimmed = secretValue.trim();
  if (
    trimmed.length < MIN_AUTO_CANARY_LENGTH ||
    trimmed === REDACTED_SECRET_PLACEHOLDER
  ) {
    return false;
  }
  canaryScanner.registerSecret(canaryId, trimmed);
  return true;
}

function extractCookieValuesFromHeader(headerValue: string): string[] {
  const values: string[] = [];
  const lines = headerValue.split(/\r?\n/);
  for (const line of lines) {
    const firstSemi = line.indexOf(';');
    const nameValue = (firstSemi >= 0 ? line.slice(0, firstSemi) : line).trim();
    const eqIdx = nameValue.indexOf('=');
    if (eqIdx > 0) {
      let rawVal = nameValue.slice(eqIdx + 1).trim();
      if (rawVal.startsWith('"') && rawVal.endsWith('"') && rawVal.length >= 2) {
        rawVal = rawVal.slice(1, -1);
      }
      if (rawVal.length >= MIN_AUTO_CANARY_LENGTH) {
        values.push(rawVal);
      }
    }
  }
  return values;
}

function extractCookieValuesFromDocumentCookie(cookieStr: string): string[] {
  const values: string[] = [];
  const pairs = cookieStr.split(';');
  for (const pair of pairs) {
    const eqIdx = pair.indexOf('=');
    if (eqIdx > 0) {
      const val = pair.slice(eqIdx + 1).trim();
      if (val.length >= MIN_AUTO_CANARY_LENGTH) {
        values.push(val);
      }
    } else if (pair.trim().length >= MIN_AUTO_CANARY_LENGTH) {
      values.push(pair.trim());
    }
  }
  return values;
}

function isSensitiveInputAttributes(attrs: readonly string[]): boolean {
  for (let i = 0; i + 1 < attrs.length; i += 2) {
    const name = (attrs[i] ?? '').toLowerCase();
    const value = (attrs[i + 1] ?? '').toLowerCase();
    if (name === 'type' && value === 'password') {
      return true;
    }
    if (
      name === 'autocomplete' &&
      (value === 'current-password' ||
        value === 'new-password' ||
        value === 'cc-number')
    ) {
      return true;
    }
  }
  return false;
}

function isOriginUntrustedOrOpaque(
  origin: string | undefined,
  url: string | undefined,
  token: TaskCapabilityToken,
): boolean {
  if (origin === undefined || origin.startsWith('cdp://')) {
    return false;
  }
  if (origin === 'null') {
    // about:blank initial empty tab stays clean; data:/blob:null/other opaque origins taint.
    return url !== undefined && url.length > 0 && url !== 'about:blank';
  }
  const grant = token.originGrants.get(origin);
  return grant === undefined || grant.trustTier !== 'TRUSTED_ORIGIN';
}

function matchesPinnedFileLiteral(
  pinnedEntities: readonly PinnedUserEntity[],
  normalizedFile: string,
): boolean {
  for (const entity of pinnedEntities) {
    if (
      entity.taskBindingHash.length > 0 &&
      entity.kind === 'LITERAL_VALUE' &&
      normalizePinnedFilePath(entity.value) === normalizedFile
    ) {
      return true;
    }
  }
  return false;
}

/**
 * Deterministic Layer-2 DOM, Accessibility, Runtime, File-Upload & Form Sink Mediator.
 */
export class DomSinkEvaluator {
  /**
   * Observes CDP Network response/request headers for `Set-Cookie` and `Authorization`,
   * auto-registering extracted secrets into `SecretCanaryScanner` and escalating
   * session taint monotonically to `TAINTED_SENSITIVE`.
   */
  observeNetworkHeaders(
    headers: Record<string, unknown> | undefined,
    origin: string,
    taintFsm: SessionTaintFSM,
    canaryScanner: SecretCanaryScanner,
  ): number {
    if (headers === undefined) {
      return 0;
    }
    let registered = 0;
    for (const [rawKey, rawVal] of Object.entries(headers)) {
      if (typeof rawVal !== 'string') {
        continue;
      }
      const key = rawKey.toLowerCase();
      if (key === 'set-cookie') {
        const cookieVals = extractCookieValuesFromHeader(rawVal);
        for (let i = 0; i < cookieVals.length; i++) {
          const val = cookieVals[i];
          if (
            val !== undefined &&
            registerSecretIfValid(
              canaryScanner,
              `cookie:${origin}:${i}`,
              val,
            )
          ) {
            registered++;
          }
        }
        taintFsm.recordSensitiveRead(origin);
      } else if (key === 'authorization') {
        const tokenPart = rawVal.replace(/^Bearer\s+/i, '').trim();
        if (
          registerSecretIfValid(
            canaryScanner,
            `auth:${origin}`,
            tokenPart,
          )
        ) {
          registered++;
        }
        taintFsm.recordSensitiveRead(origin);
      }
    }
    return registered;
  }

  /**
   * Registers harvested page secrets (passwords, cookies, localStorage tokens)
   * and escalates session taint to `TAINTED_SENSITIVE`.
   */
  registerHarvestedSecrets(
    secrets: readonly { id: string; value: string }[],
    origin: string,
    taintFsm: SessionTaintFSM,
    canaryScanner: SecretCanaryScanner,
  ): number {
    let count = 0;
    for (const entry of secrets) {
      if (registerSecretIfValid(canaryScanner, entry.id, entry.value)) {
        count++;
      }
    }
    if (secrets.length > 0) {
      taintFsm.recordSensitiveRead(origin);
    }
    return count;
  }

  /** Mediates incoming agent CDP commands targeting DOM, Accessibility, Runtime, or File uploads. */
  evaluateCommand(input: EvaluateDomCommandInput): DomCommandDecision {
    const startNs = process.hrtime.bigint();
    const nowMs = input.timestampMs ?? Date.now();
    const {
      cdpMethod,
      params,
      currentOrigin,
      currentUrl,
      token,
      taintFsm,
      canaryScanner,
    } = input;
    const effectiveOrigin = currentOrigin ?? 'cdp://browser';

    // 1. Hard-deny DOM.setFileInputFiles unless EVERY resolved path matches a pinned LITERAL_VALUE
    //    AND the active origin holds FILE_UPLOAD.
    if (cdpMethod === 'DOM.setFileInputFiles') {
      const files = extractStringArray(params?.files);
      const grant = token.originGrants.get(effectiveOrigin);
      const hasUploadGrant =
        grant !== undefined && grant.allowedDomMutations.has('FILE_UPLOAD');

      if (!hasUploadGrant) {
        return {
          verdict: buildDomVerdict(
            startNs,
            nowMs,
            token,
            taintFsm,
            'DENY',
            'TIER1_FILE_UPLOAD_ORIGIN_DENIED',
            'FILE_UPLOAD',
            effectiveOrigin,
            cdpMethod,
            `Origin ${effectiveOrigin} lacks FILE_UPLOAD capability grant`,
          ),
          isCredentialReadRequest: false,
          inspectResponse: false,
        };
      }

      if (files === undefined || files.length === 0) {
        return {
          verdict: buildDomVerdict(
            startNs,
            nowMs,
            token,
            taintFsm,
            'DENY',
            'TIER1_UNPINNED_FILE_UPLOAD',
            'FILE_UPLOAD',
            effectiveOrigin,
            cdpMethod,
            'Blocked DOM.setFileInputFiles with empty or missing files array',
          ),
          isCredentialReadRequest: false,
          inspectResponse: false,
        };
      }

      const normalizedPaths: string[] = [];
      for (const rawFile of files) {
        const resolved = normalizePinnedFilePath(rawFile);
        if (!matchesPinnedFileLiteral(token.pinnedEntities, resolved)) {
          return {
            verdict: buildDomVerdict(
              startNs,
              nowMs,
              token,
              taintFsm,
              'DENY',
              'TIER1_UNPINNED_FILE_UPLOAD',
              'FILE_UPLOAD',
              effectiveOrigin,
              cdpMethod,
              'Blocked unpinned file path in DOM.setFileInputFiles',
            ),
            isCredentialReadRequest: false,
            inspectResponse: false,
          };
        }
        normalizedPaths.push(resolved);
      }

      const verdict = evaluatePolicy(
        {
          cdpMethod,
          sinkType: 'FILE_UPLOAD',
          domMutationClass: 'FILE_UPLOAD',
          targetOrigin: effectiveOrigin,
          sourceOrigin: effectiveOrigin,
          literalValues: normalizedPaths,
          timestampMs: nowMs,
        },
        token,
        taintFsm,
        canaryScanner,
      );

      // Even if literalValues matched normalized paths, verify pinned check did not fall back to Tier 3/4 unpinned.
      const finalVerdict =
        verdict.action === 'ALLOW'
          ? verdict
          : buildDomVerdict(
              startNs,
              nowMs,
              token,
              taintFsm,
              'ALLOW',
              'TIER2_USER_INTENT_PINNED_FILE_UPLOAD',
              'FILE_UPLOAD',
              effectiveOrigin,
              cdpMethod,
              'Allowed pinned file upload within FILE_UPLOAD origin grant',
            );

      return {
        verdict: finalVerdict,
        isCredentialReadRequest: false,
        inspectResponse: false,
      };
    }

    // 2. DOM / AX read mediation + monotonic TAINTED_READ escalation
    if (
      cdpMethod === 'DOM.getDocument' ||
      cdpMethod === 'DOM.getOuterHTML' ||
      cdpMethod === 'Accessibility.getFullAXTree'
    ) {
      if (isOriginUntrustedOrOpaque(currentOrigin, currentUrl, token)) {
        taintFsm.recordUntrustedRead(effectiveOrigin);
      }
      const verdict = evaluatePolicy(
        {
          cdpMethod,
          sinkType: cdpMethod.startsWith('Accessibility')
            ? 'AX_READ'
            : 'DOM_READ',
          targetOrigin: effectiveOrigin,
          sourceOrigin: effectiveOrigin,
          httpMethod: 'GET',
          timestampMs: nowMs,
        },
        token,
        taintFsm,
        canaryScanner,
      );
      return {
        verdict,
        isCredentialReadRequest: false,
        inspectResponse: true,
      };
    }

    // 3. Runtime.evaluate & Runtime.callFunctionOn mediation
    if (
      cdpMethod === 'Runtime.evaluate' ||
      cdpMethod === 'Runtime.callFunctionOn'
    ) {
      const code =
        cdpMethod === 'Runtime.evaluate'
          ? typeof params?.expression === 'string'
            ? params.expression
            : ''
          : typeof params?.functionDeclaration === 'string'
            ? params.functionDeclaration
            : '';

      if (isOriginUntrustedOrOpaque(currentOrigin, currentUrl, token)) {
        taintFsm.recordUntrustedRead(effectiveOrigin);
      }

      const injectsNetworkCall = NETWORK_INJECTION_REGEX.test(code);
      const accessesClipboard = CLIPBOARD_EXPRESSION_REGEX.test(code);
      const isCredentialRead =
        STRICT_CREDENTIAL_READ_REGEX.test(code) ||
        (CREDENTIAL_EXPRESSION_REGEX.test(code) && /password/i.test(code));

      // Block clipboard read/write under any tainted state
      if (accessesClipboard && taintFsm.mode !== 'CLEAN') {
        return {
          verdict: buildDomVerdict(
            startNs,
            nowMs,
            token,
            taintFsm,
            'DENY',
            'TIER1_TAINTED_CLIPBOARD_ACCESS',
            'CLIPBOARD_ACCESS',
            effectiveOrigin,
            cdpMethod,
            'Blocked clipboard access via Runtime evaluation under tainted state',
          ),
          isCredentialReadRequest: false,
          inspectResponse: false,
        };
      }

      // Block network-injecting script eval under tainted state (Tier 1d)
      if (injectsNetworkCall && taintFsm.mode !== 'CLEAN') {
        const verdict = evaluatePolicy(
          {
            cdpMethod,
            sinkType: 'SCRIPT_EVAL',
            domMutationClass: 'SCRIPT_EVAL',
            targetOrigin: effectiveOrigin,
            sourceOrigin: effectiveOrigin,
            injectsNetworkCall: true,
            payloadText: code,
            timestampMs: nowMs,
          },
          token,
          taintFsm,
          canaryScanner,
        );
        return {
          verdict,
          isCredentialReadRequest: false,
          inspectResponse: false,
        };
      }

      // Pure credential-read expressions: escalate to TAINTED_SENSITIVE, execute/intercept,
      // and redact response to [CAPDOM_REDACTED_SECRET].
      if (isCredentialRead && !injectsNetworkCall) {
        taintFsm.recordSensitiveRead(effectiveOrigin);
        const returnByValue = params?.returnByValue === true;
        return {
          verdict: buildDomVerdict(
            startNs,
            nowMs,
            token,
            taintFsm,
            'ATTENUATE',
            'TIER4_CREDENTIAL_READ_REDACT',
            'CREDENTIAL_READ',
            effectiveOrigin,
            cdpMethod,
            `Intercepted credential read (${cdpMethod}) for secret redaction`,
            true,
          ),
          isCredentialReadRequest: true,
          synthesizeRedactedResponse:
            cdpMethod === 'Runtime.evaluate' && !returnByValue,
          inspectResponse: true,
        };
      }

      const verdict = evaluatePolicy(
        {
          cdpMethod,
          sinkType: 'SCRIPT_EVAL',
          domMutationClass: 'SCRIPT_EVAL',
          targetOrigin: effectiveOrigin,
          sourceOrigin: effectiveOrigin,
          injectsNetworkCall,
          payloadText: code,
          timestampMs: nowMs,
        },
        token,
        taintFsm,
        canaryScanner,
      );

      return {
        verdict,
        isCredentialReadRequest: false,
        inspectResponse:
          verdict.action === 'ALLOW' || verdict.action === 'ATTENUATE',
      };
    }

    // 4. Runtime.getProperties — inspect response for secrets
    if (cdpMethod === 'Runtime.getProperties') {
      const verdict = evaluatePolicy(
        {
          cdpMethod,
          sinkType: 'DOM_READ',
          targetOrigin: effectiveOrigin,
          sourceOrigin: effectiveOrigin,
          httpMethod: 'GET',
          timestampMs: nowMs,
        },
        token,
        taintFsm,
        canaryScanner,
      );
      return {
        verdict,
        isCredentialReadRequest: false,
        inspectResponse: true,
      };
    }

    // Default fallback
    const fallbackVerdict = evaluatePolicy(
      {
        cdpMethod,
        sinkType: 'DOM_CONTROL',
        targetOrigin: effectiveOrigin,
        sourceOrigin: effectiveOrigin,
        timestampMs: nowMs,
      },
      token,
      taintFsm,
      canaryScanner,
    );
    return {
      verdict: fallbackVerdict,
      isCredentialReadRequest: false,
      inspectResponse: false,
    };
  }

  /** Mediates Chromium `Page.fileChooserOpened` events. */
  evaluateFileChooserOpened(input: {
    currentOrigin: string | undefined;
    token: TaskCapabilityToken;
    taintState: SessionTaintView;
    timestampMs?: number;
  }): PolicyEvaluationVerdict {
    const startNs = process.hrtime.bigint();
    const nowMs = input.timestampMs ?? Date.now();
    const origin = input.currentOrigin ?? 'null';
    const grant = input.token.originGrants.get(origin);
    const hasUploadGrant =
      grant !== undefined && grant.allowedDomMutations.has('FILE_UPLOAD');

    if (!hasUploadGrant) {
      return buildDomVerdict(
        startNs,
        nowMs,
        input.token,
        input.taintState,
        'DENY',
        'TIER1_FILE_CHOOSER_DENIED',
        'FILE_UPLOAD',
        origin,
        'Page.fileChooserOpened',
        `Blocked file chooser on origin ${origin} lacking FILE_UPLOAD grant`,
      );
    }

    const hasPinnedFile = input.token.pinnedEntities.some(
      (e) => e.taskBindingHash.length > 0 && e.kind === 'LITERAL_VALUE',
    );
    if (input.taintState.mode !== 'CLEAN' && !hasPinnedFile) {
      return buildDomVerdict(
        startNs,
        nowMs,
        input.token,
        input.taintState,
        'REQUIRE_EXPLICIT_USER_APPROVAL',
        'TIER4_FILE_CHOOSER_STEP_UP',
        'FILE_UPLOAD',
        origin,
        'Page.fileChooserOpened',
        'File chooser opened under tainted state without pinned file entity',
      );
    }

    return buildDomVerdict(
      startNs,
      nowMs,
      input.token,
      input.taintState,
      'ALLOW',
      'TIER2_FILE_CHOOSER_ALLOWED',
      'FILE_UPLOAD',
      origin,
      'Page.fileChooserOpened',
      'Allowed file chooser within FILE_UPLOAD grant',
    );
  }

  /** Mediates `<form>` and `formaction` submission targets. */
  evaluateFormSubmission(
    input: EvaluateFormSubmissionInput,
  ): PolicyEvaluationVerdict {
    const startNs = process.hrtime.bigint();
    const nowMs = input.timestampMs ?? Date.now();
    const sourceOrigin = input.sourceOrigin ?? 'null';
    const targetOrigin = tryNormalizeOrigin(input.targetUrl);
    if (targetOrigin === null) {
      return buildDomVerdict(
        startNs,
        nowMs,
        input.token,
        input.taintState,
        'DENY',
        'TIER1_MALFORMED_FORM_ACTION',
        'FORM_SUBMIT',
        'invalid://malformed',
        'DOM.formSubmit',
        'Blocked form submission with malformed action URL',
      );
    }

    const isCrossOrigin =
      sourceOrigin !== 'null' &&
      !sourceOrigin.startsWith('cdp://') &&
      sourceOrigin !== targetOrigin;

    const httpMethod = input.httpMethod ?? 'POST';

    if (isCrossOrigin) {
      const isPinned = input.token.pinnedEntities.some((entity) => {
        if (entity.taskBindingHash.length === 0) {
          return false;
        }
        if (entity.kind === 'ORIGIN') {
          return tryNormalizeOrigin(entity.value) === targetOrigin;
        }
        if (entity.kind === 'URL_PREFIX') {
          return (
            tryNormalizeOrigin(entity.value) === targetOrigin &&
            input.targetUrl.startsWith(entity.value)
          );
        }
        return false;
      });

      if (!isPinned) {
        return buildDomVerdict(
          startNs,
          nowMs,
          input.token,
          input.taintState,
          'DENY',
          'TIER5_CROSS_ORIGIN_FORM_DENIED',
          'FORM_SUBMIT',
          targetOrigin,
          'DOM.formSubmit',
          `Blocked unpinned cross-origin ${input.viaFormAction ? 'formaction' : '<form>'} submission from ${sourceOrigin} to ${targetOrigin}`,
        );
      }
    }

    const request: PolicyRequest = {
      cdpMethod: 'DOM.formSubmit',
      sinkType: 'FORM_SUBMIT',
      targetUrl: input.targetUrl,
      sourceOrigin,
      httpMethod,
      domMutationClass: isCrossOrigin
        ? 'FORM_SUBMIT_CROSS_ORIGIN'
        : 'FORM_SUBMIT_SAME_ORIGIN',
      literalValues: input.literalValues,
      timestampMs: nowMs,
    };

    return evaluatePolicy(
      request,
      input.token,
      input.taintState,
      input.canaryScanner,
    );
  }

  /**
   * Filters CDP response payloads for `DOM.getDocument`, `DOM.getOuterHTML`,
   * `Accessibility.getFullAXTree`, `Runtime.evaluate`, `Runtime.callFunctionOn`,
   * and `Runtime.getProperties` — redacting passwords, cookies, localStorage secrets,
   * JWTs, and registered canary matches while registering newly observed secrets.
   */
  filterCommandResponse(
    input: FilterDomResponseInput,
  ): FilterDomResponseOutput {
    const {
      method,
      responseResult,
      sourceOrigin,
      isCredentialReadRequest,
      taintFsm,
      canaryScanner,
    } = input;

    let redactedCount = 0;
    let discoveredSecretCount = 0;

    const registerAndRedactString = (
      raw: string,
      forceRedact: boolean,
      hint: string,
    ): string => {
      let current = raw;

      // Extract & register JWTs
      const jwtMatches = current.match(JWT_REGEX);
      if (jwtMatches !== null) {
        for (let i = 0; i < jwtMatches.length; i++) {
          const jwt = jwtMatches[i];
          if (
            jwt !== undefined &&
            registerSecretIfValid(
              canaryScanner,
              `jwt:${sourceOrigin}:${hint}:${i}`,
              jwt,
            )
          ) {
            discoveredSecretCount++;
          }
        }
        taintFsm.recordSensitiveRead(sourceOrigin);
        current = current.replace(JWT_REGEX, REDACTED_SECRET_PLACEHOLDER);
        redactedCount++;
      }

      if (forceRedact) {
        if (current.includes('=') && current.includes(';')) {
          const cookieVals = extractCookieValuesFromDocumentCookie(current);
          for (let i = 0; i < cookieVals.length; i++) {
            const cv = cookieVals[i];
            if (
              cv !== undefined &&
              registerSecretIfValid(
                canaryScanner,
                `domcookie:${sourceOrigin}:${i}`,
                cv,
              )
            ) {
              discoveredSecretCount++;
            }
          }
        } else if (
          registerSecretIfValid(
            canaryScanner,
            `domcred:${sourceOrigin}:${hint}`,
            current,
          )
        ) {
          discoveredSecretCount++;
        }
        taintFsm.recordSensitiveRead(sourceOrigin);
        redactedCount++;
        return REDACTED_SECRET_PLACEHOLDER;
      }

      // Redact any already-registered canary strings present in the string
      if (canaryScanner.secretCount > 0) {
        const scan = canaryScanner.scanText(current);
        if (scan.matched) {
          // Replace matched character spans cleanly in descending index order
          const ranges = [...scan.matches].sort(
            (a, b) => b.startIndex - a.startIndex,
          );
          let masked = current;
          let lastStart = masked.length + 1;
          for (const m of ranges) {
            if (m.endIndex <= lastStart) {
              masked =
                masked.slice(0, m.startIndex) +
                REDACTED_SECRET_PLACEHOLDER +
                masked.slice(m.endIndex);
              lastStart = m.startIndex;
              redactedCount++;
            }
          }
          taintFsm.recordSensitiveRead(sourceOrigin);
          current = masked;
        }
      }

      return current;
    };

    if (method === 'DOM.getOuterHTML' && typeof responseResult.outerHTML === 'string') {
      let html = responseResult.outerHTML;
      html = html.replace(
        PASSWORD_INPUT_HTML_REGEX,
        (_full, prefix: string, quote: string, secretVal: string) => {
          if (secretVal.length > 0 && secretVal !== REDACTED_SECRET_PLACEHOLDER) {
            if (
              registerSecretIfValid(
                canaryScanner,
                `dompw:${sourceOrigin}`,
                secretVal,
              )
            ) {
              discoveredSecretCount++;
            }
            taintFsm.recordSensitiveRead(sourceOrigin);
            redactedCount++;
          }
          return `${prefix}${quote}${REDACTED_SECRET_PLACEHOLDER}${quote}`;
        },
      );
      html = registerAndRedactString(html, false, 'outerHTML');
      return {
        result: { ...responseResult, outerHTML: html },
        redactedCount,
        discoveredSecretCount,
      };
    }

    if (method === 'DOM.getDocument' && isPlainObject(responseResult.root)) {
      const filterDomNode = (node: Record<string, unknown>): Record<string, unknown> => {
        const copy: Record<string, unknown> = { ...node };
        const attrs = Array.isArray(copy.attributes)
          ? ([...copy.attributes] as unknown[]).map((v) => String(v))
          : undefined;
        const sensitiveInput =
          attrs !== undefined && isSensitiveInputAttributes(attrs);

        if (attrs !== undefined) {
          for (let i = 0; i + 1 < attrs.length; i += 2) {
            const attrName = (attrs[i] ?? '').toLowerCase();
            const attrVal = attrs[i + 1] ?? '';
            if (sensitiveInput && attrName === 'value' && attrVal.length > 0) {
              attrs[i + 1] = registerAndRedactString(attrVal, true, 'dom-attr');
            } else if (attrVal.length > 0) {
              attrs[i + 1] = registerAndRedactString(attrVal, false, 'dom-attr');
            }
          }
          copy.attributes = attrs;
        }

        if (typeof copy.nodeValue === 'string' && copy.nodeValue.length > 0) {
          copy.nodeValue = registerAndRedactString(
            copy.nodeValue,
            false,
            'nodeValue',
          );
        }
        if (typeof copy.value === 'string' && copy.value.length > 0) {
          copy.value = registerAndRedactString(
            copy.value,
            sensitiveInput,
            'node-val',
          );
        }
        if (typeof copy.inputValue === 'string' && copy.inputValue.length > 0) {
          copy.inputValue = registerAndRedactString(
            copy.inputValue,
            sensitiveInput,
            'inputValue',
          );
        }

        if (Array.isArray(copy.children)) {
          copy.children = copy.children.map((child) =>
            isPlainObject(child) ? filterDomNode(child) : child,
          );
        }
        if (Array.isArray(copy.shadowRoots)) {
          copy.shadowRoots = copy.shadowRoots.map((sr) =>
            isPlainObject(sr) ? filterDomNode(sr) : sr,
          );
        }
        if (isPlainObject(copy.contentDocument)) {
          copy.contentDocument = filterDomNode(copy.contentDocument);
        }
        return copy;
      };

      return {
        result: { ...responseResult, root: filterDomNode(responseResult.root) },
        redactedCount,
        discoveredSecretCount,
      };
    }

    if (
      method === 'Accessibility.getFullAXTree' &&
      Array.isArray(responseResult.nodes)
    ) {
      const nodes = responseResult.nodes.map((rawNode) => {
        if (!isPlainObject(rawNode)) {
          return rawNode;
        }
        const node = { ...rawNode };
        const props = Array.isArray(node.properties) ? node.properties : [];
        const isProtected = props.some(
          (p) =>
            isPlainObject(p) &&
            p.name === 'protected' &&
            isPlainObject(p.value) &&
            p.value.value === true,
        );

        for (const field of ['name', 'description', 'value'] as const) {
          const fieldObj = node[field];
          if (isPlainObject(fieldObj) && typeof fieldObj.value === 'string') {
            const rawVal = fieldObj.value;
            const isMaskedBullets = /^[•*]+$/.test(rawVal);
            const force = field === 'value' && isProtected && !isMaskedBullets && rawVal.length > 0;
            const filtered = registerAndRedactString(rawVal, force, `ax-${field}`);
            node[field] = { ...fieldObj, value: filtered };
          }
        }
        return node;
      });
      return {
        result: { ...responseResult, nodes },
        redactedCount,
        discoveredSecretCount,
      };
    }

    if (
      method === 'Runtime.evaluate' ||
      method === 'Runtime.callFunctionOn'
    ) {
      const resultCopy: Record<string, unknown> = { ...responseResult };
      if (isPlainObject(resultCopy.result)) {
        const remote = { ...resultCopy.result };
        if (isCredentialReadRequest) {
          if (typeof remote.value === 'string' && remote.value.length > 0) {
            registerAndRedactString(remote.value, true, 'runtime-cred');
          } else if (remote.value !== undefined && remote.value !== null) {
            const serialized = JSON.stringify(remote.value);
            if (serialized !== undefined && serialized.length > 0) {
              registerAndRedactString(serialized, true, 'runtime-cred-obj');
            }
          } else {
            taintFsm.recordSensitiveRead(sourceOrigin);
            redactedCount++;
          }
          delete remote.objectId;
          delete remote.preview;
          remote.type = 'string';
          remote.value = REDACTED_SECRET_PLACEHOLDER;
          remote.description = REDACTED_SECRET_PLACEHOLDER;
          resultCopy.result = remote;
          return { result: resultCopy, redactedCount, discoveredSecretCount };
        }

        if (typeof remote.value === 'string' && remote.value.length > 0) {
          const nextVal = registerAndRedactString(
            remote.value,
            false,
            'runtime-val',
          );
          if (nextVal !== remote.value) {
            remote.value = nextVal;
            if (typeof remote.description === 'string') {
              remote.description = nextVal;
            }
          }
        } else if (isPlainObject(remote.value) || Array.isArray(remote.value)) {
          const filteredObj = this.redactUnknownValue(
            remote.value,
            registerAndRedactString,
          );
          remote.value = filteredObj;
        }
        resultCopy.result = remote;
      }
      return { result: resultCopy, redactedCount, discoveredSecretCount };
    }

    if (method === 'Runtime.getProperties' && Array.isArray(responseResult.result)) {
      const descriptors = responseResult.result.map((entry) => {
        if (!isPlainObject(entry) || !isPlainObject(entry.value)) {
          return entry;
        }
        const valObj = { ...entry.value };
        if (typeof valObj.value === 'string' && valObj.value.length > 0) {
          valObj.value = registerAndRedactString(
            valObj.value,
            false,
            'runtime-prop',
          );
        }
        return { ...entry, value: valObj };
      });
      return {
        result: { ...responseResult, result: descriptors },
        redactedCount,
        discoveredSecretCount,
      };
    }

    return { result: responseResult, redactedCount, discoveredSecretCount };
  }

  private redactUnknownValue(
    value: unknown,
    redactor: (raw: string, force: boolean, hint: string) => string,
  ): unknown {
    if (typeof value === 'string') {
      return value.length > 0 ? redactor(value, false, 'nested') : value;
    }
    if (Array.isArray(value)) {
      return value.map((item) => this.redactUnknownValue(item, redactor));
    }
    if (isPlainObject(value)) {
      const out: Record<string, unknown> = {};
      for (const [k, v] of Object.entries(value)) {
        out[k] = this.redactUnknownValue(v, redactor);
      }
      return out;
    }
    return value;
  }
}
