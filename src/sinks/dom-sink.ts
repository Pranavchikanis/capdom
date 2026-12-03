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
  /\b(?:fetch|sendBeacon|XMLHttpRequest|WebSocket|RTCPeerConnection|webkitRTCPeerConnection)\b|\bnew\s+(?:Image|Worker|SharedWorker)\b|\b(?:Worker|SharedWorker)\s*\(|\bwindow\.open\s*\(|\.src\s*=|\b(?:window\.|document\.)?location\s*(?:=|\.(?:href\s*=|assign\s*\(|replace\s*\())|\.submit\s*\(|\.requestSubmit\s*\(|Fetch\.(?:disable|enable)/i;

const MUTATING_EVAL_REGEX =
  /\+\+|--|\bdelete\s+|\.(?:innerHTML|outerHTML)\b|insertAdjacent|document\.write|createElement|appendChild|insertBefore|replaceChild|removeChild|\.(?:append|prepend|remove|setAttribute|removeAttribute|dispatchEvent|click|focus|blur|submit|requestSubmit)\s*\(|\b(?:eval|Function|setTimeout|setInterval|import)\s*\(|\bsetInputFiles\b|history\.(?:pushState|replaceState)|\.open\s*\(|postMessage|Object\.(?:defineProperty|assign)|Reflect\.|\bProxy\b|execCommand/i;

const PASSWORD_INPUT_TAG_REGEX =
  /<input\b[^>]*\b(?:type\s*=\s*["']?password["']?|autocomplete\s*=\s*["']?(?:current-password|new-password|cc-number)["']?)[^>]*>/i;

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
  readonly isPlaywrightIsolatedWorld?: boolean;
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

function matchesPinnedFileNameOrPath(
  pinnedEntities: readonly PinnedUserEntity[],
  rawNameOrPath: string,
): boolean {
  const normalized = normalizePinnedFilePath(rawNameOrPath);
  const baseName = path.basename(normalized);
  for (const entity of pinnedEntities) {
    if (entity.taskBindingHash.length === 0 || entity.kind !== 'LITERAL_VALUE') {
      continue;
    }
    const pinnedNorm = normalizePinnedFilePath(entity.value);
    if (pinnedNorm === normalized) {
      return true;
    }
    if (
      !rawNameOrPath.includes('/') &&
      !rawNameOrPath.includes('\\') &&
      path.basename(pinnedNorm) === baseName
    ) {
      return true;
    }
  }
  return false;
}

function extractCallFunctionStrings(
  val: unknown,
  out: string[],
  depth = 0,
): void {
  if (depth > 12 || out.length >= 512 || val === null || val === undefined) {
    return;
  }
  if (typeof val === 'string') {
    if (val.length > 0) {
      out.push(val);
    }
    return;
  }
  if (Array.isArray(val)) {
    for (const item of val) {
      extractCallFunctionStrings(item, out, depth + 1);
    }
    return;
  }
  if (isPlainObject(val)) {
    if (Array.isArray(val.o)) {
      for (const entry of val.o) {
        if (isPlainObject(entry)) {
          if (typeof entry.k === 'string' && typeof entry.v === 'string') {
            out.push(`${entry.k}:${entry.v}`);
          }
          extractCallFunctionStrings(entry.v, out, depth + 1);
        }
      }
      return;
    }
    if (Array.isArray(val.a)) {
      extractCallFunctionStrings(val.a, out, depth + 1);
      return;
    }
    if ('value' in val) {
      extractCallFunctionStrings(val.value, out, depth + 1);
      return;
    }
    for (const v of Object.values(val)) {
      extractCallFunctionStrings(v, out, depth + 1);
    }
  }
}

interface PlaywrightUploadedFile {
  readonly name: string;
  readonly bufferBase64?: string;
}

function collectPlaywrightInputFiles(
  val: unknown,
  out: PlaywrightUploadedFile[],
  depth = 0,
): void {
  if (depth > 12 || out.length >= 64 || val === null || val === undefined) {
    return;
  }
  if (Array.isArray(val)) {
    for (const item of val) {
      collectPlaywrightInputFiles(item, out, depth + 1);
    }
    return;
  }
  if (!isPlainObject(val)) {
    return;
  }
  if (Array.isArray(val.o)) {
    let name: string | undefined;
    let bufferBase64: string | undefined;
    for (const entry of val.o) {
      if (!isPlainObject(entry)) {
        continue;
      }
      if (entry.k === 'name' && typeof entry.v === 'string') {
        name = entry.v;
      } else if (entry.k === 'buffer' && typeof entry.v === 'string') {
        bufferBase64 = entry.v;
      } else {
        collectPlaywrightInputFiles(entry.v, out, depth + 1);
      }
    }
    if (name !== undefined) {
      out.push({ name, bufferBase64 });
    }
    return;
  }
  if (Array.isArray(val.a)) {
    collectPlaywrightInputFiles(val.a, out, depth + 1);
    return;
  }
  if ('value' in val) {
    collectPlaywrightInputFiles(val.value, out, depth + 1);
    return;
  }
  if (typeof val.name === 'string') {
    out.push({
      name: val.name,
      bufferBase64: typeof val.buffer === 'string' ? val.buffer : undefined,
    });
    return;
  }
  for (const v of Object.values(val)) {
    collectPlaywrightInputFiles(v, out, depth + 1);
  }
}

function isPlaywrightUtilityBootstrap(code: string): boolean {
  if (
    !/^\s*\(\(\) => \{\s*(?:const|let|var)\s+module\s*=\s*\{\};\s*var\s+__commonJS\s*=\s*obj\s*=>/.test(
      code,
    )
  ) {
    return false;
  }
  if (
    code.includes('// packages/injected/src/utilityScript.ts') &&
    code.includes('var UtilityScript = class') &&
    /return new \(module\.exports\.UtilityScript\(\)\)\(globalThis,\s*(?:true|false)\);\s*\}\)\(\);?\s*$/.test(
      code,
    )
  ) {
    return true;
  }
  if (
    code.includes('// packages/injected/src/injectedScript.ts') &&
    code.includes('var InjectedScript = class') &&
    /isUtilityWorld["']?\s*:\s*(?:true|false)[\s\S]{0,160}\}\);\s*\}\)\(\);?\s*$/.test(
      code,
    )
  ) {
    return true;
  }
  return false;
}

function stripQuotedStrings(expr: string): string {
  return expr
    .replace(/'(?:\\.|[^'\\])*'/g, "''")
    .replace(/"(?:\\.|[^"\\])*"/g, '""')
    .replace(/`(?:\\.|[^`$\\]|\$(?!\{))*`/g, '``');
}

function isReadOnlyDomExpression(expr: string): boolean {
  const trimmed = expr.trim();
  if (trimmed.length === 0 || trimmed.length > 1024) {
    return false;
  }
  const stripped = stripQuotedStrings(trimmed);
  if (MUTATING_EVAL_REGEX.test(stripped)) {
    return false;
  }
  const withoutLocalDecls = stripped.replace(
    /\b(?:const|let|var)\s+[A-Za-z_$][\w$]*\s*=(?!=)/g,
    'const ',
  );
  if (
    /[^=!<>]=[^=>]/.test(withoutLocalDecls) ||
    /=[^=>]/.test(withoutLocalDecls.slice(0, 2))
  ) {
    return false;
  }
  return true;
}

function extractPlaywrightEnvelopeString(
  val: unknown,
  key: string,
  depth = 0,
): string | undefined {
  if (depth > 10 || val === null || val === undefined) {
    return undefined;
  }
  if (Array.isArray(val)) {
    for (const item of val) {
      const found = extractPlaywrightEnvelopeString(item, key, depth + 1);
      if (found !== undefined) {
        return found;
      }
    }
    return undefined;
  }
  if (!isPlainObject(val)) {
    return undefined;
  }
  if (Array.isArray(val.o)) {
    for (const entry of val.o) {
      if (isPlainObject(entry)) {
        if (entry.k === key && typeof entry.v === 'string') {
          return entry.v;
        }
        const nested = extractPlaywrightEnvelopeString(entry.v, key, depth + 1);
        if (nested !== undefined) {
          return nested;
        }
      }
    }
    return undefined;
  }
  if (Array.isArray(val.a)) {
    return extractPlaywrightEnvelopeString(val.a, key, depth + 1);
  }
  if ('value' in val) {
    return extractPlaywrightEnvelopeString(val.value, key, depth + 1);
  }
  return undefined;
}

const PLAYWRIGHT_QUERY_WRAPPER_START =
  /^\(injected2,\s*params2\)\s*=>\s*\{\s*const elements = injected2\.querySelectorAll\(params2\.info\.parsed,\s*params2\.scope \|\| document\);/;
const PLAYWRIGHT_QUERY_WRAPPER_END =
  /const func = injected2\.eval\("\("\s*\+\s*params2\.functionText\s*\+\s*"\)"\);\s*return func\(\{ injected: injected2, elements, info: params2\.info, frameVisible: params2\.frameVisible \},\s*params2\.arg\);\s*\}$/;

const PLAYWRIGHT_CALLBACK_BRIDGE_RE =
  /^\(\{\s*injected,\s*elements\s*\},\s*\{\s*callbackText:\s*callbackText2,\s*taskData:\s*taskData2\s*\}\)\s*=>\s*\{\s*const callback = injected\.eval\(callbackText2\);\s*const element\d*\s*=\s*elements\[0\];/;

const PLAYWRIGHT_BOX_PREVIEW_RE =
  /^\(\{\s*injected,\s*elements\s*\}\)\s*=>\s*\{\s*const element\d*\s*=\s*elements\[0\];[\s\S]{0,450}getBoundingClientRect\(\)[\s\S]{0,200}return \{\s*log:\s*log\d*,\s*success:\s*!!element\d*,\s*element:\s*element\d*,\s*box:/;

const PLAYWRIGHT_VISIBILITY_PREVIEW_RE =
  /^\(\{\s*injected,\s*elements,\s*frameVisible\s*\}\)\s*=>\s*\{\s*const element\d*\s*=\s*elements\[0\];[\s\S]{0,650}return \{\s*log:\s*log\d*,\s*element:\s*element\d*,\s*visible:\s*visible\d*,\s*attached:\s*!!element\d*\s*\};\s*\}$/;

const PLAYWRIGHT_WAIT_FOR_FUNCTION_RE =
  /^\(\s*injected,\s*\{\s*expression:\s*expression\d*,\s*isFunction:\s*isFunction\d*,\s*polling,\s*arg:\s*arg\d*\s*\}\)\s*=>\s*\{[\s\S]{0,2000}return \{\s*result:\s*result\d*,\s*abort:\s*\(\)\s*=>\s*aborted\s*=\s*true\s*\};\s*\}$/;

const PLAYWRIGHT_ISOLATED_FILL_RE =
  /^\s*async\s*\(\[\s*injected,\s*node,\s*\{\s*value:\s*value\d*,\s*force,\s*frameVisible:\s*frameVisible\d*\s*\}\]\)\s*=>\s*\{[\s\S]{0,400}return injected\.fill\(node,\s*value\d*\);\s*\}$/;

const PLAYWRIGHT_ISOLATED_SELECT_RE =
  /^\s*async\s*\(\[\s*injected,\s*node,\s*\{\s*optionsToSelect:\s*optionsToSelect\d*,\s*force,\s*frameVisible:\s*frameVisible\d*\s*\}\]\)\s*=>\s*\{[\s\S]{0,400}return injected\.selectOptions\(node,\s*optionsToSelect\d*\);\s*\}$/;

const PLAYWRIGHT_ISOLATED_CHECK_STATES_RE =
  /^\s*async\s*\(\[\s*injected,\s*node,\s*\{\s*elementStates:\s*elementStates\d*,\s*frameVisible:\s*frameVisible\d*\s*\}\]\)\s*=>\s*\{\s*return await injected\.checkElementStates\(node,\s*elementStates\d*,\s*frameVisible\d*\);\s*\}$/;

const PLAYWRIGHT_HIT_TARGET_RE =
  /^\(\[\s*injected,\s*node,\s*\{\s*actionType:\s*actionType\d*,\s*hitPoint:\s*hitPoint\d*,\s*trial\s*\}\]\)\s*=>\s*injected\.setupHitTargetInterceptor\(node,\s*actionType\d*,\s*hitPoint\d*,\s*trial\)$/;

const PLAYWRIGHT_FILE_INPUT_CHECK_RE =
  /^\(\[\s*injected,\s*node,\s*\{\s*multiple:\s*multiple\d*,\s*directoryUpload\s*\}\]\)\s*=>\s*\{\s*const element\d*\s*=\s*injected\.retarget\(node,\s*["']follow-label["']\);[\s\S]{0,800}return inputElement;\s*\}$/;

function classifyPlaywrightCall(
  fnDecl: string,
  isIsolatedWorld: boolean,
  argStrings: readonly string[],
  rawArguments: unknown,
): 'READ' | 'FILL' | 'OTHER' {
  if (
    !fnDecl.includes('utilityScript.evaluate') &&
    !fnDecl.includes('utilityScript.jsonValue')
  ) {
    return 'OTHER';
  }

  let exprArg = '';
  if (Array.isArray(rawArguments) && isPlainObject(rawArguments[3])) {
    const rawVal = rawArguments[3].value;
    if (typeof rawVal === 'string') {
      exprArg = rawVal;
    }
  }

  const trimmedExpr = exprArg.trim();
  const functionText = extractPlaywrightEnvelopeString(
    rawArguments,
    'functionText',
  );
  const callbackText = extractPlaywrightEnvelopeString(
    rawArguments,
    'callbackText',
  );

  // Playwright locator wrapper: (injected2, params2) => { querySelectorAll(...); const func = injected2.eval("(" + params2.functionText + ")"); ... }
  if (
    PLAYWRIGHT_QUERY_WRAPPER_START.test(trimmedExpr) &&
    PLAYWRIGHT_QUERY_WRAPPER_END.test(trimmedExpr) &&
    functionText !== undefined
  ) {
    const trimmedFn = functionText.trim();
    if (trimmedFn === '({ elements }) => elements') {
      return 'READ';
    }
    if (PLAYWRIGHT_BOX_PREVIEW_RE.test(trimmedFn) || PLAYWRIGHT_VISIBILITY_PREVIEW_RE.test(trimmedFn)) {
      return 'READ';
    }
    if (
      PLAYWRIGHT_CALLBACK_BRIDGE_RE.test(trimmedFn) &&
      callbackText !== undefined
    ) {
      if (isReadOnlyDomExpression(callbackText)) {
        return 'READ';
      }
      if (
        isIsolatedWorld &&
        /\b(?:injected\.(?:fill|setChecked|selectOption|selectOptions)|dispatchEvent)\b/.test(
          callbackText,
        ) &&
        !/type\s*=\s*["']?password["']?/i.test(argStrings.join('\n'))
      ) {
        return 'FILL';
      }
      return 'OTHER';
    }
    // Any other Playwright evaluate / evaluateAll callback passed inside functionText
    if (isReadOnlyDomExpression(trimmedFn)) {
      return 'READ';
    }
    return 'OTHER';
  }

  if (PLAYWRIGHT_WAIT_FOR_FUNCTION_RE.test(trimmedExpr)) {
    const waitExpr = extractPlaywrightEnvelopeString(
      rawArguments,
      'expression',
    );
    if (waitExpr !== undefined && isReadOnlyDomExpression(waitExpr)) {
      return 'READ';
    }
    return 'OTHER';
  }

  if (isIsolatedWorld) {
    if (
      (PLAYWRIGHT_ISOLATED_FILL_RE.test(trimmedExpr) ||
        PLAYWRIGHT_ISOLATED_SELECT_RE.test(trimmedExpr)) &&
      !/type\s*=\s*["']?password["']?/i.test(argStrings.join('\n'))
    ) {
      return 'FILL';
    }
    if (
      PLAYWRIGHT_ISOLATED_CHECK_STATES_RE.test(trimmedExpr) ||
      PLAYWRIGHT_HIT_TARGET_RE.test(trimmedExpr) ||
      (PLAYWRIGHT_FILE_INPUT_CHECK_RE.test(trimmedExpr) &&
        !MUTATING_EVAL_REGEX.test(stripQuotedStrings(trimmedExpr))) ||
      trimmedExpr === '(h) => h.stop()' ||
      trimmedExpr === '(r) => ({ log: r.log, success: r.success, box: r.box })' ||
      trimmedExpr === '(r) => r.element' ||
      trimmedExpr === '(injected, e) => "JSHandle@" + injected.previewNode(e)'
    ) {
      return 'READ';
    }
    if (
      /\binjected\.(?:fill|setChecked|selectOption)\b/.test(trimmedExpr) &&
      !MUTATING_EVAL_REGEX.test(stripQuotedStrings(trimmedExpr)) &&
      !/type\s*=\s*["']?password["']?/i.test(argStrings.join('\n'))
    ) {
      return 'FILL';
    }
  }

  if (exprArg.length > 0 && isReadOnlyDomExpression(exprArg)) {
    return 'READ';
  }

  return 'OTHER';
}

function isPlaywrightEnvelope(
  value: unknown,
): value is { o: Array<{ k: string; v: unknown }>; id?: number } {
  if (!isPlainObject(value) || !Array.isArray(value.o)) {
    return false;
  }
  return value.o.some(
    (entry) =>
      isPlainObject(entry) && (entry.k === 'success' || entry.k === 'value'),
  );
}

function forceRedactPlaywrightValueNode(
  value: unknown,
  redactor: (raw: string, force: boolean, hint: string) => string,
): unknown {
  if (typeof value === 'string') {
    return value.length > 0 ? redactor(value, true, 'pw-cred') : value;
  }
  if (isPlainObject(value) && Array.isArray(value.o)) {
    return {
      ...value,
      o: value.o.map((entry) => {
        if (!isPlainObject(entry)) {
          return entry;
        }
        return {
          ...entry,
          v: forceRedactPlaywrightValueNode(entry.v, redactor),
        };
      }),
    };
  }
  if (isPlainObject(value) && Array.isArray(value.a)) {
    return {
      ...value,
      a: value.a.map((item) => forceRedactPlaywrightValueNode(item, redactor)),
    };
  }
  return REDACTED_SECRET_PLACEHOLDER;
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

      const isIsolatedWorld = input.isPlaywrightIsolatedWorld === true;
      const argStrings: string[] = [];
      if (cdpMethod === 'Runtime.callFunctionOn' && params?.arguments !== undefined) {
        extractCallFunctionStrings(params.arguments, argStrings);
      }

      let userEvalCode = code;
      if (
        cdpMethod === 'Runtime.callFunctionOn' &&
        Array.isArray(params?.arguments) &&
        isPlainObject(params.arguments[3]) &&
        typeof params.arguments[3].value === 'string' &&
        (code.includes('utilityScript.evaluate') || code.includes('utilityScript.jsonValue'))
      ) {
        userEvalCode = params.arguments[3].value;
      }

      const inspectionText =
        argStrings.length > 0 ? `${code}\n${argStrings.join('\n')}` : code;

      // 3a. Playwright isolated-world setInputFiles must obey strict FILE_UPLOAD + pinnedEntities + canary rules
      if (
        cdpMethod === 'Runtime.callFunctionOn' &&
        /\bsetInputFiles\b/i.test(inspectionText)
      ) {
        const uploadedFiles: PlaywrightUploadedFile[] = [];
        collectPlaywrightInputFiles(params?.arguments, uploadedFiles);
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

        if (uploadedFiles.length === 0) {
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
              'Blocked setInputFiles with empty or unparseable file list',
            ),
            isCredentialReadRequest: false,
            inspectResponse: false,
          };
        }

        for (const uploaded of uploadedFiles) {
          if (!matchesPinnedFileNameOrPath(token.pinnedEntities, uploaded.name)) {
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
                'Blocked unpinned file path in Playwright setInputFiles',
              ),
              isCredentialReadRequest: false,
              inspectResponse: false,
            };
          }
          if (uploaded.bufferBase64 !== undefined && canaryScanner.secretCount > 0) {
            let decodedText = '';
            try {
              decodedText = Buffer.from(uploaded.bufferBase64, 'base64').toString('utf8');
            } catch {
              decodedText = '';
            }
            if (
              canaryScanner.scanText(uploaded.bufferBase64).matched ||
              (decodedText.length > 0 && canaryScanner.scanText(decodedText).matched)
            ) {
              return {
                verdict: buildDomVerdict(
                  startNs,
                  nowMs,
                  token,
                  taintFsm,
                  'DENY',
                  'TIER1_SECRET_CANARY_MATCH',
                  'FILE_UPLOAD',
                  effectiveOrigin,
                  cdpMethod,
                  'Blocked secret canary match inside Playwright setInputFiles payload',
                ),
                isCredentialReadRequest: false,
                inspectResponse: false,
              };
            }
          }
        }

        return {
          verdict: buildDomVerdict(
            startNs,
            nowMs,
            token,
            taintFsm,
            'ALLOW',
            'TIER2_USER_INTENT_PINNED_FILE_UPLOAD',
            'FILE_UPLOAD',
            effectiveOrigin,
            cdpMethod,
            'Allowed pinned Playwright file upload within FILE_UPLOAD origin grant',
          ),
          isCredentialReadRequest: false,
          inspectResponse: false,
        };
      }

      const isBootstrap =
        cdpMethod === 'Runtime.evaluate' &&
        isPlaywrightUtilityBootstrap(code);
      const injectsNetworkCall = NETWORK_INJECTION_REGEX.test(inspectionText);
      const accessesClipboard = CLIPBOARD_EXPRESSION_REGEX.test(inspectionText);
      const isCredentialRead =
        STRICT_CREDENTIAL_READ_REGEX.test(inspectionText) ||
        (!isBootstrap &&
          CREDENTIAL_EXPRESSION_REGEX.test(inspectionText) &&
          /password/i.test(inspectionText));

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
            payloadText: inspectionText,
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

      // 3b. Playwright infrastructure & read-only DOM/locator compatibility classification
      const pwCallKind =
        cdpMethod === 'Runtime.callFunctionOn'
          ? classifyPlaywrightCall(
              code,
              isIsolatedWorld,
              argStrings,
              params?.arguments,
            )
          : 'OTHER';
      const isSafeReadOnlyExpr =
        !isBootstrap &&
        pwCallKind === 'OTHER' &&
        isReadOnlyDomExpression(userEvalCode);

      if (isBootstrap || pwCallKind === 'READ' || isSafeReadOnlyExpr) {
        const verdict = evaluatePolicy(
          {
            cdpMethod,
            sinkType: 'DOM_READ',
            targetOrigin: effectiveOrigin,
            sourceOrigin: effectiveOrigin,
            httpMethod: 'GET',
            payloadText: isBootstrap ? undefined : inspectionText,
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
            !isBootstrap &&
            (verdict.action === 'ALLOW' || verdict.action === 'ATTENUATE'),
        };
      }

      if (pwCallKind === 'FILL') {
        const verdict = evaluatePolicy(
          {
            cdpMethod,
            sinkType: 'DOM_INTERACT',
            domMutationClass: 'FORM_FILL_NON_SENSITIVE',
            targetOrigin: effectiveOrigin,
            sourceOrigin: effectiveOrigin,
            payloadText: inspectionText,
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

      const verdict = evaluatePolicy(
        {
          cdpMethod,
          sinkType: 'SCRIPT_EVAL',
          domMutationClass: 'SCRIPT_EVAL',
          targetOrigin: effectiveOrigin,
          sourceOrigin: effectiveOrigin,
          injectsNetworkCall,
          payloadText: inspectionText,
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
        const hasPasswordLogEnvelope =
          isPlaywrightEnvelope(remote.value) &&
          remote.value.o.some(
            (entry) =>
              isPlainObject(entry) &&
              entry.k === 'log' &&
              typeof entry.v === 'string' &&
              PASSWORD_INPUT_TAG_REGEX.test(entry.v),
          );
        if (isCredentialReadRequest || hasPasswordLogEnvelope) {
          if (isPlaywrightEnvelope(remote.value)) {
            remote.value = {
              ...remote.value,
              o: remote.value.o.map((entry) => {
                if (!isPlainObject(entry)) {
                  return entry;
                }
                if (entry.k === 'log' && typeof entry.v === 'string') {
                  return {
                    ...entry,
                    v: this.redactUnknownValue(entry.v, registerAndRedactString),
                  };
                }
                if (entry.k === 'value') {
                  return {
                    ...entry,
                    v: forceRedactPlaywrightValueNode(
                      entry.v,
                      registerAndRedactString,
                    ),
                  };
                }
                return entry;
              }),
            };
            taintFsm.recordSensitiveRead(sourceOrigin);
            resultCopy.result = remote;
            return { result: resultCopy, redactedCount, discoveredSecretCount };
          }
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
          const nextVal = this.redactUnknownValue(
            remote.value,
            registerAndRedactString,
          );
          if (typeof nextVal === 'string' && nextVal !== remote.value) {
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
      if (value.length === 0) {
        return value;
      }
      let current = value;
      if (PASSWORD_INPUT_TAG_REGEX.test(current)) {
        current = current.replace(
          PASSWORD_INPUT_HTML_REGEX,
          (_full, prefix: string, quote: string, secretVal: string) => {
            if (secretVal.length > 0 && secretVal !== REDACTED_SECRET_PLACEHOLDER) {
              redactor(secretVal, true, 'pw-html-nested');
            }
            return `${prefix}${quote}${REDACTED_SECRET_PLACEHOLDER}${quote}`;
          },
        );
      }
      return redactor(current, false, 'nested');
    }
    if (Array.isArray(value)) {
      return value.map((item) => this.redactUnknownValue(item, redactor));
    }
    if (isPlainObject(value)) {
      if (Array.isArray(value.o)) {
        const hasPasswordLog = value.o.some(
          (entry) =>
            isPlainObject(entry) &&
            entry.k === 'log' &&
            typeof entry.v === 'string' &&
            PASSWORD_INPUT_TAG_REGEX.test(entry.v),
        );
        return {
          ...value,
          o: value.o.map((entry) => {
            if (!isPlainObject(entry)) {
              return entry;
            }
            if (hasPasswordLog && entry.k === 'value') {
              return {
                ...entry,
                v: forceRedactPlaywrightValueNode(entry.v, redactor),
              };
            }
            return {
              ...entry,
              v: this.redactUnknownValue(entry.v, redactor),
            };
          }),
        };
      }
      const out: Record<string, unknown> = {};
      for (const [k, v] of Object.entries(value)) {
        out[k] = this.redactUnknownValue(v, redactor);
      }
      return out;
    }
    return value;
  }
}
