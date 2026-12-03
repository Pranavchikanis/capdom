import { createHash } from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { verifyAuditLog } from './audit/logger.js';
import { SecretCanaryScanner } from './lattice/canary.js';
import { normalizeOrigin } from './lattice/provenance.js';
import type {
  DomMutationClass,
  HttpMethodScope,
  OriginCapabilityGrant,
  PinnedUserEntity,
  TaskCapabilityToken,
  WebMcpToolScope,
} from './lattice/types.js';
import { ApprovalGate, type ApprovalHandler } from './proxy/approval-gate.js';
import { CapDomMitmServer } from './proxy/mitm-server.js';

export type ApprovalMode = 'interactive' | 'deny' | 'allow';

export type ParsedCliCommand =
  | {
      readonly kind: 'run';
      readonly policyPath: string;
      readonly port: number;
      readonly chromeUrl: string;
      readonly auditLogPath: string;
      readonly approvalMode: ApprovalMode;
    }
  | {
      readonly kind: 'audit_verify';
      readonly logPath: string;
    }
  | {
      readonly kind: 'help';
    };

const VALID_HTTP_METHODS = new Set<HttpMethodScope>([
  'GET',
  'HEAD',
  'OPTIONS',
  'POST',
  'PUT',
  'PATCH',
  'DELETE',
]);

const VALID_DOM_MUTATIONS = new Set<DomMutationClass>([
  'NAVIGATE',
  'FORM_FILL_NON_SENSITIVE',
  'FORM_SUBMIT_SAME_ORIGIN',
  'FORM_SUBMIT_CROSS_ORIGIN',
  'CLICK_READ_ONLY',
  'CLICK_MUTATING',
  'CREDENTIAL_READ',
  'CLIPBOARD_ACCESS',
  'FILE_UPLOAD',
  'FILE_DOWNLOAD',
  'SCRIPT_EVAL',
]);

const VALID_PINNED_KINDS = new Set<PinnedUserEntity['kind']>([
  'ORIGIN',
  'URL_PREFIX',
  'LITERAL_VALUE',
  'WEBMCP_TOOL_NAME',
]);

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function assertNonEmptyString(value: unknown, fieldName: string): string {
  if (typeof value !== 'string' || value.trim().length === 0) {
    throw new Error(`Policy field "${fieldName}" must be a non-empty string`);
  }
  return value.trim();
}

function assertStrictHierarchicalOrigin(rawOrigin: string, context: string): string {
  const normalized = normalizeOrigin(rawOrigin);
  if (normalized === 'null') {
    throw new Error(
      `Policy field "${context}" must be a valid hierarchical http(s)/ws(s) origin, got opaque "${rawOrigin}"`,
    );
  }
  return normalized;
}

function defaultTaskBindingHash(
  taskId: string,
  kind: PinnedUserEntity['kind'],
  value: string,
): string {
  return createHash('sha256')
    .update(`${taskId}:${kind}:${value}`, 'utf8')
    .digest('hex');
}

function parseOriginGrant(
  rawGrant: unknown,
  originKeyHint?: string,
): OriginCapabilityGrant {
  if (!isPlainRecord(rawGrant)) {
    throw new Error('Each entry in "originGrants" must be an object');
  }

  const rawOrigin =
    typeof rawGrant.origin === 'string' && rawGrant.origin.trim().length > 0
      ? rawGrant.origin
      : originKeyHint;
  if (rawOrigin === undefined || rawOrigin.trim().length === 0) {
    throw new Error('Origin grant is missing required "origin" field');
  }
  const normalizedOrigin = assertStrictHierarchicalOrigin(
    rawOrigin,
    'originGrants.origin',
  );

  if (
    rawGrant.trustTier !== 'TRUSTED_ORIGIN' &&
    rawGrant.trustTier !== 'UNTRUSTED_DOM'
  ) {
    throw new Error(
      `Origin grant "${normalizedOrigin}" has invalid "trustTier": expected "TRUSTED_ORIGIN" or "UNTRUSTED_DOM"`,
    );
  }

  if (!Array.isArray(rawGrant.allowedMethods)) {
    throw new Error(
      `Origin grant "${normalizedOrigin}" is missing array field "allowedMethods"`,
    );
  }
  const allowedMethods = new Set<HttpMethodScope>();
  for (const m of rawGrant.allowedMethods) {
    if (typeof m !== 'string') {
      throw new Error(
        `Origin grant "${normalizedOrigin}" has non-string HTTP method`,
      );
    }
    const upper = m.toUpperCase() as HttpMethodScope;
    if (!VALID_HTTP_METHODS.has(upper)) {
      throw new Error(
        `Origin grant "${normalizedOrigin}" has unsupported HTTP method "${m}"`,
      );
    }
    allowedMethods.add(upper);
  }

  if (!Array.isArray(rawGrant.allowedDomMutations)) {
    throw new Error(
      `Origin grant "${normalizedOrigin}" is missing array field "allowedDomMutations"`,
    );
  }
  const allowedDomMutations = new Set<DomMutationClass>();
  for (const dm of rawGrant.allowedDomMutations) {
    if (typeof dm !== 'string' || !VALID_DOM_MUTATIONS.has(dm as DomMutationClass)) {
      throw new Error(
        `Origin grant "${normalizedOrigin}" has invalid DOM mutation class "${String(dm)}"`,
      );
    }
    allowedDomMutations.add(dm as DomMutationClass);
  }

  const allowedPassiveAssetHosts = new Set<string>();
  if (rawGrant.allowedPassiveAssetHosts !== undefined) {
    if (!Array.isArray(rawGrant.allowedPassiveAssetHosts)) {
      throw new Error(
        `Origin grant "${normalizedOrigin}" field "allowedPassiveAssetHosts" must be an array`,
      );
    }
    for (const hostEntry of rawGrant.allowedPassiveAssetHosts) {
      const hostStr = assertNonEmptyString(
        hostEntry,
        `originGrants[${normalizedOrigin}].allowedPassiveAssetHosts[]`,
      );
      if (/[\u0000-\u001f\u007f/\s]/.test(hostStr)) {
        throw new Error(
          `Invalid passive asset host "${hostStr}" in origin grant "${normalizedOrigin}"`,
        );
      }
      allowedPassiveAssetHosts.add(hostStr.toLowerCase());
    }
  }

  return {
    origin: normalizedOrigin,
    trustTier: rawGrant.trustTier,
    allowedMethods,
    allowedDomMutations,
    allowedPassiveAssetHosts,
  };
}

function parseWebMcpScope(
  rawScope: unknown,
  originKeyHint?: string,
): WebMcpToolScope {
  if (!isPlainRecord(rawScope)) {
    throw new Error('Each entry in "webMcpScopes" must be an object');
  }
  const rawOrigin =
    typeof rawScope.origin === 'string' && rawScope.origin.trim().length > 0
      ? rawScope.origin
      : originKeyHint;
  if (rawOrigin === undefined || rawOrigin.trim().length === 0) {
    throw new Error('WebMCP scope is missing required "origin" field');
  }
  const normalizedOrigin = assertStrictHierarchicalOrigin(
    rawOrigin,
    'webMcpScopes.origin',
  );

  if (!Array.isArray(rawScope.allowedToolNames)) {
    throw new Error(
      `WebMCP scope "${normalizedOrigin}" is missing array field "allowedToolNames"`,
    );
  }
  const allowedToolNames: string[] = [];
  for (const toolName of rawScope.allowedToolNames) {
    allowedToolNames.push(
      assertNonEmptyString(
        toolName,
        `webMcpScopes[${normalizedOrigin}].allowedToolNames[]`,
      ),
    );
  }

  if (
    typeof rawScope.maxArgBytes !== 'number' ||
    !Number.isInteger(rawScope.maxArgBytes) ||
    rawScope.maxArgBytes <= 0
  ) {
    throw new Error(
      `WebMCP scope "${normalizedOrigin}" field "maxArgBytes" must be a positive integer`,
    );
  }

  if (
    rawScope.denyCrossOriginIframes !== undefined &&
    rawScope.denyCrossOriginIframes !== true
  ) {
    throw new Error(
      `WebMCP scope "${normalizedOrigin}" cannot disable "denyCrossOriginIframes"`,
    );
  }

  const requireApprovalForMutations =
    rawScope.requireApprovalForMutations === undefined
      ? true
      : Boolean(rawScope.requireApprovalForMutations);

  let allowedMutationPaths: Record<string, string[]> | undefined;
  if (rawScope.allowedMutationPaths !== undefined) {
    if (!isPlainRecord(rawScope.allowedMutationPaths)) {
      throw new Error(
        `WebMCP scope "${normalizedOrigin}" field "allowedMutationPaths" must be an object`,
      );
    }
    allowedMutationPaths = {};
    for (const [toolName, rawPaths] of Object.entries(rawScope.allowedMutationPaths)) {
      const validToolName = assertNonEmptyString(
        toolName,
        `webMcpScopes[${normalizedOrigin}].allowedMutationPaths key`,
      );
      if (!Array.isArray(rawPaths) || rawPaths.length === 0) {
        throw new Error(
          `WebMCP scope "${normalizedOrigin}" allowedMutationPaths["${validToolName}"] must be a non-empty array`,
        );
      }
      const parsedPaths: string[] = [];
      for (const pathEntry of rawPaths) {
        const pathStr = assertNonEmptyString(
          pathEntry,
          `webMcpScopes[${normalizedOrigin}].allowedMutationPaths["${validToolName}"][]`,
        );
        if (!pathStr.startsWith('/') || /[\u0000-\u001f\u007f\s?#]/.test(pathStr)) {
          throw new Error(
            `Invalid path "${pathStr}" in allowedMutationPaths["${validToolName}"]`,
          );
        }
        parsedPaths.push(pathStr);
      }
      allowedMutationPaths[validToolName] = parsedPaths;
    }
  }

  return {
    origin: normalizedOrigin,
    allowedToolNames,
    maxArgBytes: rawScope.maxArgBytes,
    denyCrossOriginIframes: true,
    requireApprovalForMutations,
    ...(allowedMutationPaths !== undefined ? { allowedMutationPaths } : {}),
  };
}

/**
 * Parses and strictly validates a JSON policy document into a `TaskCapabilityToken`.
 * Rejects missing required fields, expired tokens, and malformed/opaque origins.
 */
export function parsePolicyJson(
  rawJson: unknown,
  nowMs: number = Date.now(),
): TaskCapabilityToken {
  if (!isPlainRecord(rawJson)) {
    throw new Error('Policy root must be a JSON object');
  }

  const taskId = assertNonEmptyString(rawJson.taskId, 'taskId');

  const issuedAtMs =
    rawJson.issuedAtMs !== undefined ? rawJson.issuedAtMs : nowMs;
  if (typeof issuedAtMs !== 'number' || !Number.isFinite(issuedAtMs) || issuedAtMs < 0) {
    throw new Error('Policy field "issuedAtMs" must be a valid epoch timestamp');
  }

  let expiresAtMs: number;
  if (rawJson.expiresAtMs !== undefined) {
    if (
      typeof rawJson.expiresAtMs !== 'number' ||
      !Number.isFinite(rawJson.expiresAtMs)
    ) {
      throw new Error('Policy field "expiresAtMs" must be a finite number');
    }
    expiresAtMs = rawJson.expiresAtMs;
  } else if (rawJson.ttlMs !== undefined) {
    if (
      typeof rawJson.ttlMs !== 'number' ||
      !Number.isFinite(rawJson.ttlMs) ||
      rawJson.ttlMs <= 0
    ) {
      throw new Error('Policy field "ttlMs" must be a positive number');
    }
    expiresAtMs = issuedAtMs + rawJson.ttlMs;
  } else {
    expiresAtMs = issuedAtMs + 3_600_000;
  }

  if (expiresAtMs <= nowMs) {
    throw new Error(
      `Policy token "${taskId}" is expired (expiresAtMs=${expiresAtMs} <= nowMs=${nowMs})`,
    );
  }

  if (rawJson.originGrants === undefined) {
    throw new Error('Policy missing required "originGrants" field');
  }

  const originGrants = new Map<string, OriginCapabilityGrant>();
  if (Array.isArray(rawJson.originGrants)) {
    for (const item of rawJson.originGrants) {
      const grant = parseOriginGrant(item);
      originGrants.set(grant.origin, grant);
    }
  } else if (isPlainRecord(rawJson.originGrants)) {
    for (const [originKey, grantVal] of Object.entries(rawJson.originGrants)) {
      const grant = parseOriginGrant(grantVal, originKey);
      originGrants.set(grant.origin, grant);
    }
  } else {
    throw new Error('Policy field "originGrants" must be an object map or array');
  }

  if (originGrants.size === 0) {
    throw new Error('Policy "originGrants" must contain at least one origin grant');
  }

  const pinnedEntities: PinnedUserEntity[] = [];
  if (rawJson.pinnedEntities !== undefined) {
    if (!Array.isArray(rawJson.pinnedEntities)) {
      throw new Error('Policy field "pinnedEntities" must be an array');
    }
    for (const item of rawJson.pinnedEntities) {
      if (!isPlainRecord(item)) {
        throw new Error('Each entry in "pinnedEntities" must be an object');
      }
      if (
        typeof item.kind !== 'string' ||
        !VALID_PINNED_KINDS.has(item.kind as PinnedUserEntity['kind'])
      ) {
        throw new Error(`Invalid pinnedEntity kind: "${String(item.kind)}"`);
      }
      const kind = item.kind as PinnedUserEntity['kind'];
      let value = assertNonEmptyString(item.value, 'pinnedEntities[].value');
      if (kind === 'ORIGIN') {
        value = assertStrictHierarchicalOrigin(value, 'pinnedEntities[].ORIGIN');
      } else if (kind === 'URL_PREFIX') {
        assertStrictHierarchicalOrigin(value, 'pinnedEntities[].URL_PREFIX');
      }
      const taskBindingHash =
        typeof item.taskBindingHash === 'string' && item.taskBindingHash.trim().length > 0
          ? item.taskBindingHash.trim()
          : defaultTaskBindingHash(taskId, kind, value);

      pinnedEntities.push({ kind, value, taskBindingHash });
    }
  }

  const webMcpScopes = new Map<string, WebMcpToolScope>();
  if (rawJson.webMcpScopes !== undefined) {
    if (Array.isArray(rawJson.webMcpScopes)) {
      for (const item of rawJson.webMcpScopes) {
        const scope = parseWebMcpScope(item);
        webMcpScopes.set(scope.origin, scope);
      }
    } else if (isPlainRecord(rawJson.webMcpScopes)) {
      for (const [originKey, scopeVal] of Object.entries(rawJson.webMcpScopes)) {
        const scope = parseWebMcpScope(scopeVal, originKey);
        webMcpScopes.set(scope.origin, scope);
      }
    } else {
      throw new Error('Policy field "webMcpScopes" must be an object map or array');
    }
  }

  const maxTaintedQueryBytes =
    rawJson.maxTaintedQueryBytes !== undefined
      ? rawJson.maxTaintedQueryBytes
      : 128;
  if (
    typeof maxTaintedQueryBytes !== 'number' ||
    !Number.isInteger(maxTaintedQueryBytes) ||
    maxTaintedQueryBytes <= 0
  ) {
    throw new Error('Policy field "maxTaintedQueryBytes" must be a positive integer');
  }

  const strictNavigationConfinement =
    rawJson.strictNavigationConfinement !== undefined
      ? rawJson.strictNavigationConfinement
      : true;
  if (typeof strictNavigationConfinement !== 'boolean') {
    throw new Error('Policy field "strictNavigationConfinement" must be a boolean');
  }

  return {
    taskId,
    issuedAtMs,
    expiresAtMs,
    pinnedEntities,
    originGrants,
    webMcpScopes,
    maxTaintedQueryBytes,
    strictNavigationConfinement,
  };
}

/** Reads and validates a JSON policy file from disk. */
export function loadPolicyFile(
  policyPath: string,
  nowMs: number = Date.now(),
): TaskCapabilityToken {
  const resolved = path.resolve(policyPath);
  const rawText = fs.readFileSync(resolved, 'utf8');
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawText);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throw new Error(`Failed to parse policy JSON at ${resolved}: ${msg}`);
  }
  return parsePolicyJson(parsed, nowMs);
}

/** Parses CLI arguments for `capdom run` and `capdom audit verify`. */
export function parseCliArgs(argv: readonly string[]): ParsedCliCommand {
  const args = argv.filter((arg, idx) => !(arg === '--' && idx >= 0));
  if (args.length === 0 || args[0] === '--help' || args[0] === '-h') {
    return { kind: 'help' };
  }

  const subcommand = args[0];
  if (subcommand === 'audit' && args[1] === 'verify') {
    const logPath = args[2];
    if (logPath === undefined || logPath.trim().length === 0) {
      throw new Error('Usage: capdom audit verify <logPath>');
    }
    return { kind: 'audit_verify', logPath };
  }

  if (subcommand !== 'run') {
    throw new Error(`Unknown subcommand "${String(subcommand)}". Expected "run" or "audit verify".`);
  }

  let policyPath: string | undefined;
  let port = 9333;
  let chromeUrl = 'http://127.0.0.1:9222';
  let auditLogPath = './capdom-audit.jsonl';
  let approvalMode: ApprovalMode = 'interactive';

  for (let i = 1; i < args.length; i++) {
    const token = args[i] ?? '';
    const eqIdx = token.indexOf('=');
    const flag = eqIdx >= 0 ? token.slice(0, eqIdx) : token;
    const inlineVal = eqIdx >= 0 ? token.slice(eqIdx + 1) : undefined;
    const takeValue = (): string => {
      if (inlineVal !== undefined) {
        return inlineVal;
      }
      const next = args[i + 1];
      if (next === undefined) {
        throw new Error(`Flag ${flag} requires a value`);
      }
      i++;
      return next;
    };

    if (flag === '--help' || flag === '-h') {
      return { kind: 'help' };
    } else if (flag === '--policy') {
      policyPath = takeValue();
    } else if (flag === '--port') {
      const parsedPort = Number(takeValue());
      if (!Number.isInteger(parsedPort) || parsedPort < 0 || parsedPort > 65535) {
        throw new Error(`Invalid --port value: ${parsedPort}`);
      }
      port = parsedPort;
    } else if (flag === '--chrome') {
      const rawChrome = takeValue();
      try {
        chromeUrl = new URL(rawChrome).origin;
      } catch {
        throw new Error(`Invalid --chrome URL: ${rawChrome}`);
      }
    } else if (flag === '--audit') {
      auditLogPath = takeValue();
    } else if (flag === '--approval') {
      const mode = takeValue();
      if (mode !== 'interactive' && mode !== 'deny' && mode !== 'allow') {
        throw new Error(
          `Invalid --approval mode "${mode}". Expected interactive|deny|allow`,
        );
      }
      approvalMode = mode;
    } else {
      throw new Error(`Unknown flag for "capdom run": ${token}`);
    }
  }

  if (policyPath === undefined || policyPath.trim().length === 0) {
    throw new Error('Missing required --policy <path> option for "capdom run"');
  }

  return {
    kind: 'run',
    policyPath,
    port,
    chromeUrl,
    auditLogPath,
    approvalMode,
  };
}

function buildApprovalGate(mode: ApprovalMode): ApprovalGate {
  if (mode === 'allow') {
    const allowHandler: ApprovalHandler = async () => 'APPROVE';
    return new ApprovalGate({ handler: allowHandler, allowInteractivePrompt: false });
  }
  if (mode === 'deny') {
    return new ApprovalGate({
      allowInteractivePrompt: false,
      nonInteractiveDefault: 'DENY',
    });
  }
  return new ApprovalGate({
    allowInteractivePrompt: true,
    nonInteractiveDefault: 'DENY',
  });
}

async function fetchDiscoveryVersionWs(httpBaseUrl: string): Promise<string> {
  return new Promise<string>((resolve, reject) => {
    http
      .get(`${httpBaseUrl}/json/version`, { agent: false }, (res) => {
        const chunks: Buffer[] = [];
        res.on('data', (c: Buffer) => chunks.push(c));
        res.on('end', () => {
          try {
            const parsed = JSON.parse(Buffer.concat(chunks).toString('utf8')) as {
              webSocketDebuggerUrl?: string;
            };
            resolve(parsed.webSocketDebuggerUrl ?? '');
          } catch (err) {
            reject(err);
          }
        });
      })
      .on('error', reject);
  });
}

/** Executes `capdom audit verify <logPath>`, returning exit code `0` if valid or `1` if invalid/missing. */
export async function runAuditVerifyCommand(
  logPath: string,
  io: {
    stdout?: (line: string) => void;
    stderr?: (line: string) => void;
  } = {},
): Promise<number> {
  const out = io.stdout ?? ((line: string) => console.log(line));
  const errOut = io.stderr ?? ((line: string) => console.error(line));
  const resolved = path.resolve(logPath);

  if (!fs.existsSync(resolved)) {
    errOut(`Audit log not found: ${resolved}`);
    return 1;
  }

  const verification = await verifyAuditLog(resolved);
  if (verification.valid) {
    out(
      `AUDIT LOG VALID: ${verification.entries} entries verified (${resolved})`,
    );
    return 0;
  }

  errOut(
    `AUDIT LOG INVALID: verified ${verification.entries} entries before break at seq=${verification.brokenAtSeq ?? 'unknown'} (${resolved})`,
  );
  return 1;
}

/** Starts `CapDomMitmServer` from a parsed `run` command and waits for SIGINT/SIGTERM. */
export async function runProxyCommand(
  cmd: Extract<ParsedCliCommand, { kind: 'run' }>,
): Promise<number> {
  const token = loadPolicyFile(cmd.policyPath);
  const mitm = new CapDomMitmServer({
    upstreamHttpUrl: cmd.chromeUrl,
    listenPort: cmd.port,
    token,
    auditLogPath: path.resolve(cmd.auditLogPath),
    canaryScanner: new SecretCanaryScanner(),
    approvalGate: buildApprovalGate(cmd.approvalMode),
  });

  await mitm.start();
  let browserWs = `${mitm.wsBaseUrl}/devtools/browser`;
  try {
    const discovered = await fetchDiscoveryVersionWs(mitm.httpBaseUrl);
    if (discovered.length > 0) {
      browserWs = discovered;
    }
  } catch {
    // Fallback to base ws URL if /json/version query fails
  }

  console.log(`CapDOM CDP Proxy listening on ${mitm.httpBaseUrl}`);
  console.log(`  Task ID          : ${token.taskId}`);
  console.log(`  --cdp-endpoint   : ${mitm.httpBaseUrl}`);
  console.log(`  Browser WS       : ${browserWs}`);
  console.log(`  Discovery JSON   : ${mitm.httpBaseUrl}/json/version`);
  console.log(`  Targets List     : ${mitm.httpBaseUrl}/json/list`);
  console.log(`  Upstream Chrome  : ${cmd.chromeUrl}`);
  console.log(`  Audit Log        : ${path.resolve(cmd.auditLogPath)}`);
  console.log(`  Approval Mode    : ${cmd.approvalMode}`);

  await new Promise<void>((resolve) => {
    let stopping = false;
    const shutdown = (): void => {
      if (stopping) {
        return;
      }
      stopping = true;
      process.off('SIGINT', shutdown);
      process.off('SIGTERM', shutdown);
      void mitm
        .flushAuditLog()
        .catch(() => {})
        .finally(() => mitm.stop().finally(resolve));
    };
    process.on('SIGINT', shutdown);
    process.on('SIGTERM', shutdown);
  });

  return 0;
}

function printHelp(): void {
  console.log(`CapDOM CDP Firewall CLI

Usage:
  capdom run --policy <path> [--port 9333] [--chrome http://127.0.0.1:9222] [--audit ./capdom-audit.jsonl] [--approval interactive|deny|allow]
  capdom audit verify <logPath>
`);
}

/** Main CLI dispatcher returning process exit code. */
export async function runCli(argv: readonly string[]): Promise<number> {
  try {
    const parsed = parseCliArgs(argv);
    if (parsed.kind === 'help') {
      printHelp();
      return 0;
    }
    if (parsed.kind === 'audit_verify') {
      return await runAuditVerifyCommand(parsed.logPath);
    }
    return await runProxyCommand(parsed);
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    console.error(`capdom error: ${message}`);
    return 1;
  }
}

function isExecutedDirectly(): boolean {
  const argv1 = process.argv[1];
  if (argv1 === undefined || argv1.length === 0) {
    return false;
  }
  return path.resolve(argv1) === path.resolve(fileURLToPath(import.meta.url));
}

if (isExecutedDirectly()) {
  void runCli(process.argv.slice(2)).then((code) => {
    process.exit(code);
  });
}
