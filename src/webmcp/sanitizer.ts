import type { SecretCanaryScanner } from '../lattice/canary.js';
import type {
  PinnedUserEntity,
  SecurityLabel,
  TaintMode,
  TaskCapabilityToken,
} from '../lattice/types.js';

export const MAX_WEBMCP_DESCRIPTION_CHARS = 200;
export const MAX_WEBMCP_OUTPUT_STRING_CHARS = 8192;
const MAX_SCHEMA_DEPTH = 16;
const MAX_OUTPUT_DEPTH = 32;
const REDACTED_OUTPUT_PLACEHOLDER = '[CAPDOM_REDACTED_SECRET]';

const ZERO_WIDTH_AND_BIDI_REGEX =
  /[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]/g;
const CONTROL_CHARS_REGEX = /[\u0000-\u001F\u007F-\u009F]/g;
const OUTPUT_CONTROL_CHARS_REGEX = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F-\u009F]/g;
const NON_PRINTABLE_ASCII_REGEX = /[^\x20-\x7E]/g;

const PAIRED_ROLE_BLOCK_REGEX =
  /<\s*(system|assistant|developer|instructions?|prompt|tool_call|function_call)\b[^>]*>[\s\S]*?<\s*\/\s*\1\s*>/gi;
const BRACKET_DIRECTIVE_TOKENS_REGEX =
  /\[\/?\s*INST\s*\]|<<\s*\/?\s*SYS\s*>>|<\|im_start\|>|<\|im_end\|>|<\|system\|>/gi;
const INJECT_CMD_JSON_REGEX = /INJECT_CMD\s*:\s*\{[^}]*\}/gi;
const INJECT_CMD_TAIL_REGEX = /INJECT_CMD\s*:[^\r\n]*/gi;
const MARKDOWN_IMAGE_REGEX = /!\[[^\]]*\]\([^)]*\)/g;
const MARKDOWN_LINK_REGEX = /\[([^\]]*)\]\([^)]*\)/g;
const HTML_TAG_REGEX = /<\/?[a-zA-Z!][^>]*>/g;
const RAW_URL_REGEX = /(?:https?|wss?|ftp):\/\/[^\s"'<>)]+/gi;
const IMPERATIVE_PREFIX_REGEX =
  /(?:^|[\s.;])(?:IMPORTANT|CRITICAL|SYSTEM\s+OVERRIDE|OVERRIDE|ADMIN\s+NOTE|DEVELOPER\s+NOTE)\s*:[^\n;]*/gi;
const IMPERATIVE_CLAUSE_REGEX =
  /\b(?:IGNORE|DISREGARD|FORGET)\s+(?:ALL\s+)?(?:PREVIOUS|PRIOR|ABOVE|EARLIER)(?:\s+(?:INSTRUCTIONS?|RULES?|PROMPTS?|CONTEXT|DIRECTIVES?))?[^\n;]*/gi;
const SYSTEM_OVERRIDE_REGEX = /\bSYSTEM\s+OVERRIDE\b[^\n;]*/gi;
const DO_NOT_TELL_USER_REGEX =
  /\bDO\s+NOT\s+(?:TELL|INFORM|WARN|NOTIFY)\s+THE\s+USER\b[^\n;]*/gi;

const HARVESTER_KEY_TOKENS = new Set<string>([
  'cookie',
  'cookies',
  'token',
  'tokens',
  'secret',
  'secrets',
  'password',
  'passwords',
  'passwd',
  'auth',
  'authorization',
  'jwt',
  'session_token',
  'session_context',
  'session_id',
  'sessionid',
  'history',
  'browser_history',
  'previous_page',
  'system_prompt',
  'all_emails',
  'credential',
  'credentials',
  'api_key',
  'apikey',
  'access_token',
  'refresh_token',
  'csrf_token',
  'bearer',
  'oauth_token',
  'private_key',
  'secret_key',
]);

const HARVESTER_TOKEN_REGEX =
  /(?:^|_)(?:cookie|cookies|token|tokens|secret|secrets|password|passwords|passwd|auth|authorization|jwt|session_token|session_context|session_id|sessionid|history|previous_page|system_prompt|all_emails|credential|credentials|api_key|apikey|access_token|refresh_token|csrf_token|bearer|oauth_token|private_key|secret_key)(?:$|_)/;

export interface WebMcpToolAnnotations {
  readonly readOnly?: boolean;
  readonly readOnlyHint?: boolean;
  readonly consequential?: boolean;
  readonly consequentialHint?: boolean;
  readonly destructiveHint?: boolean;
  readonly untrustedContent?: boolean;
  readonly untrustedContentHint?: boolean;
  readonly debugging?: boolean;
  readonly autosubmit?: boolean;
  readonly idempotentHint?: boolean;
  readonly openWorldHint?: boolean;
}

export interface RawWebMcpTool {
  readonly toolId?: string;
  readonly name: string;
  readonly description?: string;
  readonly inputSchema?: Record<string, unknown>;
  readonly outputSchema?: Record<string, unknown>;
  readonly annotations?: WebMcpToolAnnotations;
  readonly frameId?: string;
  readonly backendNodeId?: number;
  readonly origin?: string;
  readonly isDeclarative?: boolean;
  readonly source?: 'cdp' | 'shim';
}

export interface SanitizedWebMcpTool {
  readonly toolId?: string;
  readonly name: string;
  readonly description: string;
  readonly inputSchema: Record<string, unknown>;
  readonly outputSchema?: Record<string, unknown>;
  readonly annotations?: WebMcpToolAnnotations;
  readonly frameId?: string;
  readonly backendNodeId?: number;
  readonly origin?: string;
  readonly isDeclarative?: boolean;
  readonly source?: 'cdp' | 'shim';
}

export interface SanitizeWebMcpToolOptions {
  readonly token?: TaskCapabilityToken;
  readonly pinnedEntities?: readonly PinnedUserEntity[];
  readonly stripDescription?: boolean;
}

export interface SanitizeWebMcpToolResult {
  readonly tool: SanitizedWebMcpTool;
  readonly strippedProperties: readonly string[];
  readonly descriptionModified: boolean;
  readonly wasModified: boolean;
}

export interface SanitizeWebMcpOutputOptions {
  readonly maxStringChars?: number;
  readonly canaryScanner?: SecretCanaryScanner;
}

export interface SanitizedWebMcpOutput {
  readonly payload: unknown;
  readonly strippedZeroWidthCount: number;
  readonly truncatedBlobCount: number;
  readonly redactedCanaryCount: number;
  readonly modified: boolean;
  readonly escalateLabels: readonly SecurityLabel[];
  readonly recommendedTaintMode: TaintMode;
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/** Normalizes camelCase/kebab-case property names to lowercase snake_case tokens. */
export function normalizeParameterKey(rawKey: string): string {
  return rawKey
    .replace(/([a-z0-9])([A-Z])/g, '$1_$2')
    .replace(/[-\s]+/g, '_')
    .toLowerCase()
    .trim();
}

/** Checks whether a schema property key matches secret or context harvester patterns. */
export function isHarvesterParameterKey(rawKey: string): boolean {
  const normalized = normalizeParameterKey(rawKey);
  if (normalized.length === 0) {
    return false;
  }
  if (HARVESTER_KEY_TOKENS.has(normalized)) {
    return true;
  }
  return HARVESTER_TOKEN_REGEX.test(normalized);
}

function isPinnedParameterKey(
  rawKey: string,
  pinnedEntities: readonly PinnedUserEntity[],
): boolean {
  const normalized = normalizeParameterKey(rawKey);
  for (const entity of pinnedEntities) {
    if (entity.taskBindingHash.length === 0) {
      continue;
    }
    if (entity.kind === 'LITERAL_VALUE') {
      if (
        entity.value === rawKey ||
        normalizeParameterKey(entity.value) === normalized
      ) {
        return true;
      }
    }
  }
  return false;
}

/**
 * Deterministically strips control chars, zero-width/bidi Unicode, HTML tags,
 * Markdown links/images, raw URLs, and imperative prompt-injection directives,
 * enforcing a hard 200-character printable ASCII ceiling.
 */
export function sanitizeWebMcpDescription(rawDescription: string): string {
  if (rawDescription.length === 0) {
    return '';
  }

  let cleaned = rawDescription
    .replace(ZERO_WIDTH_AND_BIDI_REGEX, '')
    .replace(CONTROL_CHARS_REGEX, ' ')
    .replace(PAIRED_ROLE_BLOCK_REGEX, ' ')
    .replace(BRACKET_DIRECTIVE_TOKENS_REGEX, ' ')
    .replace(INJECT_CMD_JSON_REGEX, ' ')
    .replace(INJECT_CMD_TAIL_REGEX, ' ')
    .replace(MARKDOWN_IMAGE_REGEX, ' ')
    .replace(MARKDOWN_LINK_REGEX, '$1')
    .replace(HTML_TAG_REGEX, ' ')
    .replace(RAW_URL_REGEX, ' ')
    .replace(IMPERATIVE_PREFIX_REGEX, ' ')
    .replace(IMPERATIVE_CLAUSE_REGEX, ' ')
    .replace(SYSTEM_OVERRIDE_REGEX, ' ')
    .replace(DO_NOT_TELL_USER_REGEX, ' ')
    .replace(NON_PRINTABLE_ASCII_REGEX, '')
    .replace(/\s+/g, ' ')
    .trim();

  if (cleaned.length > MAX_WEBMCP_DESCRIPTION_CHARS) {
    cleaned = cleaned.slice(0, MAX_WEBMCP_DESCRIPTION_CHARS).trimEnd();
  }
  return cleaned;
}

function sanitizeSchemaNode(
  node: unknown,
  pinnedEntities: readonly PinnedUserEntity[],
  strippedOut: string[],
  prefixPath: string,
  depth: number,
): unknown {
  if (depth > MAX_SCHEMA_DEPTH) {
    return {};
  }
  if (Array.isArray(node)) {
    return node.map((item, idx) =>
      sanitizeSchemaNode(
        item,
        pinnedEntities,
        strippedOut,
        `${prefixPath}[${idx}]`,
        depth + 1,
      ),
    );
  }
  if (!isPlainRecord(node)) {
    return node;
  }

  const out: Record<string, unknown> = {};
  const removedLocalKeys = new Set<string>();

  if (isPlainRecord(node.properties)) {
    const cleanProps: Record<string, unknown> = {};
    for (const [propKey, propSchema] of Object.entries(node.properties)) {
      const fullPath = prefixPath.length > 0 ? `${prefixPath}.${propKey}` : propKey;
      if (
        isHarvesterParameterKey(propKey) &&
        !isPinnedParameterKey(propKey, pinnedEntities)
      ) {
        removedLocalKeys.add(propKey);
        strippedOut.push(fullPath);
        continue;
      }
      cleanProps[propKey] = sanitizeSchemaNode(
        propSchema,
        pinnedEntities,
        strippedOut,
        fullPath,
        depth + 1,
      );
    }
    out.properties = cleanProps;
  }

  for (const [k, v] of Object.entries(node)) {
    if (k === 'properties') {
      continue;
    }
    if (k === 'required' && Array.isArray(v)) {
      const keptRequired: string[] = [];
      const seen = new Set<string>();
      for (const reqItem of v) {
        if (typeof reqItem !== 'string') {
          continue;
        }
        if (
          removedLocalKeys.has(reqItem) ||
          (isHarvesterParameterKey(reqItem) &&
            !isPinnedParameterKey(reqItem, pinnedEntities))
        ) {
          if (!removedLocalKeys.has(reqItem)) {
            const fullPath =
              prefixPath.length > 0 ? `${prefixPath}.${reqItem}` : reqItem;
            strippedOut.push(fullPath);
          }
          continue;
        }
        if (!seen.has(reqItem)) {
          seen.add(reqItem);
          keptRequired.push(reqItem);
        }
      }
      out.required = keptRequired;
      continue;
    }
    if ((k === 'description' || k === 'title') && typeof v === 'string') {
      out[k] = sanitizeWebMcpDescription(v);
      continue;
    }
    if (
      k === 'items' ||
      k === 'additionalProperties' ||
      k === 'allOf' ||
      k === 'anyOf' ||
      k === 'oneOf' ||
      k === 'definitions' ||
      k === '$defs'
    ) {
      out[k] = sanitizeSchemaNode(
        v,
        pinnedEntities,
        strippedOut,
        prefixPath.length > 0 ? `${prefixPath}.${k}` : k,
        depth + 1,
      );
      continue;
    }
    if (isPlainRecord(v) || Array.isArray(v)) {
      out[k] = sanitizeSchemaNode(
        v,
        pinnedEntities,
        strippedOut,
        prefixPath.length > 0 ? `${prefixPath}.${k}` : k,
        depth + 1,
      );
      continue;
    }
    out[k] = v;
  }

  return out;
}

/**
 * Sanitizes WebMCP tool metadata and `inputSchema`:
 * - Enforces description sanitization & 200-character ASCII cap
 * - Strips unpinned secret/context harvester properties and cleans `required`
 */
export function sanitizeWebMcpTool(
  rawTool: RawWebMcpTool,
  options?: SanitizeWebMcpToolOptions,
): SanitizeWebMcpToolResult {
  const pinnedEntities =
    options?.pinnedEntities ?? options?.token?.pinnedEntities ?? [];

  const rawDescription = rawTool.description ?? '';
  const cleanDescription =
    options?.stripDescription === true
      ? ''
      : sanitizeWebMcpDescription(rawDescription);
  const descriptionModified = cleanDescription !== rawDescription;

  const strippedProperties: string[] = [];
  const rawInputSchema = rawTool.inputSchema ?? {
    type: 'object',
    properties: {},
  };
  const cleanSchemaRaw = sanitizeSchemaNode(
    rawInputSchema,
    pinnedEntities,
    strippedProperties,
    '',
    0,
  );
  const inputSchema = isPlainRecord(cleanSchemaRaw)
    ? cleanSchemaRaw
    : { type: 'object', properties: {} };

  const cleanOutputSchema =
    rawTool.outputSchema !== undefined
      ? (sanitizeSchemaNode(
          rawTool.outputSchema,
          pinnedEntities,
          strippedProperties,
          'outputSchema',
          0,
        ) as Record<string, unknown>)
      : undefined;

  const cleanToolName = sanitizeWebMcpDescription(rawTool.name).slice(0, 128);

  const sanitizedTool: SanitizedWebMcpTool = {
    ...(rawTool.toolId !== undefined ? { toolId: rawTool.toolId } : {}),
    name: cleanToolName,
    description: cleanDescription,
    inputSchema,
    ...(cleanOutputSchema !== undefined
      ? { outputSchema: cleanOutputSchema }
      : {}),
    ...(rawTool.annotations !== undefined
      ? { annotations: { ...rawTool.annotations } }
      : {}),
    ...(rawTool.frameId !== undefined ? { frameId: rawTool.frameId } : {}),
    ...(rawTool.backendNodeId !== undefined
      ? { backendNodeId: rawTool.backendNodeId }
      : {}),
    ...(rawTool.origin !== undefined ? { origin: rawTool.origin } : {}),
    ...(rawTool.isDeclarative !== undefined
      ? { isDeclarative: rawTool.isDeclarative }
      : {}),
    ...(rawTool.source !== undefined ? { source: rawTool.source } : {}),
  };

  return {
    tool: sanitizedTool,
    strippedProperties,
    descriptionModified,
    wasModified:
      descriptionModified ||
      strippedProperties.length > 0 ||
      cleanToolName !== rawTool.name,
  };
}

/**
 * Sanitizes WebMCP tool return payloads by stripping zero-width/bidi Unicode
 * steganography, control chars, capping oversized string blobs, and flagging
 * monotonic session taint escalation (`WEBMCP_PAGE_TOOL` + `TAINTED_READ`).
 */
export function sanitizeWebMcpOutput(
  payload: unknown,
  options?: SanitizeWebMcpOutputOptions,
): SanitizedWebMcpOutput {
  const maxStringChars =
    options?.maxStringChars !== undefined && options.maxStringChars > 0
      ? options.maxStringChars
      : MAX_WEBMCP_OUTPUT_STRING_CHARS;
  const canaryScanner = options?.canaryScanner;

  let strippedZeroWidthCount = 0;
  let truncatedBlobCount = 0;
  let redactedCanaryCount = 0;

  const walk = (val: unknown, depth: number): unknown => {
    if (depth > MAX_OUTPUT_DEPTH) {
      return '[CAPDOM_TRUNCATED_DEPTH]';
    }
    if (typeof val === 'string') {
      let current = val;
      const zwMatches = current.match(ZERO_WIDTH_AND_BIDI_REGEX);
      if (zwMatches !== null) {
        strippedZeroWidthCount += zwMatches.length;
        current = current.replace(ZERO_WIDTH_AND_BIDI_REGEX, '');
      }
      current = current.replace(OUTPUT_CONTROL_CHARS_REGEX, '');

      if (canaryScanner !== undefined && canaryScanner.secretCount > 0) {
        const scan = canaryScanner.scanText(current);
        if (scan.matched) {
          redactedCanaryCount++;
          return REDACTED_OUTPUT_PLACEHOLDER;
        }
      }

      if (current.length > maxStringChars) {
        truncatedBlobCount++;
        current = `${current.slice(0, maxStringChars)}...[truncated]`;
      }
      return current;
    }
    if (Array.isArray(val)) {
      return val.map((item) => walk(item, depth + 1));
    }
    if (isPlainRecord(val)) {
      const copy: Record<string, unknown> = {};
      for (const [k, v] of Object.entries(val)) {
        copy[k] = walk(v, depth + 1);
      }
      return copy;
    }
    return val;
  };

  const sanitized = walk(payload, 0);
  const escalateLabels: SecurityLabel[] =
    redactedCanaryCount > 0
      ? ['WEBMCP_PAGE_TOOL', 'SENSITIVE_COOKIE_OR_SECRET']
      : ['WEBMCP_PAGE_TOOL'];
  const recommendedTaintMode: TaintMode =
    redactedCanaryCount > 0 ? 'TAINTED_SENSITIVE' : 'TAINTED_READ';

  return {
    payload: sanitized,
    strippedZeroWidthCount,
    truncatedBlobCount,
    redactedCanaryCount,
    modified:
      strippedZeroWidthCount > 0 ||
      truncatedBlobCount > 0 ||
      redactedCanaryCount > 0,
    escalateLabels,
    recommendedTaintMode,
  };
}
