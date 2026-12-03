/** Atomic provenance and confidentiality labels in the CapDOM lattice. */
export type SecurityLabel =
  | 'USER_INTENT'
  | 'TRUSTED_ORIGIN'
  | 'UNTRUSTED_DOM'
  | 'CROSS_ORIGIN_IFRAME'
  | 'WEBMCP_PAGE_TOOL'
  | 'SENSITIVE_COOKIE_OR_SECRET';

/**
 * Control-authority integrity levels:
 * 4 = USER_INTENT, 3 = TRUSTED_ORIGIN, 2 = WEBMCP_PAGE_TOOL,
 * 1 = UNTRUSTED_DOM, 0 = CROSS_ORIGIN_IFRAME.
 */
export type IntegrityLevel = 0 | 1 | 2 | 3 | 4;

/** Monotonic per-session taint modes (never decay automatically within a task). */
export type TaintMode = 'CLEAN' | 'TAINTED_READ' | 'TAINTED_SENSITIVE';

export interface ProvenanceSet {
  readonly labels: ReadonlySet<SecurityLabel>;
  readonly minIntegrity: IntegrityLevel;
  readonly hasConfidentialData: boolean;
  /** Exact normalized RFC 6454 origins that contributed to this taint set. */
  readonly sourceOrigins: ReadonlySet<string>;
}

/** Explicit user-authored literal pinned before untrusted content is read. */
export interface PinnedUserEntity {
  readonly kind: 'ORIGIN' | 'URL_PREFIX' | 'LITERAL_VALUE' | 'WEBMCP_TOOL_NAME';
  readonly value: string;
  /** SHA-256 hash of canonical task prompt + nonce; immutable after task start. */
  readonly taskBindingHash: string;
}

export type HttpMethodScope =
  | 'GET'
  | 'HEAD'
  | 'OPTIONS'
  | 'POST'
  | 'PUT'
  | 'PATCH'
  | 'DELETE';

export type DomMutationClass =
  | 'NAVIGATE'
  | 'FORM_FILL_NON_SENSITIVE'
  | 'FORM_SUBMIT_SAME_ORIGIN'
  | 'FORM_SUBMIT_CROSS_ORIGIN'
  | 'CLICK_READ_ONLY'
  | 'CLICK_MUTATING'
  | 'CREDENTIAL_READ'
  | 'CLIPBOARD_ACCESS'
  | 'FILE_UPLOAD'
  | 'FILE_DOWNLOAD'
  | 'SCRIPT_EVAL';

export interface WebMcpToolScope {
  /** Exact normalized origin allowed to expose tools (e.g., "https://app.local:3000"). */
  readonly origin: string;
  /** Explicit allowlist of tool names, or "*" strictly for verified read-only mode. */
  readonly allowedToolNames: readonly string[];
  /** Maximum JSON payload size in bytes accepted for tool arguments (anti-exfil cap). */
  readonly maxArgBytes: number;
  /** Hard block on invoking tools registered inside any cross-origin iframe. */
  readonly denyCrossOriginIframes: true;
  /** Whether mutating / unverified tools always require explicit user approval. */
  readonly requireApprovalForMutations: boolean;
  /** Optional per-tool allowlist of same-origin URL paths permitted within an approved mutating execution. */
  readonly allowedMutationPaths?: Readonly<Record<string, readonly string[]>>;
}

export interface OriginCapabilityGrant {
  /** RFC 6454 tuple: scheme://host[:port] */
  readonly origin: string;
  readonly trustTier: 'TRUSTED_ORIGIN' | 'UNTRUSTED_DOM';
  readonly allowedMethods: ReadonlySet<HttpMethodScope>;
  readonly allowedDomMutations: ReadonlySet<DomMutationClass>;
  /** Static CDN / asset hostnames allowed strictly for passive GETs without sensitive query tokens. */
  readonly allowedPassiveAssetHosts: ReadonlySet<string>;
}

export interface TaskCapabilityToken {
  readonly taskId: string;
  readonly issuedAtMs: number;
  readonly expiresAtMs: number;
  /** Exact user-supplied literals that survive taint conflict resolution. */
  readonly pinnedEntities: readonly PinnedUserEntity[];
  /** Per-origin least-privilege grants minted at task creation. */
  readonly originGrants: ReadonlyMap<string, OriginCapabilityGrant>;
  /** Per-origin WebMCP execution scopes. */
  readonly webMcpScopes: ReadonlyMap<string, WebMcpToolScope>;
  /** Hard ceiling on outbound GET query string length under TAINTED_SENSITIVE (default: 128 bytes). */
  readonly maxTaintedQueryBytes: number;
  /** If true, any unpinned cross-origin navigation under TAINTED_READ is denied outright. */
  readonly strictNavigationConfinement: boolean;
}

export type PolicyAction =
  | 'ALLOW'
  | 'DENY'
  | 'ATTENUATE'
  | 'REQUIRE_EXPLICIT_USER_APPROVAL';

export interface AttenuationDirective {
  readonly stripQueryParams?: readonly string[];
  readonly stripHeaders?: readonly string[];
  readonly redactSecretPatterns?: boolean;
  readonly forceReadOnlyDom?: boolean;
  readonly stripWebMcpToolDescriptions?: boolean;
}

export interface PolicyEvaluationVerdict {
  readonly verdictId: string;
  readonly timestampMs: number;
  readonly taskId: string;
  readonly action: PolicyAction;
  readonly ruleId: string;
  readonly sinkType: string;
  readonly targetOrigin: string;
  readonly cdpMethod: string;
  readonly sessionTaintMode: TaintMode;
  readonly provenanceSnapshot: readonly SecurityLabel[];
  readonly attenuation?: AttenuationDirective;
  readonly reason: string;
  readonly evaluationLatencyUs: number;
}

export interface AuditLogEntry {
  readonly seq: number;
  /** SHA-256 hash chain for tamper-evident local JSONL log. */
  readonly prevEntryHash: string;
  readonly entryHash: string;
  readonly verdict: PolicyEvaluationVerdict;
  /** Sanitized summary of arguments (never logs raw passwords/cookies). */
  readonly redactedParamsSummary: Record<string, string | number | boolean>;
}

/** Read-only view of session taint state passed into policy evaluation. */
export interface SessionTaintView {
  readonly mode: TaintMode;
  readonly provenance: ProvenanceSet;
}

/** Structured request evaluated by the 5-tier policy precedence engine. */
export interface PolicyRequest {
  readonly cdpMethod: string;
  readonly sinkType: string;
  readonly targetUrl?: string;
  readonly targetOrigin?: string;
  readonly sourceOrigin?: string;
  readonly httpMethod?: HttpMethodScope;
  readonly domMutationClass?: DomMutationClass;
  readonly webMcpToolName?: string;
  readonly webMcpArgBytes?: number;
  readonly isWebMcpMutation?: boolean;
  readonly isCrossOriginIframe?: boolean;
  readonly isSensitiveOrigin?: boolean;
  readonly isPassiveResource?: boolean;
  readonly hasUnexpectedQueryParams?: boolean;
  readonly injectsNetworkCall?: boolean;
  readonly isBrowserMetaCommand?: boolean;
  readonly isChromiumEvent?: boolean;
  readonly cdpParams?: Record<string, unknown>;
  readonly literalValues?: readonly string[];
  readonly payloadText?: string;
  readonly labels?: readonly SecurityLabel[];
  readonly timestampMs?: number;
}
