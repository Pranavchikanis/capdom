import type {
  IntegrityLevel,
  ProvenanceSet,
  SecurityLabel,
  SessionTaintView,
  TaintMode,
} from './types.js';

const INTEGRITY_BY_LABEL: Record<SecurityLabel, IntegrityLevel> = {
  USER_INTENT: 4,
  TRUSTED_ORIGIN: 3,
  WEBMCP_PAGE_TOOL: 2,
  UNTRUSTED_DOM: 1,
  CROSS_ORIGIN_IFRAME: 0,
  // Confidentiality label does not override control integrity on its own.
  SENSITIVE_COOKIE_OR_SECRET: 3,
};

const TAINT_MODE_RANK: Record<TaintMode, number> = {
  CLEAN: 0,
  TAINTED_READ: 1,
  TAINTED_SENSITIVE: 2,
};

const HIERARCHICAL_ORIGIN_SCHEMES = new Set([
  'http:',
  'https:',
  'ws:',
  'wss:',
  'ftp:',
]);

export const EMPTY_PROVENANCE: ProvenanceSet = {
  labels: new Set<SecurityLabel>(),
  minIntegrity: 4,
  hasConfidentialData: false,
  sourceOrigins: new Set<string>(),
};

/** Computes the integrity floor across a set of security labels. */
export function computeMinIntegrity(
  labels: Iterable<SecurityLabel>,
  baseIntegrity: IntegrityLevel = 4,
): IntegrityLevel {
  let minLevel: IntegrityLevel = baseIntegrity;
  for (const label of labels) {
    const level = INTEGRITY_BY_LABEL[label];
    if (level < minLevel) {
      minLevel = level;
    }
  }
  return minLevel;
}

/** Creates an immutable ProvenanceSet with consistent minIntegrity and confidentiality flags. */
export function createProvenanceSet(
  labels: Iterable<SecurityLabel>,
  sourceOrigins: Iterable<string> = [],
  options?: { hasConfidentialData?: boolean; minIntegrity?: IntegrityLevel },
): ProvenanceSet {
  const labelSet = new Set<SecurityLabel>(labels);
  const originSet = new Set<string>();
  for (const rawOrigin of sourceOrigins) {
    if (rawOrigin.length > 0) {
      originSet.add(rawOrigin === 'null' ? 'null' : normalizeOrigin(rawOrigin));
    }
  }
  const hasConfidentialData =
    Boolean(options?.hasConfidentialData) ||
    labelSet.has('SENSITIVE_COOKIE_OR_SECRET');
  const baseIntegrity = options?.minIntegrity ?? 4;
  const minIntegrity = computeMinIntegrity(labelSet, baseIntegrity);

  return {
    labels: labelSet,
    minIntegrity,
    hasConfidentialData,
    sourceOrigins: originSet,
  };
}

/**
 * Lattice join (a ⊔ b):
 * - Union of SecurityLabels
 * - Minimum of integrity levels (most conservative trust bound)
 * - Disjunction of confidentiality flag
 * - Union of source origins
 */
export function joinProvenance(a: ProvenanceSet, b: ProvenanceSet): ProvenanceSet {
  const labels = new Set<SecurityLabel>(a.labels);
  for (const label of b.labels) {
    labels.add(label);
  }

  const sourceOrigins = new Set<string>(a.sourceOrigins);
  for (const origin of b.sourceOrigins) {
    sourceOrigins.add(origin);
  }

  const minIntegrity = Math.min(
    computeMinIntegrity(labels, a.minIntegrity),
    b.minIntegrity,
  ) as IntegrityLevel;

  const hasConfidentialData =
    a.hasConfidentialData ||
    b.hasConfidentialData ||
    labels.has('SENSITIVE_COOKIE_OR_SECRET');

  return {
    labels,
    minIntegrity,
    hasConfidentialData,
    sourceOrigins,
  };
}

/**
 * Strict RFC 6454 origin normalization (`scheme://host[:port]`).
 * Returns `'null'` for opaque origins (`about:blank`, `data:`, `javascript:`, `file:`).
 * Throws for malformed URLs or control-character injection attempts.
 */
export function normalizeOrigin(rawUrl: string): string {
  if (typeof rawUrl !== 'string') {
    throw new TypeError('Origin input must be a string');
  }
  const trimmed = rawUrl.trim();
  if (trimmed.length === 0) {
    throw new Error('Cannot normalize empty URL');
  }
  // Reject C0 controls / CR / LF / TAB to prevent parser differential smuggling.
  if (/[\u0000-\u001f\u007f]/.test(trimmed)) {
    throw new Error('URL contains disallowed control characters');
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error(`Invalid URL for RFC 6454 normalization: ${trimmed}`);
  }

  if (parsed.protocol === 'blob:') {
    if (parsed.origin === 'null') {
      return 'null';
    }
    return parsed.origin.toLowerCase();
  }

  if (!HIERARCHICAL_ORIGIN_SCHEMES.has(parsed.protocol)) {
    return 'null';
  }

  if (parsed.hostname.length === 0) {
    throw new Error(`URL missing hostname: ${trimmed}`);
  }

  // WHATWG URL.origin lowercases scheme and host, strips userinfo/path/query/fragment,
  // and strips default ports (:80 for http/ws, :443 for https/wss, :21 for ftp).
  return parsed.origin;
}

/** Safe variant of normalizeOrigin returning null instead of throwing. */
export function tryNormalizeOrigin(rawUrl: string): string | null {
  try {
    return normalizeOrigin(rawUrl);
  } catch {
    return null;
  }
}

export interface TaintTransitionRecord {
  readonly from: TaintMode;
  readonly to: TaintMode;
  readonly origin: string;
  readonly labels: readonly SecurityLabel[];
}

/**
 * Monotonic per-session Taint FSM enforcing:
 * CLEAN -> TAINTED_READ -> TAINTED_SENSITIVE
 * Zero automatic decay within a task.
 */
export class SessionTaintFSM implements SessionTaintView {
  private _mode: TaintMode = 'CLEAN';
  private _provenance: ProvenanceSet = EMPTY_PROVENANCE;
  private readonly _transitions: TaintTransitionRecord[] = [];

  get mode(): TaintMode {
    return this._mode;
  }

  get provenance(): ProvenanceSet {
    return this._provenance;
  }

  get transitions(): readonly TaintTransitionRecord[] {
    return this._transitions;
  }

  /**
   * Observes new provenance data for the session and escalates taint monotonically.
   * Never lowers taint mode or removes labels/origins.
   */
  observe(labels: Iterable<SecurityLabel>, sourceOrigin?: string): TaintMode {
    const origins =
      sourceOrigin !== undefined && sourceOrigin.length > 0 ? [sourceOrigin] : [];
    const delta = createProvenanceSet(labels, origins);
    return this.escalateWithProvenance(delta, sourceOrigin ?? '');
  }

  /** Marks session as having ingested untrusted DOM / AX / WebMCP / cross-origin iframe content. */
  recordUntrustedRead(sourceOrigin: string, isCrossOriginIframe = false): TaintMode {
    const labels: SecurityLabel[] = isCrossOriginIframe
      ? ['UNTRUSTED_DOM', 'CROSS_ORIGIN_IFRAME']
      : ['UNTRUSTED_DOM'];
    return this.observe(labels, sourceOrigin);
  }

  /** Marks session as having observed sensitive cookies, passwords, or secret tokens. */
  recordSensitiveRead(sourceOrigin: string): TaintMode {
    return this.observe(['SENSITIVE_COOKIE_OR_SECRET'], sourceOrigin);
  }

  /** Marks session as having observed a page-registered WebMCP tool or output. */
  recordWebMcpObservation(
    sourceOrigin: string,
    isCrossOriginIframe = false,
  ): TaintMode {
    const labels: SecurityLabel[] = isCrossOriginIframe
      ? ['WEBMCP_PAGE_TOOL', 'CROSS_ORIGIN_IFRAME']
      : ['WEBMCP_PAGE_TOOL'];
    return this.observe(labels, sourceOrigin);
  }

  /**
   * Monotonic mode escalation helper; downward transitions (e.g. TAINTED_SENSITIVE -> CLEAN)
   * are silently ignored so taint can never decay within a task.
   */
  escalateMode(requestedMode: TaintMode, sourceOrigin = ''): TaintMode {
    if (TAINT_MODE_RANK[requestedMode] <= TAINT_MODE_RANK[this._mode]) {
      return this._mode;
    }
    const prev = this._mode;
    this._mode = requestedMode;
    this._transitions.push({
      from: prev,
      to: requestedMode,
      origin: sourceOrigin,
      labels: [],
    });
    return this._mode;
  }

  escalateWithProvenance(delta: ProvenanceSet, sourceOrigin = ''): TaintMode {
    const prevMode = this._mode;
    this._provenance = joinProvenance(this._provenance, delta);

    let impliedMode: TaintMode = this._mode;
    if (
      this._provenance.hasConfidentialData ||
      this._provenance.labels.has('SENSITIVE_COOKIE_OR_SECRET')
    ) {
      impliedMode = 'TAINTED_SENSITIVE';
    } else if (
      this._provenance.labels.has('UNTRUSTED_DOM') ||
      this._provenance.labels.has('CROSS_ORIGIN_IFRAME') ||
      this._provenance.labels.has('WEBMCP_PAGE_TOOL')
    ) {
      impliedMode = 'TAINTED_READ';
    }

    if (TAINT_MODE_RANK[impliedMode] > TAINT_MODE_RANK[this._mode]) {
      this._mode = impliedMode;
      this._transitions.push({
        from: prevMode,
        to: impliedMode,
        origin: sourceOrigin,
        labels: [...delta.labels],
      });
    }

    return this._mode;
  }
}
