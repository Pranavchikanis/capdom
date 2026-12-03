import { createHash } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import type { SecretCanaryScanner } from '../lattice/canary.js';
import type { AuditLogEntry, PolicyEvaluationVerdict } from '../lattice/types.js';

export const GENESIS_AUDIT_HASH = '0'.repeat(64);

const SENSITIVE_KEY_PATTERN =
  /password|passwd|secret|token|cookie|authorization|auth|credential|apikey|api_key/i;

const MAX_PARAM_VALUE_LENGTH = 256;

/**
 * Produces deterministic canonical JSON matching JSON.stringify's undefined-omission
 * semantics while recursively sorting all object keys lexicographically.
 */
export function canonicalJson(value: unknown): string {
  if (value === null || typeof value === 'boolean' || typeof value === 'number' || typeof value === 'string') {
    return JSON.stringify(value);
  }

  if (Array.isArray(value)) {
    const items = value.map((item) =>
      item === undefined || typeof item === 'function' || typeof item === 'symbol'
        ? 'null'
        : canonicalJson(item),
    );
    return `[${items.join(',')}]`;
  }

  if (typeof value === 'object') {
    const record = value as Record<string, unknown>;
    const keys = Object.keys(record).sort();
    const parts: string[] = [];
    for (const key of keys) {
      const propVal = record[key];
      if (
        propVal === undefined ||
        typeof propVal === 'function' ||
        typeof propVal === 'symbol'
      ) {
        continue;
      }
      parts.push(`${JSON.stringify(key)}:${canonicalJson(propVal)}`);
    }
    return `{${parts.join(',')}}`;
  }

  return 'null';
}

/** Computes `sha256(prevEntryHash + canonicalJson({ verdict, redactedParamsSummary }))`. */
export function computeAuditEntryHash(
  prevEntryHash: string,
  verdict: PolicyEvaluationVerdict,
  redactedParamsSummary: Record<string, string | number | boolean>,
): string {
  const payload = canonicalJson({ verdict, redactedParamsSummary });
  return createHash('sha256')
    .update(prevEntryHash, 'utf8')
    .update(payload, 'utf8')
    .digest('hex');
}

function sanitizeParamValue(
  key: string,
  value: unknown,
  canaryScanner?: SecretCanaryScanner,
): string | number | boolean {
  if (SENSITIVE_KEY_PATTERN.test(key)) {
    return '[CAPDOM_REDACTED_SECRET]';
  }

  if (typeof value === 'boolean') {
    return value;
  }

  if (typeof value === 'number') {
    return Number.isFinite(value) ? value : String(value);
  }

  const rawText =
    typeof value === 'string'
      ? value
      : value === undefined
        ? ''
        : JSON.stringify(value) ?? '';

  if (canaryScanner !== undefined && rawText.length > 0) {
    if (canaryScanner.scanText(rawText).matched) {
      return '[CAPDOM_REDACTED_SECRET]';
    }
  }

  if (rawText.length > MAX_PARAM_VALUE_LENGTH) {
    return `${rawText.slice(0, MAX_PARAM_VALUE_LENGTH)}...[truncated]`;
  }
  return rawText;
}

/** Redacts sensitive keys and canary matches from arbitrary CDP parameter objects. */
export function redactParamsSummary(
  params: Record<string, unknown> | undefined,
  canaryScanner?: SecretCanaryScanner,
): Record<string, string | number | boolean> {
  if (params === undefined) {
    return {};
  }
  const summary: Record<string, string | number | boolean> = {};
  for (const key of Object.keys(params)) {
    const val = params[key];
    if (val === undefined) {
      continue;
    }
    summary[key] = sanitizeParamValue(key, val, canaryScanner);
  }
  return summary;
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function isRedactedSummary(
  value: unknown,
): value is Record<string, string | number | boolean> {
  if (!isPlainRecord(value)) {
    return false;
  }
  for (const v of Object.values(value)) {
    if (
      typeof v !== 'string' &&
      typeof v !== 'number' &&
      typeof v !== 'boolean'
    ) {
      return false;
    }
  }
  return true;
}

function isParsedAuditLogEntry(value: unknown): value is AuditLogEntry {
  if (!isPlainRecord(value)) {
    return false;
  }
  if (
    typeof value.seq !== 'number' ||
    !Number.isInteger(value.seq) ||
    value.seq < 0
  ) {
    return false;
  }
  if (
    typeof value.prevEntryHash !== 'string' ||
    typeof value.entryHash !== 'string'
  ) {
    return false;
  }
  if (!isPlainRecord(value.verdict)) {
    return false;
  }
  if (!isRedactedSummary(value.redactedParamsSummary)) {
    return false;
  }
  return true;
}

export interface AuditLogVerificationResult {
  readonly valid: boolean;
  readonly entries: number;
  readonly brokenAtSeq?: number;
}

/**
 * Verifies the cryptographic SHA-256 hash chain of a newline-delimited JSON audit log.
 * Detects any tampered, deleted, injected, or reordered line.
 */
export async function verifyAuditLog(
  filePath: string,
): Promise<AuditLogVerificationResult> {
  const rawContent = await fs.promises.readFile(filePath, 'utf8');
  if (rawContent.length === 0) {
    return { valid: true, entries: 0 };
  }

  let normalized = rawContent.replace(/\r\n/g, '\n');
  if (normalized.endsWith('\n')) {
    normalized = normalized.slice(0, -1);
  }

  if (normalized.length === 0) {
    return { valid: true, entries: 0 };
  }

  const lines = normalized.split('\n');
  let expectedSeq = 0;
  let expectedPrevHash = GENESIS_AUDIT_HASH;

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (line === undefined || line.length === 0) {
      return { valid: false, entries: i, brokenAtSeq: expectedSeq };
    }

    let parsed: unknown;
    try {
      parsed = JSON.parse(line);
    } catch {
      return { valid: false, entries: i, brokenAtSeq: expectedSeq };
    }

    if (!isParsedAuditLogEntry(parsed)) {
      return { valid: false, entries: i, brokenAtSeq: expectedSeq };
    }

    if (parsed.seq !== expectedSeq) {
      return { valid: false, entries: i, brokenAtSeq: expectedSeq };
    }

    if (parsed.prevEntryHash !== expectedPrevHash) {
      return { valid: false, entries: i, brokenAtSeq: parsed.seq };
    }

    const recomputedHash = computeAuditEntryHash(
      parsed.prevEntryHash,
      parsed.verdict,
      parsed.redactedParamsSummary,
    );
    if (parsed.entryHash !== recomputedHash) {
      return { valid: false, entries: i, brokenAtSeq: parsed.seq };
    }

    expectedSeq++;
    expectedPrevHash = parsed.entryHash;
  }

  return { valid: true, entries: lines.length };
}

/**
 * Asynchronous hash-chained NDJSON audit logger backed by `fs.createWriteStream`.
 */
export class HashChainedAuditLogger {
  private readonly filePath: string;
  private readonly stream: fs.WriteStream;
  private nextSeq = 0;
  private prevEntryHash = GENESIS_AUDIT_HASH;
  private pendingWriteCount = 0;
  private flushWaiters: Array<{
    resolve: () => void;
    reject: (err: Error) => void;
  }> = [];
  private streamError: Error | null = null;
  private closed = false;

  private readonly onWriteDone = (err?: Error | null): void => {
    if (err) {
      this.streamError = err;
    }
    if (this.pendingWriteCount > 0) {
      this.pendingWriteCount--;
    }
    if (this.pendingWriteCount === 0 && this.flushWaiters.length > 0) {
      const waiters = this.flushWaiters.splice(0);
      const streamErr = this.streamError;
      for (const w of waiters) {
        if (streamErr !== null) {
          w.reject(streamErr);
        } else {
          w.resolve();
        }
      }
    }
  };

  constructor(filePath: string) {
    this.filePath = path.resolve(filePath);
    fs.mkdirSync(path.dirname(this.filePath), { recursive: true });

    // If appending to an existing non-empty log, resume sequence and hash chain from tail.
    if (fs.existsSync(this.filePath)) {
      const stat = fs.statSync(this.filePath);
      if (stat.size > 0) {
        const existing = fs.readFileSync(this.filePath, 'utf8').trimEnd();
        if (existing.length > 0) {
          const lastNewline = existing.lastIndexOf('\n');
          const lastLine =
            lastNewline >= 0 ? existing.slice(lastNewline + 1) : existing;
          const parsed: unknown = JSON.parse(lastLine);
          if (!isParsedAuditLogEntry(parsed)) {
            throw new Error(
              `Cannot resume corrupted audit log at ${this.filePath}`,
            );
          }
          this.nextSeq = parsed.seq + 1;
          this.prevEntryHash = parsed.entryHash;
        }
      }
    }

    this.stream = fs.createWriteStream(this.filePath, {
      flags: 'a',
      encoding: 'utf8',
    });
    this.stream.on('error', (err) => {
      this.streamError = err;
    });
  }

  get logFilePath(): string {
    return this.filePath;
  }

  get entryCount(): number {
    return this.nextSeq;
  }

  /**
   * Appends a hash-chained AuditLogEntry asynchronously off the hot path.
   * Sequence numbers and hash links are chained synchronously before stream dispatch.
   */
  log(
    verdict: PolicyEvaluationVerdict,
    rawParams?: Record<string, unknown>,
    canaryScanner?: SecretCanaryScanner,
  ): AuditLogEntry {
    if (this.closed) {
      throw new Error('Audit logger has already been closed');
    }

    const redactedParamsSummary = redactParamsSummary(rawParams, canaryScanner);
    const seq = this.nextSeq;
    const prevEntryHash = this.prevEntryHash;
    const entryHash = computeAuditEntryHash(
      prevEntryHash,
      verdict,
      redactedParamsSummary,
    );

    const entry: AuditLogEntry = {
      seq,
      prevEntryHash,
      entryHash,
      verdict,
      redactedParamsSummary,
    };

    this.nextSeq = seq + 1;
    this.prevEntryHash = entryHash;

    const line = `${JSON.stringify(entry)}\n`;
    this.pendingWriteCount++;
    this.stream.write(line, this.onWriteDone);

    return entry;
  }

  /** Waits for all queued writes to be accepted and flushed by the underlying WriteStream. */
  async flush(): Promise<void> {
    if (this.pendingWriteCount > 0) {
      await new Promise<void>((resolve, reject) => {
        this.flushWaiters.push({ resolve, reject });
      });
    }
    if (this.streamError !== null) {
      throw this.streamError;
    }
  }

  /** Flushes pending entries and closes the underlying file stream. */
  async close(): Promise<void> {
    if (this.closed) {
      return;
    }
    await this.flush();
    this.closed = true;
    await new Promise<void>((resolve, reject) => {
      this.stream.once('error', reject);
      this.stream.once('close', () => resolve());
      this.stream.end();
    });
  }
}
