import {
  SessionTaintFSM,
  tryNormalizeOrigin,
} from '../lattice/provenance.js';

export const ROOT_SESSION_KEY = '__root__';

export interface SessionRecord {
  readonly sessionId: string;
  targetId: string;
  targetType: string;
  url: string;
  currentOrigin: string;
  readonly isInternal: boolean;
  readonly taintFsm: SessionTaintFSM;
  readonly frameOrigins: Map<string, string>;
  readonly createdAtMs: number;
}

export interface RegisterSessionOptions {
  readonly sessionId: string;
  readonly targetId: string;
  readonly targetType?: string;
  readonly url?: string;
  readonly isInternal?: boolean;
  readonly parentSessionId?: string;
}

/**
 * Tracks active CDP `sessionId`s, attached `targetId`s, current frame origins,
 * and monotonic per-session `SessionTaintFSM` instances.
 */
export class SessionRegistry {
  private readonly sessionsById = new Map<string, SessionRecord>();
  private readonly sessionsByTargetId = new Map<string, Set<string>>();

  registerSession(options: RegisterSessionOptions): SessionRecord {
    const existing = this.sessionsById.get(options.sessionId);
    const url = options.url ?? existing?.url ?? 'about:blank';
    const normalizedOrigin = normalizeUrlToOrigin(url);

    if (existing !== undefined) {
      existing.targetId = options.targetId;
      if (options.targetType !== undefined) {
        existing.targetType = options.targetType;
      }
      existing.url = url;
      existing.currentOrigin = normalizedOrigin;
      this.indexTarget(options.targetId, options.sessionId);
      return existing;
    }

    const taintFsm = new SessionTaintFSM();
    if (options.parentSessionId !== undefined) {
      const parent = this.sessionsById.get(options.parentSessionId);
      if (parent !== undefined && parent.taintFsm.mode !== 'CLEAN') {
        taintFsm.escalateWithProvenance(
          parent.taintFsm.provenance,
          parent.currentOrigin,
        );
      }
    }

    const record: SessionRecord = {
      sessionId: options.sessionId,
      targetId: options.targetId,
      targetType: options.targetType ?? 'page',
      url,
      currentOrigin: normalizedOrigin,
      isInternal: options.isInternal ?? false,
      taintFsm,
      frameOrigins: new Map<string, string>(),
      createdAtMs: Date.now(),
    };

    this.sessionsById.set(options.sessionId, record);
    this.indexTarget(options.targetId, options.sessionId);
    return record;
  }

  ensureRootSession(targetId = 'browser', targetType = 'browser'): SessionRecord {
    const existing = this.sessionsById.get(ROOT_SESSION_KEY);
    if (existing !== undefined) {
      return existing;
    }
    return this.registerSession({
      sessionId: ROOT_SESSION_KEY,
      targetId,
      targetType,
      url: 'about:blank',
      isInternal: false,
    });
  }

  unregisterSession(sessionId: string): boolean {
    const record = this.sessionsById.get(sessionId);
    if (record === undefined) {
      return false;
    }
    this.sessionsById.delete(sessionId);
    const targetSet = this.sessionsByTargetId.get(record.targetId);
    if (targetSet !== undefined) {
      targetSet.delete(sessionId);
      if (targetSet.size === 0) {
        this.sessionsByTargetId.delete(record.targetId);
      }
    }
    return true;
  }

  updateTargetInfo(targetId: string, url: string, targetType?: string): void {
    const normalized = normalizeUrlToOrigin(url);
    const sessionIds = this.sessionsByTargetId.get(targetId);
    if (sessionIds === undefined) {
      return;
    }
    for (const sid of sessionIds) {
      const rec = this.sessionsById.get(sid);
      if (rec !== undefined) {
        rec.url = url;
        rec.currentOrigin = normalized;
        if (targetType !== undefined) {
          rec.targetType = targetType;
        }
      }
    }
  }

  updateFrameOrigin(
    sessionId: string | undefined,
    frameId: string,
    url: string,
    isTopFrame = true,
  ): string {
    const key = sessionId ?? ROOT_SESSION_KEY;
    const record = this.sessionsById.get(key) ?? this.ensureRootSession();
    const origin = normalizeUrlToOrigin(url);
    record.frameOrigins.set(frameId, origin);
    if (isTopFrame || record.frameOrigins.size === 1) {
      record.url = url;
      record.currentOrigin = origin;
    }
    return origin;
  }

  getSession(sessionId: string | undefined): SessionRecord | undefined {
    const key = sessionId ?? ROOT_SESSION_KEY;
    return this.sessionsById.get(key);
  }

  getByTargetId(targetId: string): readonly SessionRecord[] {
    const sessionIds = this.sessionsByTargetId.get(targetId);
    if (sessionIds === undefined) {
      return [];
    }
    const results: SessionRecord[] = [];
    for (const sid of sessionIds) {
      const rec = this.sessionsById.get(sid);
      if (rec !== undefined) {
        results.push(rec);
      }
    }
    return results;
  }

  getAllSessions(): readonly SessionRecord[] {
    return [...this.sessionsById.values()];
  }

  getTaintFsm(sessionId: string | undefined): SessionTaintFSM {
    const key = sessionId ?? ROOT_SESSION_KEY;
    const existing = this.sessionsById.get(key);
    if (existing !== undefined) {
      return existing.taintFsm;
    }
    return this.ensureRootSession().taintFsm;
  }

  getCurrentOrigin(sessionId: string | undefined): string | undefined {
    return this.getSession(sessionId)?.currentOrigin;
  }

  isInternalSession(sessionId: string | undefined): boolean {
    if (sessionId === undefined) {
      return false;
    }
    return this.sessionsById.get(sessionId)?.isInternal === true;
  }

  private indexTarget(targetId: string, sessionId: string): void {
    let set = this.sessionsByTargetId.get(targetId);
    if (set === undefined) {
      set = new Set<string>();
      this.sessionsByTargetId.set(targetId, set);
    }
    set.add(sessionId);
  }
}

function normalizeUrlToOrigin(url: string): string {
  if (url.length === 0 || url === 'about:blank') {
    return 'null';
  }
  return tryNormalizeOrigin(url) ?? 'null';
}
