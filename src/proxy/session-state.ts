import {
  SessionTaintFSM,
  tryNormalizeOrigin,
} from '../lattice/provenance.js';

export const ROOT_SESSION_KEY = '__root__';

export interface SessionRecord {
  readonly sessionId: string;
  targetId: string;
  targetType: string;
  topLevelTargetId: string;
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
  readonly openerTargetId?: string;
}

interface TargetMeta {
  targetType: string;
  topLevelTargetId: string;
  url: string;
  currentOrigin: string;
}

/**
 * Tracks active CDP `sessionId`s, attached `targetId`s, current frame origins,
 * and monotonic per-target / per-session `SessionTaintFSM` instances.
 */
export class SessionRegistry {
  private readonly sessionsById = new Map<string, SessionRecord>();
  private readonly sessionsByTargetId = new Map<string, Set<string>>();
  private readonly targetTaintFsms = new Map<string, SessionTaintFSM>();
  private readonly targetFrameOrigins = new Map<string, Map<string, string>>();
  private readonly frameToTargetId = new Map<string, string>();
  private readonly targetMeta = new Map<string, TargetMeta>();
  private readonly targetPlaywrightContexts = new Map<string, Set<number>>();

  registerPlaywrightIsolatedContext(
    targetId: string | undefined,
    contextId: number,
  ): void {
    if (targetId === undefined || targetId === 'browser' || targetId === 'unknown') {
      return;
    }
    let set = this.targetPlaywrightContexts.get(targetId);
    if (set === undefined) {
      set = new Set<number>();
      this.targetPlaywrightContexts.set(targetId, set);
    }
    set.add(contextId);
  }

  unregisterPlaywrightContext(
    targetId: string | undefined,
    contextId: number,
  ): void {
    if (targetId === undefined) {
      return;
    }
    this.targetPlaywrightContexts.get(targetId)?.delete(contextId);
  }

  clearPlaywrightContexts(targetId: string | undefined): void {
    if (targetId === undefined) {
      return;
    }
    this.targetPlaywrightContexts.get(targetId)?.clear();
  }

  isPlaywrightIsolatedContext(
    targetId: string | undefined,
    contextId: number | undefined,
  ): boolean {
    if (targetId === undefined || contextId === undefined) {
      return false;
    }
    return this.targetPlaywrightContexts.get(targetId)?.has(contextId) === true;
  }

  registerSession(options: RegisterSessionOptions): SessionRecord {
    const existing = this.sessionsById.get(options.sessionId);
    const knownMeta =
      options.targetId !== 'browser'
        ? this.targetMeta.get(options.targetId)
        : undefined;
    const url = options.url ?? existing?.url ?? knownMeta?.url ?? 'about:blank';
    const normalizedOrigin = normalizeUrlToOrigin(url);
    const targetType =
      options.targetType ?? existing?.targetType ?? knownMeta?.targetType ?? 'page';

    const parentRecord =
      options.parentSessionId !== undefined
        ? this.sessionsById.get(options.parentSessionId)
        : undefined;
    const resolvedTopTargetId =
      targetType === 'iframe' &&
      parentRecord !== undefined &&
      parentRecord.topLevelTargetId !== 'browser'
        ? parentRecord.topLevelTargetId
        : (knownMeta?.topLevelTargetId ?? options.targetId);

    if (options.targetId !== 'browser' && options.targetId !== 'unknown') {
      const existingMeta = this.targetMeta.get(options.targetId);
      if (existingMeta === undefined) {
        this.targetMeta.set(options.targetId, {
          targetType,
          topLevelTargetId: resolvedTopTargetId,
          url,
          currentOrigin: normalizedOrigin,
        });
      } else {
        if (url !== 'about:blank' && existingMeta.url === 'about:blank') {
          existingMeta.url = url;
          existingMeta.currentOrigin = normalizedOrigin;
          existingMeta.targetType = targetType;
        }
        if (
          targetType === 'iframe' &&
          parentRecord !== undefined &&
          parentRecord.topLevelTargetId !== 'browser'
        ) {
          existingMeta.topLevelTargetId = parentRecord.topLevelTargetId;
        }
      }
    }

    const taintFsm = this.getOrCreateTargetTaintFsm(
      options.targetId,
      options.parentSessionId,
      options.openerTargetId,
      existing?.taintFsm,
    );
    const frameOrigins = this.getOrCreateTargetFrameOrigins(
      options.targetId,
      existing?.frameOrigins,
    );

    if (existing !== undefined) {
      existing.targetId = options.targetId;
      existing.targetType = targetType;
      existing.topLevelTargetId =
        this.targetMeta.get(options.targetId)?.topLevelTargetId ??
        resolvedTopTargetId;
      existing.url = this.targetMeta.get(options.targetId)?.url ?? url;
      existing.currentOrigin =
        this.targetMeta.get(options.targetId)?.currentOrigin ?? normalizedOrigin;
      this.indexTarget(options.targetId, options.sessionId);
      return existing;
    }

    const meta = this.targetMeta.get(options.targetId);
    const record: SessionRecord = {
      sessionId: options.sessionId,
      targetId: options.targetId,
      targetType: meta?.targetType ?? targetType,
      topLevelTargetId: meta?.topLevelTargetId ?? resolvedTopTargetId,
      url: meta?.url ?? url,
      currentOrigin: meta?.currentOrigin ?? normalizedOrigin,
      isInternal: options.isInternal ?? false,
      taintFsm,
      frameOrigins,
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
    const meta = this.targetMeta.get(targetId);
    if (meta !== undefined) {
      meta.url = url;
      meta.currentOrigin = normalized;
      if (targetType !== undefined) {
        meta.targetType = targetType;
      }
    } else if (targetId !== 'browser' && targetId !== 'unknown') {
      this.targetMeta.set(targetId, {
        targetType: targetType ?? 'page',
        topLevelTargetId: targetId,
        url,
        currentOrigin: normalized,
      });
    }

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

  registerFrameId(
    sessionId: string | undefined,
    frameId: string,
    url?: string,
    isTopFrame = false,
  ): void {
    const key = sessionId ?? ROOT_SESSION_KEY;
    const record = this.sessionsById.get(key);
    if (record !== undefined && record.targetId !== 'browser' && record.targetId !== 'unknown') {
      this.frameToTargetId.set(frameId, record.targetId);
    }
    if (url !== undefined && url.length > 0) {
      this.updateFrameOrigin(sessionId, frameId, url, isTopFrame);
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
    if (record.targetId !== 'browser' && record.targetId !== 'unknown') {
      this.frameToTargetId.set(frameId, record.targetId);
    }
    if (isTopFrame || record.frameOrigins.size === 1) {
      record.url = url;
      record.currentOrigin = origin;
      if (record.targetId !== 'browser' && record.targetId !== 'unknown') {
        this.updateTargetInfo(record.targetId, url, record.targetType);
      }
    }
    return origin;
  }

  getSessionByFrameId(frameId: string | undefined): SessionRecord | undefined {
    if (frameId === undefined || frameId.length === 0) {
      return undefined;
    }
    const targetId = this.frameToTargetId.get(frameId);
    if (targetId !== undefined) {
      const byTarget = this.getByTargetId(targetId);
      if (byTarget.length > 0) {
        return byTarget[0];
      }
    }
    for (const rec of this.sessionsById.values()) {
      if (rec.frameOrigins.has(frameId)) {
        return rec;
      }
    }
    return undefined;
  }

  getFrameOrigin(
    frameId: string | undefined,
    sessionId?: string,
  ): string | undefined {
    if (frameId === undefined || frameId.length === 0) {
      return undefined;
    }
    const direct = this.getSession(sessionId)?.frameOrigins.get(frameId);
    if (direct !== undefined) {
      return direct;
    }
    const targetId = this.frameToTargetId.get(frameId);
    if (targetId !== undefined) {
      return this.targetFrameOrigins.get(targetId)?.get(frameId);
    }
    return undefined;
  }

  getTopLevelTargetId(
    sessionId?: string,
    targetId?: string,
  ): string | undefined {
    if (targetId !== undefined && targetId !== 'browser' && targetId !== 'unknown') {
      return this.targetMeta.get(targetId)?.topLevelTargetId ?? targetId;
    }
    if (sessionId !== undefined) {
      const rec = this.sessionsById.get(sessionId);
      if (rec !== undefined) {
        return rec.topLevelTargetId;
      }
    }
    return undefined;
  }

  getTopLevelOrigin(
    sessionId?: string,
    targetId?: string,
  ): string | undefined {
    const topTargetId = this.getTopLevelTargetId(sessionId, targetId);
    if (topTargetId !== undefined) {
      return this.targetMeta.get(topTargetId)?.currentOrigin;
    }
    return this.getSession(sessionId)?.currentOrigin;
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

  getTargetTaintFsm(targetId: string): SessionTaintFSM | undefined {
    return this.targetTaintFsms.get(targetId);
  }

  getCurrentOrigin(sessionId: string | undefined): string | undefined {
    return this.getSession(sessionId)?.currentOrigin;
  }

  getTargetOrigin(targetId: string): string | undefined {
    return this.targetMeta.get(targetId)?.currentOrigin;
  }

  getTargetUrl(targetId: string): string | undefined {
    return this.targetMeta.get(targetId)?.url;
  }

  /**
   * Escalates root/browser taint whenever any target observes untrusted or sensitive data,
   * preventing an agent from escaping taint by calling Target.createTarget at root level.
   */
  syncRootTaintFromTarget(targetId: string): void {
    const targetFsm = this.targetTaintFsms.get(targetId);
    if (targetFsm === undefined || targetFsm.mode === 'CLEAN') {
      return;
    }
    const rootFsm = this.ensureRootSession().taintFsm;
    const origin = this.targetMeta.get(targetId)?.currentOrigin ?? '';
    rootFsm.escalateWithProvenance(targetFsm.provenance, origin);
  }

  isInternalSession(sessionId: string | undefined): boolean {
    if (sessionId === undefined) {
      return false;
    }
    return this.sessionsById.get(sessionId)?.isInternal === true;
  }

  private getOrCreateTargetTaintFsm(
    targetId: string,
    parentSessionId?: string,
    openerTargetId?: string,
    fallback?: SessionTaintFSM,
  ): SessionTaintFSM {
    const useSharedTargetMap = targetId !== 'browser' && targetId !== 'unknown';
    let fsm = useSharedTargetMap
      ? this.targetTaintFsms.get(targetId)
      : undefined;

    if (fsm === undefined) {
      fsm = fallback ?? new SessionTaintFSM();
      if (useSharedTargetMap) {
        this.targetTaintFsms.set(targetId, fsm);
      }
    }

    if (parentSessionId !== undefined) {
      const parent = this.sessionsById.get(parentSessionId);
      if (parent !== undefined && parent.taintFsm.mode !== 'CLEAN') {
        fsm.escalateWithProvenance(
          parent.taintFsm.provenance,
          parent.currentOrigin,
        );
      }
    }

    if (openerTargetId !== undefined) {
      const openerFsm = this.targetTaintFsms.get(openerTargetId);
      if (openerFsm !== undefined && openerFsm.mode !== 'CLEAN') {
        const openerOrigin =
          this.targetMeta.get(openerTargetId)?.currentOrigin ?? '';
        fsm.escalateWithProvenance(openerFsm.provenance, openerOrigin);
      }
    }

    const rootSession = this.sessionsById.get(ROOT_SESSION_KEY);
    if (
      rootSession !== undefined &&
      rootSession.taintFsm !== fsm &&
      rootSession.taintFsm.mode !== 'CLEAN'
    ) {
      fsm.escalateWithProvenance(
        rootSession.taintFsm.provenance,
        rootSession.currentOrigin,
      );
    }

    return fsm;
  }

  private getOrCreateTargetFrameOrigins(
    targetId: string,
    fallback?: Map<string, string>,
  ): Map<string, string> {
    if (targetId === 'browser' || targetId === 'unknown') {
      return fallback ?? new Map<string, string>();
    }
    let map = this.targetFrameOrigins.get(targetId);
    if (map === undefined) {
      map = fallback ?? new Map<string, string>();
      this.targetFrameOrigins.set(targetId, map);
    }
    return map;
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
