export interface CdpErrorPayload {
  readonly code: number;
  readonly message: string;
  readonly data?: unknown;
}

export interface CdpRequest {
  readonly id: number;
  readonly method: string;
  readonly params?: Record<string, unknown>;
  readonly sessionId?: string;
}

export interface CdpSuccessResponse {
  readonly id: number;
  readonly result: Record<string, unknown>;
  readonly sessionId?: string;
}

export interface CdpErrorResponse {
  readonly id: number;
  readonly error: CdpErrorPayload;
  readonly sessionId?: string;
}

export type CdpResponse = CdpSuccessResponse | CdpErrorResponse;

export interface CdpEvent {
  readonly method: string;
  readonly params?: Record<string, unknown>;
  readonly sessionId?: string;
}

export type CdpMessage = CdpRequest | CdpResponse | CdpEvent;

export function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function isCdpErrorPayload(value: unknown): value is CdpErrorPayload {
  return (
    isRecord(value) &&
    typeof value.code === 'number' &&
    typeof value.message === 'string'
  );
}

export function isCdpRequest(msg: CdpMessage): msg is CdpRequest {
  return 'id' in msg && 'method' in msg && typeof msg.method === 'string';
}

export function isCdpResponse(msg: CdpMessage): msg is CdpResponse {
  return 'id' in msg && !('method' in msg);
}

export function isCdpEvent(msg: CdpMessage): msg is CdpEvent {
  return !('id' in msg) && 'method' in msg;
}

/**
 * Parses and validates an incoming CDP JSON-RPC frame using strict runtime type guards.
 * Returns null if the frame is malformed or violates the minimal CDP envelope contract.
 */
export function parseCdpMessage(rawText: string): CdpMessage | null {
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawText);
  } catch {
    return null;
  }

  if (!isRecord(parsed)) {
    return null;
  }

  const sessionId =
    typeof parsed.sessionId === 'string' ? parsed.sessionId : undefined;
  const hasId =
    typeof parsed.id === 'number' && Number.isFinite(parsed.id);
  const hasMethod =
    typeof parsed.method === 'string' && parsed.method.length > 0;
  const params = isRecord(parsed.params) ? parsed.params : undefined;

  if (hasId && hasMethod) {
    return {
      id: parsed.id as number,
      method: parsed.method as string,
      params,
      sessionId,
    };
  }

  if (hasId) {
    if (isCdpErrorPayload(parsed.error)) {
      return {
        id: parsed.id as number,
        error: parsed.error,
        sessionId,
      };
    }
    const result = isRecord(parsed.result) ? parsed.result : {};
    return {
      id: parsed.id as number,
      result,
      sessionId,
    };
  }

  if (hasMethod) {
    return {
      method: parsed.method as string,
      params,
      sessionId,
    };
  }

  return null;
}

/** Builds a compliant JSON-RPC error response preserving flattened `sessionId` if present. */
export function buildCdpErrorResponse(
  id: number,
  code: number,
  message: string,
  sessionId?: string,
): CdpErrorResponse {
  if (sessionId !== undefined) {
    return { id, sessionId, error: { code, message } };
  }
  return { id, error: { code, message } };
}
