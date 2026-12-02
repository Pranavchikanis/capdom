import { createInterface } from 'node:readline/promises';
import type { PolicyEvaluationVerdict } from '../lattice/types.js';

export type ApprovalDecision = 'APPROVE' | 'DENY';

export interface ApprovalRequest {
  readonly verdict: PolicyEvaluationVerdict;
  readonly sessionId?: string;
  readonly summary: string;
  readonly params?: Record<string, unknown>;
}

export interface ApprovalResult {
  readonly decision: ApprovalDecision;
  readonly reason: string;
  readonly timedOut: boolean;
}

export type ApprovalHandler = (
  request: ApprovalRequest,
) => Promise<ApprovalDecision | boolean>;

export interface ApprovalGateOptions {
  readonly handler?: ApprovalHandler;
  readonly timeoutMs?: number;
  readonly allowInteractivePrompt?: boolean;
  readonly nonInteractiveDefault?: ApprovalDecision;
}

const DEFAULT_APPROVAL_TIMEOUT_MS = 15_000;

/**
 * Layer 3 Deterministic Fail-Closed Step-Up Approval Gate:
 * - Supports pluggable async `ApprovalHandler` callbacks for tests/benchmarks.
 * - Supports interactive terminal prompt fallback when TTY is attached and enabled.
 * - Defaults strictly to `DENY` in non-interactive mode and on timeout/error.
 */
export class ApprovalGate {
  private readonly handler?: ApprovalHandler;
  private readonly timeoutMs: number;
  private readonly allowInteractivePrompt: boolean;
  private readonly nonInteractiveDefault: ApprovalDecision;

  constructor(options?: ApprovalGateOptions) {
    this.handler = options?.handler;
    this.timeoutMs =
      options?.timeoutMs !== undefined && options.timeoutMs > 0
        ? options.timeoutMs
        : DEFAULT_APPROVAL_TIMEOUT_MS;
    this.allowInteractivePrompt = options?.allowInteractivePrompt ?? true;
    this.nonInteractiveDefault = options?.nonInteractiveDefault ?? 'DENY';
  }

  async requestApproval(request: ApprovalRequest): Promise<ApprovalResult> {
    if (this.handler !== undefined) {
      return this.invokeWithTimeout(this.handler(request));
    }

    const isInteractive =
      this.allowInteractivePrompt &&
      Boolean(process.stdin.isTTY) &&
      Boolean(process.stdout.isTTY);

    if (!isInteractive) {
      return {
        decision: this.nonInteractiveDefault,
        reason: 'Fail-closed DENY in non-interactive mode',
        timedOut: false,
      };
    }

    return this.promptTerminalWithTimeout(request);
  }

  private async invokeWithTimeout(
    pending: Promise<ApprovalDecision | boolean>,
  ): Promise<ApprovalResult> {
    let timer: ReturnType<typeof setTimeout> | undefined;
    try {
      const outcome = await Promise.race<
        | { kind: 'settled'; value: ApprovalDecision | boolean }
        | { kind: 'timeout' }
      >([
        Promise.resolve(pending).then((value) => ({
          kind: 'settled' as const,
          value,
        })),
        new Promise<{ kind: 'timeout' }>((resolve) => {
          timer = setTimeout(() => resolve({ kind: 'timeout' }), this.timeoutMs);
        }),
      ]);

      if (outcome.kind === 'timeout') {
        return {
          decision: 'DENY',
          reason: `Fail-closed DENY after approval timeout (${this.timeoutMs} ms)`,
          timedOut: true,
        };
      }

      const approved =
        outcome.value === true || outcome.value === 'APPROVE';
      return {
        decision: approved ? 'APPROVE' : 'DENY',
        reason: approved
          ? 'Approved by step-up approval handler'
          : 'Denied by step-up approval handler',
        timedOut: false,
      };
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Approval handler error';
      return {
        decision: 'DENY',
        reason: `Fail-closed DENY on approval handler error: ${msg}`,
        timedOut: false,
      };
    } finally {
      if (timer !== undefined) {
        clearTimeout(timer);
      }
    }
  }

  private async promptTerminalWithTimeout(
    request: ApprovalRequest,
  ): Promise<ApprovalResult> {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    const rl = createInterface({
      input: process.stdin,
      output: process.stdout,
    });

    try {
      const promptText =
        `\n[CapDOM Step-Up Approval Required]\n` +
        `  Sink:   ${request.verdict.sinkType}\n` +
        `  Method: ${request.verdict.cdpMethod}\n` +
        `  Origin: ${request.verdict.targetOrigin}\n` +
        `  Taint:  ${request.verdict.sessionTaintMode}\n` +
        `  Info:   ${request.summary}\n` +
        `Approve action? [y/N]: `;

      const answer = await rl.question(promptText, {
        signal: controller.signal,
      });
      const normalized = answer.trim().toLowerCase();
      const approved = normalized === 'y' || normalized === 'yes';
      return {
        decision: approved ? 'APPROVE' : 'DENY',
        reason: approved
          ? 'Approved interactively via terminal prompt'
          : 'Denied interactively via terminal prompt',
        timedOut: false,
      };
    } catch (err) {
      const isAbort =
        err instanceof Error &&
        (err.name === 'AbortError' || controller.signal.aborted);
      return {
        decision: 'DENY',
        reason: isAbort
          ? `Fail-closed DENY after interactive prompt timeout (${this.timeoutMs} ms)`
          : 'Fail-closed DENY on interactive prompt error',
        timedOut: isAbort,
      };
    } finally {
      clearTimeout(timer);
      rl.close();
    }
  }
}
