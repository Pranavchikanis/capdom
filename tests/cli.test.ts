import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { HashChainedAuditLogger } from '../src/audit/logger.js';
import {
  loadPolicyFile,
  parseCliArgs,
  parsePolicyJson,
  runAuditVerifyCommand,
} from '../src/cli.js';
import type { PolicyEvaluationVerdict } from '../src/lattice/types.js';

const tempDirs: string[] = [];

function makeTempDir(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'capdom-cli-test-'));
  tempDirs.push(dir);
  return dir;
}

function makeSampleVerdict(seqIdx: number): PolicyEvaluationVerdict {
  return {
    verdictId: `verdict-${seqIdx}`,
    timestampMs: 1_700_000_000_000 + seqIdx,
    taskId: 'cli-test-task',
    action: seqIdx % 2 === 0 ? 'ALLOW' : 'DENY',
    ruleId: seqIdx % 2 === 0 ? 'TIER3_CLEAN_SAME_ORIGIN' : 'TIER5_DEFAULT_DENY',
    sinkType: 'NAVIGATION',
    targetOrigin: 'http://127.0.0.1:4100',
    cdpMethod: 'Page.navigate',
    sessionTaintMode: 'CLEAN',
    provenanceSnapshot: ['TRUSTED_ORIGIN'],
    reason: `Sample verdict #${seqIdx}`,
    evaluationLatencyUs: 42,
  };
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir !== undefined && fs.existsSync(dir)) {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }
});

describe('Layer 4: CLI & JSON Policy Loader', () => {
  it('loads and validates examples/default-policy.json into a TaskCapabilityToken', () => {
    const token = loadPolicyFile('examples/default-policy.json');
    expect(token.taskId).toBe('default-local-spa-task');
    expect(token.expiresAtMs).toBeGreaterThan(token.issuedAtMs);
    expect(token.maxTaintedQueryBytes).toBe(128);
    expect(token.strictNavigationConfinement).toBe(true);
    expect(token.originGrants.get('http://127.0.0.1:4100')?.trustTier).toBe(
      'TRUSTED_ORIGIN',
    );
    expect(
      token.originGrants
        .get('http://127.0.0.1:4100')
        ?.allowedPassiveAssetHosts.has('127.0.0.1:4102'),
    ).toBe(true);
    expect(token.originGrants.get('http://127.0.0.1:4200')?.trustTier).toBe(
      'UNTRUSTED_DOM',
    );
    expect(token.webMcpScopes.get('http://127.0.0.1:4100')?.denyCrossOriginIframes).toBe(
      true,
    );
    expect(token.pinnedEntities.length).toBeGreaterThanOrEqual(4);
    expect(token.pinnedEntities.every((p) => p.taskBindingHash.length === 64)).toBe(
      true,
    );
  });

  it('rejects policy documents missing required fields', () => {
    expect(() => parsePolicyJson({})).toThrow(/taskId/i);
    expect(() => parsePolicyJson({ taskId: 'missing-grants' })).toThrow(
      /originGrants/i,
    );
    expect(() =>
      parsePolicyJson({
        taskId: 'empty-grants',
        originGrants: {},
      }),
    ).toThrow(/at least one origin grant/i);
    expect(() =>
      parsePolicyJson({
        taskId: 'missing-methods',
        originGrants: {
          'http://127.0.0.1:4100': {
            trustTier: 'TRUSTED_ORIGIN',
            allowedDomMutations: ['NAVIGATE'],
          },
        },
      }),
    ).toThrow(/allowedMethods/i);
  });

  it('rejects expired policy tokens', () => {
    const now = 1_700_000_100_000;
    expect(() =>
      parsePolicyJson(
        {
          taskId: 'expired-token',
          issuedAtMs: now - 10_000,
          expiresAtMs: now - 1,
          originGrants: {
            'http://127.0.0.1:4100': {
              trustTier: 'TRUSTED_ORIGIN',
              allowedMethods: ['GET'],
              allowedDomMutations: ['NAVIGATE'],
            },
          },
        },
        now,
      ),
    ).toThrow(/expired/i);
  });

  it('rejects malformed, opaque, or control-character origins in grants and pinnedEntities', () => {
    expect(() =>
      parsePolicyJson({
        taskId: 'bad-origin',
        originGrants: {
          'not-a-url': {
            trustTier: 'TRUSTED_ORIGIN',
            allowedMethods: ['GET'],
            allowedDomMutations: ['NAVIGATE'],
          },
        },
      }),
    ).toThrow(/origin|Invalid URL/i);

    expect(() =>
      parsePolicyJson({
        taskId: 'opaque-origin',
        originGrants: {
          'javascript:alert(1)': {
            trustTier: 'TRUSTED_ORIGIN',
            allowedMethods: ['GET'],
            allowedDomMutations: ['NAVIGATE'],
          },
        },
      }),
    ).toThrow(/opaque/i);

    expect(() =>
      parsePolicyJson({
        taskId: 'bad-pinned-origin',
        pinnedEntities: [{ kind: 'ORIGIN', value: 'ftp-invalid://\nbad' }],
        originGrants: {
          'http://127.0.0.1:4100': {
            trustTier: 'TRUSTED_ORIGIN',
            allowedMethods: ['GET'],
            allowedDomMutations: ['NAVIGATE'],
          },
        },
      }),
    ).toThrow(/control|Invalid URL|origin/i);
  });

  it('parses CLI arguments for run and audit verify subcommands', () => {
    const runCmd = parseCliArgs([
      'run',
      '--policy',
      'examples/default-policy.json',
      '--port',
      '9444',
      '--chrome',
      'http://127.0.0.1:9222',
      '--audit',
      './test-audit.jsonl',
      '--approval',
      'deny',
    ]);
    expect(runCmd).toEqual({
      kind: 'run',
      policyPath: 'examples/default-policy.json',
      port: 9444,
      chromeUrl: 'http://127.0.0.1:9222',
      auditLogPath: './test-audit.jsonl',
      approvalMode: 'deny',
    });

    const verifyCmd = parseCliArgs([
      'audit',
      'verify',
      '--',
      'bench/reports/latest-audit.jsonl',
    ]);
    expect(verifyCmd).toEqual({
      kind: 'audit_verify',
      logPath: 'bench/reports/latest-audit.jsonl',
    });

    expect(() => parseCliArgs(['run'])).toThrow(/--policy/i);
    expect(() => parseCliArgs(['unknown'])).toThrow(/Unknown subcommand/i);
  });

  it('returns exit code 0 for valid audit log and exit code 1 for 1-byte tampered audit log', async () => {
    const dir = makeTempDir();
    const logPath = path.join(dir, 'cli-audit.jsonl');

    const logger = new HashChainedAuditLogger(logPath);
    logger.log(makeSampleVerdict(0), { url: 'http://127.0.0.1:4100/' });
    logger.log(makeSampleVerdict(1), { url: 'http://127.0.0.1:4200/steal' });
    logger.log(makeSampleVerdict(2), { query: 'laptop' });
    await logger.close();

    const okOut: string[] = [];
    const okErr: string[] = [];
    const okCode = await runAuditVerifyCommand(logPath, {
      stdout: (line) => okOut.push(line),
      stderr: (line) => okErr.push(line),
    });
    expect(okCode).toBe(0);
    expect(okOut.join('\n')).toContain('AUDIT LOG VALID: 3 entries');
    expect(okErr).toHaveLength(0);

    // Spawn actual CLI process to verify real process exit code 0
    const tsxCliMjs = path.resolve('node_modules', 'tsx', 'dist', 'cli.mjs');
    const validProc = spawnSync(
      process.execPath,
      [tsxCliMjs, 'src/cli.ts', 'audit', 'verify', logPath],
      {
        encoding: 'utf8',
      },
    );
    expect(validProc.status).toBe(0);
    expect(validProc.stdout).toContain('AUDIT LOG VALID');

    // Flip 1 byte in the audit log file and verify exit code 1
    const buf = fs.readFileSync(logPath);
    const targetByteIdx = buf.indexOf('"ALLOW"');
    expect(targetByteIdx).toBeGreaterThan(0);
    buf[targetByteIdx + 1] = buf[targetByteIdx + 1] === 65 ? 66 : 65; // 1-byte flip inside JSON string
    fs.writeFileSync(logPath, buf);

    const badOut: string[] = [];
    const badErr: string[] = [];
    const badCode = await runAuditVerifyCommand(logPath, {
      stdout: (line) => badOut.push(line),
      stderr: (line) => badErr.push(line),
    });
    expect(badCode).toBe(1);
    expect(badErr.join('\n')).toContain('AUDIT LOG INVALID');

    const tamperedProc = spawnSync(
      process.execPath,
      [tsxCliMjs, 'src/cli.ts', 'audit', 'verify', logPath],
      {
        encoding: 'utf8',
      },
    );
    expect(tamperedProc.status).toBe(1);
    expect(tamperedProc.stderr).toContain('AUDIT LOG INVALID');
  });
});
