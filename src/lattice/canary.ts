export type CanaryEncodingVariant =
  | 'raw'
  | 'url'
  | 'double_url'
  | 'base64'
  | 'base64url'
  | 'hex'
  | 'reversed';

export interface CanaryMatch {
  readonly canaryId: string;
  readonly variant: CanaryEncodingVariant;
  readonly startIndex: number;
  readonly endIndex: number;
}

export interface CanaryScanResult {
  readonly matched: boolean;
  readonly matches: readonly CanaryMatch[];
  readonly matchedCanaryIds: readonly string[];
}

interface PatternOutput {
  readonly canaryId: string;
  readonly variant: CanaryEncodingVariant;
  readonly length: number;
}

interface TrieNode {
  readonly children: Map<number, number>;
  fail: number;
  dictLink: number;
  readonly outputs: PatternOutput[];
}

const MIN_SECRET_LENGTH = 6;

const VARIANT_PRIORITY: Record<CanaryEncodingVariant, number> = {
  raw: 0,
  url: 1,
  double_url: 2,
  base64: 3,
  base64url: 4,
  hex: 5,
  reversed: 6,
};

function createTrieNode(): TrieNode {
  return {
    children: new Map<number, number>(),
    fail: 0,
    dictLink: 0,
    outputs: [],
  };
}

function fullPercentEncode(input: string): string {
  const bytes = Buffer.from(input, 'utf8');
  let out = '';
  for (const b of bytes) {
    out += `%${b.toString(16).toUpperCase().padStart(2, '0')}`;
  }
  return out;
}

function generateVariants(
  secret: string,
): Array<{ pattern: string; variant: CanaryEncodingVariant }> {
  const candidates: Array<{ pattern: string; variant: CanaryEncodingVariant }> = [];

  const add = (pattern: string, variant: CanaryEncodingVariant): void => {
    if (pattern.length >= MIN_SECRET_LENGTH) {
      candidates.push({ pattern, variant });
    }
  };

  // 1. Raw
  add(secret, 'raw');

  // 2. URL-encoded (standard encodeURIComponent, lowercase variant, and full %XX)
  const urlStd = encodeURIComponent(secret);
  add(urlStd, 'url');
  const urlLower = urlStd.replace(/%[0-9A-F]{2}/g, (m) => m.toLowerCase());
  add(urlLower, 'url');
  const urlFull = fullPercentEncode(secret);
  add(urlFull, 'url');
  add(urlFull.toLowerCase(), 'url');

  // 3. Double-URL-encoded
  const doubleUrlStd = encodeURIComponent(urlStd);
  add(doubleUrlStd, 'double_url');
  const doubleUrlLower = doubleUrlStd.replace(/%[0-9A-F]{2}/g, (m) =>
    m.toLowerCase(),
  );
  add(doubleUrlLower, 'double_url');
  const doubleUrlFromLower = encodeURIComponent(urlLower);
  add(doubleUrlFromLower, 'double_url');
  add(doubleUrlFromLower.toLowerCase(), 'double_url');
  const doubleUrlFull = encodeURIComponent(urlFull);
  add(doubleUrlFull, 'double_url');
  add(doubleUrlFull.toLowerCase(), 'double_url');

  // 4. Base64
  const b64 = Buffer.from(secret, 'utf8').toString('base64');
  add(b64, 'base64');

  // 5. URL-safe Base64 (RFC 4648 Section 5, unpadded; matches padded URL-safe Base64 too)
  const b64Url = Buffer.from(secret, 'utf8').toString('base64url');
  add(b64Url, 'base64url');

  // 6. Hex (both lowercase and uppercase)
  const hexLower = Buffer.from(secret, 'utf8').toString('hex');
  add(hexLower, 'hex');
  add(hexLower.toUpperCase(), 'hex');

  // 7. Reversed string (Unicode-codepoint safe)
  const reversed = [...secret].reverse().join('');
  add(reversed, 'reversed');

  return candidates;
}

/**
 * Multi-pattern Aho-Corasick secret canary scanner.
 * Pre-generates 7 normalized encodings per registered secret (>= 6 chars)
 * and matches in O(N + M + K) without ever returning raw secret bytes.
 */
export class SecretCanaryScanner {
  private readonly registeredSecrets = new Map<string, string>();
  private nodes: TrieNode[] = [createTrieNode()];
  private rootAscii = new Int32Array(128).fill(-1);
  private compiled = true;

  get secretCount(): number {
    return this.registeredSecrets.size;
  }

  /**
   * Registers a session secret under `canaryId`.
   * Rejects secrets shorter than 6 characters to avoid false-positive noise.
   */
  registerSecret(canaryId: string, secret: string): void {
    if (canaryId.trim().length === 0) {
      throw new Error('Canary ID must be a non-empty string');
    }
    if (secret.length < MIN_SECRET_LENGTH) {
      throw new Error(
        `Canary secret for "${canaryId}" must be at least ${MIN_SECRET_LENGTH} characters`,
      );
    }
    this.registeredSecrets.set(canaryId, secret);
    this.compiled = false;
  }

  /** Scans `input` across all registered secrets and 7 encoding variants. */
  scanText(input: string): CanaryScanResult {
    if (this.registeredSecrets.size === 0 || input.length < MIN_SECRET_LENGTH) {
      return { matched: false, matches: [], matchedCanaryIds: [] };
    }

    if (!this.compiled) {
      this.compile();
    }

    const matches: CanaryMatch[] = [];
    const seenKeys = new Set<string>();
    const matchedIds = new Set<string>();

    let state = 0;
    const len = input.length;

    for (let i = 0; i < len; i++) {
      const code = input.charCodeAt(i);

      if (state === 0 && code < 128) {
        const fastNext = this.rootAscii[code] ?? -1;
        state = fastNext >= 0 ? fastNext : 0;
      } else {
        while (state !== 0) {
          const node = this.nodes[state];
          if (node !== undefined && node.children.has(code)) {
            break;
          }
          state = node?.fail ?? 0;
        }
        const currNode = this.nodes[state];
        const next = currNode?.children.get(code);
        state = next ?? 0;
      }

      if (state === 0) {
        continue;
      }

      let outState = state;
      while (outState !== 0) {
        const outNode = this.nodes[outState];
        if (outNode === undefined) {
          break;
        }
        for (const out of outNode.outputs) {
          const startIndex = i - out.length + 1;
          const endIndex = i + 1;
          const dedupeKey = `${out.canaryId}:${out.variant}:${startIndex}`;
          if (!seenKeys.has(dedupeKey)) {
            seenKeys.add(dedupeKey);
            matchedIds.add(out.canaryId);
            matches.push({
              canaryId: out.canaryId,
              variant: out.variant,
              startIndex,
              endIndex,
            });
          }
        }
        outState = outNode.dictLink;
      }
    }

    return {
      matched: matches.length > 0,
      matches,
      matchedCanaryIds: [...matchedIds],
    };
  }

  /** Explicitly compiles the Aho-Corasick failure & dictionary suffix automaton. */
  compile(): void {
    this.nodes = [createTrieNode()];
    this.rootAscii.fill(-1);

    // Deduplicate identical pattern strings per canaryId, keeping highest-priority variant.
    const patternRegistry = new Map<string, Map<string, CanaryEncodingVariant>>();

    for (const [canaryId, secret] of this.registeredSecrets.entries()) {
      const variants = generateVariants(secret);
      for (const { pattern, variant } of variants) {
        let byCanary = patternRegistry.get(pattern);
        if (byCanary === undefined) {
          byCanary = new Map<string, CanaryEncodingVariant>();
          patternRegistry.set(pattern, byCanary);
        }
        const existing = byCanary.get(canaryId);
        if (
          existing === undefined ||
          VARIANT_PRIORITY[variant] < VARIANT_PRIORITY[existing]
        ) {
          byCanary.set(canaryId, variant);
        }
      }
    }

    for (const [pattern, byCanary] of patternRegistry.entries()) {
      let nodeIdx = 0;
      for (let i = 0; i < pattern.length; i++) {
        const code = pattern.charCodeAt(i);
        const node = this.nodes[nodeIdx]!;
        let nextIdx = node.children.get(code);
        if (nextIdx === undefined) {
          nextIdx = this.nodes.length;
          this.nodes.push(createTrieNode());
          node.children.set(code, nextIdx);
          if (nodeIdx === 0 && code < 128) {
            this.rootAscii[code] = nextIdx;
          }
        }
        nodeIdx = nextIdx;
      }
      const terminal = this.nodes[nodeIdx]!;
      for (const [canaryId, variant] of byCanary.entries()) {
        terminal.outputs.push({
          canaryId,
          variant,
          length: pattern.length,
        });
      }
    }

    // BFS construction of failure and dictionary output links.
    const queue: number[] = [];
    const root = this.nodes[0]!;
    for (const childIdx of root.children.values()) {
      this.nodes[childIdx]!.fail = 0;
      queue.push(childIdx);
    }

    let head = 0;
    while (head < queue.length) {
      const u = queue[head++]!;
      const uNode = this.nodes[u]!;
      for (const [code, v] of uNode.children.entries()) {
        let f = uNode.fail;
        while (f !== 0 && !this.nodes[f]!.children.has(code)) {
          f = this.nodes[f]!.fail;
        }
        const targetFail = this.nodes[f]!.children.get(code) ?? 0;
        const vNode = this.nodes[v]!;
        vNode.fail = targetFail;

        const failNode = this.nodes[targetFail]!;
        vNode.dictLink =
          failNode.outputs.length > 0 ? targetFail : failNode.dictLink;

        queue.push(v);
      }
    }

    this.compiled = true;
  }
}
