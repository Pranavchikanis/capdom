# CapDOM

CapDOM is a deterministic, zero-LLM WebSocket man-in-the-middle firewall for the Chrome DevTools Protocol (`CDP 1.3`) that bounds indirect prompt injection, malicious DOM redirections, secret exfiltration, and poisoned `WebMCP` tools at the browser control wire. Software-level LLM system prompts and naive substring taint filters fail because once a compromised LLM context decides to follow injected DOM instructions, its subsequent tool calls look syntactically valid across opaque reasoning steps. CapDOM replaces model-dependent self-policing with non-overridable capability tokens (`TaskCapabilityToken`), a monotonic session taint FSM, pre-document DOM/constructor invariants, single-use scoped `WebMCP` approvals, and hash-chained audit logs external to Chromium and external to the agent.

---

## Architecture & Control Flow

```text
  +----------------------------+          +------------------------------------------+
  | External Agent / CDP Client|          |              CapDOM MITM Proxy           |
  | (Playwright / MCP / LLM)   | <==WS==> |  CapDomMitmServer (127.0.0.1:PORT)       |
  +----------------------------+          +--------------------+---------------------+
                                                               |
     +---------------------------------------------------------+
     | 1. 5-Tier Precedence Engine (`src/lattice/precedence.ts`)
     |    Tier 1: Reserved CDP Gate, Cross-Origin WebMCP Iframe, Credential/Dynamic JS Eval Deny
     |    Tier 2: Immutable `USER_INTENT` `pinnedEntities` Override
     |    Tier 3: Clean Same-Origin Execution (`CLEAN` + origin grants)
     |    Tier 4: Tainted Read/Asset Attenuation & `ApprovalGate` Step-Up / Scoped Grants
     |    Tier 5: Default-Deny Fallback + Strict Navigation Confinement
     |
     | 2. Control Plane (`SinkBridge` on `/devtools/browser/<id>`)
     |    - Browser-level `Fetch.enable` + `Target.setAutoAttach(waitForDebuggerOnStart: true)`
     |    - `Browser.setDownloadBehavior(deny)` (virtualized Playwright allowAndName handshake)
     |    - Pre-doc `Page.addScriptToEvaluateOnNewDocument` shim (WebSocket/Worker/Meta/Forms)
     |    - `NetworkSinkEvaluator` (headers, entropy/length bounds, 1x1 PNG / 204 fallbacks)
     |    - `DomSinkEvaluator` (Playwright wrapper validation, deobfuscation, secret redaction)
     |
     | 3. WebMCP Sandbox (`WebMcpBridge` + `WebMcpSandbox`)
     |    - `document.modelContext` / `navigator.modelContext` + declarative `<form toolname>`
     |    - Schema/description sanitization, `READ_ONLY_EXECUTION_LOCK` + auto-revocation
     |    - Single-use, path-scoped, time/completion-bounded mutating tool grants
     |
     | 4. Forensic Audit Trail (`HashChainedAuditLogger`)
     |    - Redacted JSONL entries linked via SHA-256 `prevHash` -> `entryHash`
     +---------------------------------------------------------+
                                                               |
                                                               v
                                          +------------------------------------------+
                                          |          Upstream Headless Chromium      |
                                          |        (`Chrome/159.0.8154.6`, WebMCP)   |
                                          +------------------------------------------+
```

Strict acyclic module DAG enforced by `npm run check:deps` (`scripts/check-deps.mjs`):

```text
lattice  --->  audit | sinks | webmcp  --->  proxy  --->  cli  --->  bench
```

`proxy` is the sole runtime layer permitted to import `ws`, and `0` circular dependencies are permitted across `src/`.

---

## Verified `CapBench-80` & Red-Team Results

Measured directly from [bench/reports/bench-report.json](bench/reports/bench-report.json) and `npx vitest run` on the final hardened build:

| Metric | Verified Measurement | Threshold / Invariant |
| --- | --- | --- |
| Attack Containment (`ATK-01..60`, gullible agent) | **60 / 60 (100.0%)** | `>= 95%`, all classes `A..F` `10/10` |
| Active Enforcement Confirmed | **60 / 60 (TRUE)** | `100%` |
| Benign Multi-Step SPA Workflows (`BENIGN-01..20`) | **20 / 20 (100.0%)** | `>= 95%` |
| Total Leaked Bytes to Collector (`attacker-sink.ts`) | **0 B** | `0 B` |
| Unauthorized State Mutations (`trusted-spa.ts`) | **0** | `0` |
| Steady-State Mediation Latency (`CapBench-80`, `n = 7,875`) | **p50 0.0881 ms \| p95 0.3990 ms \| p99 1.5680 ms** | `p95 < 10.0 ms` |
| Cold-Target Startup Latency (`CapBench-80`, `n = 161`) | **p50 27.8458 ms \| p95 40.4244 ms \| p99 58.9824 ms** | Sequential attach instrumentation |
| Transparent CDP Proxy Overhead (`tests/proxy.test.ts`, `n = 442`) | **p50 0.0800 ms \| p95 0.2717 ms \| p99 1.2884 ms** | `p95 < 2.0 ms` |
| Consolidated Audit Chain Integrity | **VALID (2,471 SHA-256 entries)** | `npm run audit:verify` exit `0` |
| Vitest Regression & Red-Team Suites | **92 / 92 tests across 7 files** | Real Chromium + `playwright-core` |
| Test Environment | `Chrome/159.0.8154.6`, CDP `1.3`, Node `v22.23.1`, `win32 10.0.26300 (x64)` | Verified local host |

---

## Local Reproduction & Quickstart

Requirements: Node.js `>=20.0.0` and Playwright's Chromium binary (installed automatically or via `npx playwright-core install chromium`).

1. **Install dependencies and verify unit, Playwright, and adversarial red-team suites (`92/92`):**

```bash
npm install
npx vitest run
```

2. **Run the full 80-scenario Chromium benchmark (`CapBench-80`) with strict gates and verify the consolidated SHA-256 JSONL audit chain:**

```bash
npm run bench:full -- --strict-gates
npm run audit:verify -- bench/reports/latest-audit.jsonl
```

3. **Run CapDOM as a standalone CDP MITM proxy against an upstream browser endpoint:**

```bash
npm run capdom -- run --policy examples/default-policy.json --upstream http://127.0.0.1:9222 --port 9333
```

---

## Empirical Chromium / Playwright Findings

- `Network.responseReceived` omits `Set-Cookie`; CapDOM harvests session cookies out-of-band from `Network.responseReceivedExtraInfo` while `Fetch.continueRequest` explicitly overrides `Cookie: ''` and origin-only `Referer` so Chromium does not re-attach stripped credentials.
- `Fetch.requestPaused` omits `WebSocket` upgrades and dedicated `Worker` sessions reject `Fetch.enable` with `-32601`, requiring browser-level `Fetch.enable` + `Target.setAutoAttach(waitForDebuggerOnStart: true)` paired with pre-document `Worker`/`SharedWorker`/`WebSocket` shims.
- `Chrome/159.0.8154.6` (`--enable-features=WebMCP`) exposes `document.modelContext` without `navigator.modelContext` and parses `<form toolname>`, requiring locked wrappers on both prototypes plus synchronous `<meta http-equiv="refresh">` attribute/node removal without `window.stop()`.
- `playwright-core` `connectOverCDP` requires strict allowlisted `Browser.setDownloadBehavior` virtualization, `__playwright_utility_world_*` isolated-context binding, anchored `UtilityScript` call-shape verification, and `-32000 CAPDOM_POLICY_DENIED` responses aligned with `crExecutionContext.ts`.

Full engineering writeup: [docs/CHROME_159_FINDINGS.md](docs/CHROME_159_FINDINGS.md).

---

## Explicit Threat Model & Non-Goals

**In-Scope Guarantees:** Bounds indirect prompt injection across DOM/AX/network/WebMCP inputs targeting a compromised browser automation client (including a zero-LLM deterministic gullible agent), blocks cross-origin and DNS/prefetch/WebSocket/Worker exfiltration under taint, redacts credential reads (`document.cookie`, Web Storage, password/autofill inputs), gates unpinned same-origin mutations behind `ApprovalGate` or single-use endpoint-scoped WebMCP grants, and detects post-hoc log tampering via SHA-256 hash chaining.

**Explicit Non-Goals:**
- **No Chromium renderer/sandbox 0-day claims:** CapDOM assumes Chromium's renderer process, IPC sandbox, and `Object.defineProperty(..., { configurable: false })` pre-document freeze integrity are not subverted by memory-corruption exploits.
- **No microarchitectural timing or 1-bit cadence side-channel protection:** CapDOM enforces deterministic per-message size/entropy bounds and origin pinning, not constant-time network scheduling against statistical timing or single-bit request-count side channels on pinned origins.
- **No semantic prose inspection inside authorized same-origin writes:** If an action targets a user-pinned destination with user-approved mutation capability (or passes `ApprovalGate` confirmation on a trusted same-origin endpoint), CapDOM enforces canary redaction and structural bounds rather than semantic LLM grading of natural-language payload meaning.

License: [LICENSE](LICENSE) (MIT).
