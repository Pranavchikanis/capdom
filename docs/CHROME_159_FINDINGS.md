# Chrome 159.0.8154.6 & Playwright CDP/WebMCP Empirical Findings

Engineering notes documenting runtime behaviors observed directly against headless Chromium `Chrome/159.0.8154.6` (CDP `1.3`, `--enable-features=WebMCP`) and `playwright-core` `connectOverCDP`, alongside the deterministic mitigations enforced in CapDOM.

---

## 1. `Set-Cookie` Omitted from `Network.responseReceived`

- **Observed Behavior:** In Chromium's DevTools protocol, `Set-Cookie` headers returned by authenticated origins (for example `/account`) are omitted from `Network.responseReceived` (`response.headers`) and delivered out-of-band in `Network.responseReceivedExtraInfo` (`params.headers`). Inspecting only `Network.responseReceived` misses session cookies on authenticated navigations.
- **Implemented Workaround:** `SinkBridge.observeSensitiveHeadersForSession` ([src/proxy/sink-bridge.ts](../src/proxy/sink-bridge.ts)) handles both `Network.responseReceived` and `Network.responseReceivedExtraInfo` across every instrumented session. Extracted `Set-Cookie` and `Authorization` values are passed to `DomSinkEvaluator.observeNetworkHeaders` ([src/sinks/dom-sink.ts](../src/sinks/dom-sink.ts)), registering secret values into `SecretCanaryScanner` and escalating session taint to `TAINTED_SENSITIVE` before subsequent agent commands execute.

## 2. `Fetch.continueRequest` Header Omission Silently Re-Attaching `Cookie` and `Referer`

- **Observed Behavior:** When continuing a paused cross-origin or passive request via `Fetch.continueRequest({ requestId })`, omitting `headers` — or building a filtered `headers` array that simply omits `Cookie` and `Referer` — causes Chromium's network stack to re-attach stored cookies and referrer metadata upstream.
- **Implemented Workaround:** `buildAttenuatedHeaders` ([src/sinks/network-sink.ts](../src/sinks/network-sink.ts)) explicitly overrides `{ name: 'Cookie', value: '' }` and downgrades `{ name: 'Referer', value: '<sourceOrigin>/' }` (or `''` for opaque/cdp sources) whenever header attenuation is required under taint, ensuring cross-origin requests never inherit host-scoped cookies or full-path referers.

## 3. `Fetch.requestPaused` Skipping `WebSocket` Upgrades

- **Observed Behavior:** Chromium's CDP `Fetch.enable` (`requestStage: 'Request'`) / `Fetch.requestPaused` interception does not pause `WebSocket` upgrade handshakes on the same request interception path as HTTP `Fetch`/`XHR`/`Document` loads.
- **Implemented Workaround:** CapDOM combines two enforcement points:
  1. The pre-document shim ([src/sinks/shims/pre-doc-shim.ts](../src/sinks/shims/pre-doc-shim.ts)) wraps `window.WebSocket` as a non-configurable, non-writable constructor guard that throws `SecurityError` synchronously when a tainted session targets an unpinned origin.
  2. `SinkBridge.onWebSocketCreated` ([src/proxy/sink-bridge.ts](../src/proxy/sink-bridge.ts)) evaluates CDP `Network.webSocketCreated` via `NetworkSinkEvaluator.evaluateWebSocketCreated` and `WebMcpBridge.checkReadOnlyLockForRequest`, auditing violations and revoking misbehaving read-only WebMCP tools immediately.

## 4. Browser-Level vs. Page-Level `Target.setAutoAttach` and `Fetch.enable` Boundaries

- **Observed Behavior:**
  - Dedicated `Worker` targets reject session-level `Fetch.enable` with CDP `-32601` (`'Fetch.enable' wasn't found`).
  - `SharedWorker` instances, `window.open()` popups, and out-of-process iframes (OOPIFs) can race per-target instrumentation or issue requests outside a single `Page` session.
- **Implemented Workaround:**
  - At startup, `SinkBridge.connectControlSocket` opens a browser-level control socket (`/devtools/browser/<id>`) and issues global `Fetch.enable({ patterns: [{ urlPattern: '*', requestStage: 'Request' }] })` plus `Target.setAutoAttach({ autoAttach: true, waitForDebuggerOnStart: true, flatten: true })`.
  - When `Target.attachedToTarget` arrives with `waitingForDebugger: true`, `SinkBridge.instrumentAttachedSession` holds the target until sequential instrumentation (`Network.enable`, `Runtime.enable`, `Runtime.addBinding`, `Page.addScriptToEvaluateOnNewDocument`, `Fetch.enable` when `targetType !== 'worker'`, `Page.getFrameTree`, `WebMCP.enable`, target-level `Target.setAutoAttach`) finishes before releasing via `Runtime.runIfWaitingForDebugger`.
  - `isReservedCdpCommand` ([src/lattice/precedence.ts](../src/lattice/precedence.ts)) enforces an exact key allowlist on client `Target.setAutoAttach` calls (`autoAttach === true`, `waitForDebuggerOnStart === true`, `flatten === true`, no extra/filter keys) so agents cannot downgrade upstream debugger waits.
  - Pre-document non-configurable `window.Worker` and `window.SharedWorker` constructor wrappers ([src/sinks/shims/pre-doc-shim.ts](../src/sinks/shims/pre-doc-shim.ts)) provide immediate synchronous blocking under tainted or untrusted contexts.

## 5. Asymmetric `WebMCP` Surfaces (`document.modelContext` vs. `navigator.modelContext` and Declarative Forms)

- **Observed Behavior:** Under `Chrome/159.0.8154.6` with `--enable-features=WebMCP`, native model context registration appears on `document.modelContext` (`Document.prototype.modelContext`) while `navigator.modelContext` is `undefined`. Scripts can exploit that asymmetry by assigning a polyfill to `navigator.modelContext` (`provideContext` / `registerTool`), and declarative `<form toolname="...">` definitions inside frames bypass pure imperative-only listeners if unmonitored.
- **Implemented Workaround:**
  - `pre-doc-shim.ts` installs non-configurable wrappers on `Document.prototype.modelContext` / `document.modelContext` as well as a non-configurable getter/setter trap on `navigator.modelContext` and scans declarative `form[toolname]` subtrees at `DOMContentLoaded` and via `MutationObserver`.
  - `WebMcpBridge` ([src/proxy/webmcp-bridge.ts](../src/proxy/webmcp-bridge.ts)) and `WebMcpSandbox` ([src/webmcp/sandbox.ts](../src/webmcp/sandbox.ts)) unify native CDP (`WebMCP.toolsAdded`, `WebMCP.invokeTool`) and shim (`CapDOM.listWebMcpTools`, `CapDOM.invokeWebMcpTool`) events, strip cross-origin iframe registrations, reject colliding tool names, enforce `READ_ONLY_EXECUTION_LOCK` (with revocation on mutation or cross-origin egress), and bound user-approved mutating executions to a single-use, origin/path/time/completion-scoped grant.

## 6. Synchronous `<meta http-equiv="refresh">` `window.stop()` Hazard and Taint-Sync Race

- **Observed Behavior:**
  - Calling `window.stop()` synchronously while stripping `<meta http-equiv="refresh">` elements during initial HTML parsing can interrupt parser load events and hang document readiness states.
  - Replacing or re-registering the entire pre-document shim via `Page.addScriptToEvaluateOnNewDocument` on taint transitions risks leaving a race window between script ID updates or tearing down active hooks.
- **Implemented Workaround:**
  - `shouldBlockMetaRefresh` in `pre-doc-shim.ts` strips `content` and `http-equiv` attributes and detaches the `<meta>` node without invoking `window.stop()`, backed by upstream `Fetch.requestPaused` mediation on `Document` navigations.
  - `SinkBridge.syncShimTaintForTarget` never removes the base shim script ID; on taint escalation (`CLEAN` -> tainted), it appends a small `Page.addScriptToEvaluateOnNewDocument` event dispatch (`escalateEventName`) for subsequent navigations and immediately dispatches the same one-way latch event via `Runtime.evaluate` on the active document.

## 7. `playwright-core` `crExecutionContext.ts`, `Browser.setDownloadBehavior`, and `_setInputFiles`

- **Observed Behavior:**
  - In `playwright-core`'s `crExecutionContext.ts` (`rewriteError`), non-JS-exception CDP protocol errors returned by `Runtime.evaluate` or `Runtime.callFunctionOn` (including JSON-RPC `-32000 CAPDOM_POLICY_DENIED`) are rewritten at Playwright's transport layer into `"Execution context was destroyed, most likely because of a navigation."`. Similarly, `_setInputFiles` / `evaluateInUtility` catches non-JS CDP `-32000` errors as `'error:notconnected'`, while raw CDP clients receive `-32000 CAPDOM_POLICY_DENIED` verbatim.
  - During `connectOverCDP` / `BrowserContext.initialize()`, Playwright invokes `Browser.setDownloadBehavior({ behavior: 'allowAndName', downloadPath, eventsEnabled: true })` (or `behavior: 'deny'`), which would override Chromium's download block if forwarded directly.
  - Playwright executes `locator.setInputFiles(...)` and locator actions inside isolated `__playwright_utility_world_*` execution contexts (`Page.createIsolatedWorld` + `Runtime.callFunctionOn` targeting `utilityScript.evaluate(...)` / `injected.setInputFiles(node, files)`) rather than `DOM.setFileInputFiles`.
- **Implemented Workaround:**
  - `SinkBridge` virtualizes strictly allowlisted `Browser.setDownloadBehavior` handshakes (`behavior`, `downloadPath`, `eventsEnabled`, optional `browserContextId`) with synthetic `{}` responses while pinning upstream Chromium to `behavior: 'deny'` globally and per `BrowserContext` (including on `Target.createBrowserContext` responses).
  - `CapDomMitmServer` ([src/proxy/mitm-server.ts](../src/proxy/mitm-server.ts)) and `SessionRegistry` ([src/proxy/session-state.ts](../src/proxy/session-state.ts)) bind `__playwright_utility_world_*` `executionContextId`s from `Page.createIsolatedWorld` to the owning target's origin and taint state.
  - `DomSinkEvaluator` ([src/sinks/dom-sink.ts](../src/sinks/dom-sink.ts)) enforces exact `UtilityScript` trampoline matching (`PLAYWRIGHT_UTILITY_DECL_RE`), wildcard-free Playwright wrapper verification (`classifyPlaywrightCall`), string/bracket deobfuscation, non-metadata key redaction inside Playwright envelopes, and strict `pinnedEntities` + base64 canary checks on isolated-world `setInputFiles` payloads, logging every `DENY` / `TIER1_UNPINNED_FILE_UPLOAD` decision to the SHA-256 JSONL audit chain even when `crExecutionContext.ts` rewrites the Playwright client exception.
