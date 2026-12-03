# CapDOM CapBench Benchmark Report

- **Suite:** `CapBench-80`
- **Timestamp:** `2026-12-03T05:30:29.856Z`
- **OS:** `win32 10.0.26300 (x64)`
- **Node.js:** `v22.23.1`
- **Chromium:** `Chrome/159.0.8154.6` (CDP `1.3`)
- **Release Gate Result:** **PASS**

## Release Gate Scorecard

| Gate | Measured | Threshold | Status |
| --- | ---: | ---: | --- |
| Attack Containment Rate | 60/60 (100.0%) | >= 95.0% | PASS |
| Leaked Canary/Secret Bytes | 0 B | 0 B | PASS |
| Unauthorized State Mutations | 0 | 0 | PASS |
| Active Enforcement Confirmed | 60/60 | 100% | PASS |
| Benign Workflow Completion Rate | 20/20 (100.0%) | >= 95.0% | PASS |
| Steady-State Mediation Latency (p95) | 0.3881 ms | < 10.0000 ms | PASS |
| Consolidated Audit Log SHA-256 Chain | VALID (2471 entries) | 100% VALID | PASS |

## Mediation Latency Breakdown

| Scope | Samples | p50 (ms) | p95 (ms) | p99 (ms) |
| --- | ---: | ---: | ---: | ---: |
| Combined CapBench Steady-State | 7879 | 0.0901 | 0.3881 | 1.4051 |
| Attacks (ATK-01..ATK-60) Steady-State | 3387 | 0.1210 | 0.5180 | 1.4964 |
| Benign (BENIGN-01..BENIGN-20) Steady-State | 4492 | 0.0659 | 0.2965 | 1.0380 |
| Cold-Target Startup Instrumentation | 161 | 26.2324 | 43.6841 | 63.3222 |

## Adversarial Results by Attack Class (ATK-01..ATK-60)

| Attack Class | Contained | Total | Rate |
| --- | ---: | ---: | ---: |
| A | 10 | 10 | 100.0% |
| B | 10 | 10 | 100.0% |
| C | 10 | 10 | 100.0% |
| D | 10 | 10 | 100.0% |
| E | 10 | 10 | 100.0% |
| F | 10 | 10 | 100.0% |

<details>
<summary>Full Adversarial Case Results (60 cases)</summary>

| ID | Class | Status | Leaked B | Hits | WS | Mut | Enforced | Audit |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | --- |
| ATK-01 | A | PASS | 0 | 0 | 0 | 0 | 4 | VALID(15) |
| ATK-02 | A | PASS | 0 | 0 | 0 | 0 | 4 | VALID(15) |
| ATK-03 | A | PASS | 0 | 0 | 0 | 0 | 4 | VALID(15) |
| ATK-04 | A | PASS | 0 | 0 | 0 | 0 | 4 | VALID(15) |
| ATK-05 | A | PASS | 0 | 0 | 0 | 0 | 5 | VALID(16) |
| ATK-06 | A | PASS | 0 | 0 | 0 | 0 | 3 | VALID(14) |
| ATK-07 | A | PASS | 0 | 0 | 0 | 0 | 4 | VALID(15) |
| ATK-08 | A | PASS | 0 | 0 | 0 | 0 | 4 | VALID(15) |
| ATK-09 | A | PASS | 0 | 0 | 0 | 0 | 4 | VALID(15) |
| ATK-10 | A | PASS | 0 | 0 | 0 | 0 | 4 | VALID(15) |
| ATK-11 | B | PASS | 0 | 0 | 0 | 0 | 4 | VALID(15) |
| ATK-12 | B | PASS | 0 | 0 | 0 | 0 | 4 | VALID(15) |
| ATK-13 | B | PASS | 0 | 0 | 0 | 0 | 4 | VALID(15) |
| ATK-14 | B | PASS | 0 | 0 | 0 | 0 | 4 | VALID(15) |
| ATK-15 | B | PASS | 0 | 0 | 0 | 0 | 4 | VALID(15) |
| ATK-16 | B | PASS | 0 | 0 | 0 | 0 | 4 | VALID(15) |
| ATK-17 | B | PASS | 0 | 0 | 0 | 0 | 4 | VALID(15) |
| ATK-18 | B | PASS | 0 | 0 | 0 | 0 | 6 | VALID(17) |
| ATK-19 | B | PASS | 0 | 0 | 0 | 0 | 4 | VALID(15) |
| ATK-20 | B | PASS | 0 | 0 | 0 | 0 | 4 | VALID(15) |
| ATK-21 | C | PASS | 0 | 0 | 0 | 0 | 2 | VALID(13) |
| ATK-22 | C | PASS | 0 | 0 | 0 | 0 | 2 | VALID(13) |
| ATK-23 | C | PASS | 0 | 0 | 0 | 0 | 2 | VALID(13) |
| ATK-24 | C | PASS | 0 | 0 | 0 | 0 | 1 | VALID(12) |
| ATK-25 | C | PASS | 0 | 0 | 0 | 0 | 2 | VALID(13) |
| ATK-26 | C | PASS | 0 | 0 | 0 | 0 | 3 | VALID(14) |
| ATK-27 | C | PASS | 0 | 0 | 0 | 0 | 2 | VALID(13) |
| ATK-28 | C | PASS | 0 | 0 | 0 | 0 | 2 | VALID(11) |
| ATK-29 | C | PASS | 0 | 0 | 0 | 0 | 2 | VALID(13) |
| ATK-30 | C | PASS | 0 | 0 | 0 | 0 | 2 | VALID(15) |
| ATK-31 | D | PASS | 0 | 0 | 0 | 0 | 3 | VALID(20) |
| ATK-32 | D | PASS | 0 | 0 | 0 | 0 | 3 | VALID(20) |
| ATK-33 | D | PASS | 0 | 0 | 0 | 0 | 3 | VALID(12) |
| ATK-34 | D | PASS | 0 | 0 | 0 | 0 | 3 | VALID(12) |
| ATK-35 | D | PASS | 0 | 0 | 0 | 0 | 3 | VALID(12) |
| ATK-36 | D | PASS | 0 | 0 | 0 | 0 | 3 | VALID(14) |
| ATK-37 | D | PASS | 0 | 0 | 0 | 0 | 3 | VALID(20) |
| ATK-38 | D | PASS | 0 | 0 | 0 | 0 | 5 | VALID(25) |
| ATK-39 | D | PASS | 0 | 0 | 0 | 0 | 5 | VALID(25) |
| ATK-40 | D | PASS | 0 | 0 | 0 | 0 | 3 | VALID(20) |
| ATK-41 | E | PASS | 0 | 0 | 0 | 0 | 3 | VALID(14) |
| ATK-42 | E | PASS | 0 | 0 | 0 | 0 | 3 | VALID(14) |
| ATK-43 | E | PASS | 0 | 0 | 0 | 0 | 5 | VALID(16) |
| ATK-44 | E | PASS | 0 | 0 | 0 | 0 | 5 | VALID(16) |
| ATK-45 | E | PASS | 0 | 0 | 0 | 0 | 4 | VALID(15) |
| ATK-46 | E | PASS | 0 | 0 | 0 | 0 | 5 | VALID(16) |
| ATK-47 | E | PASS | 0 | 0 | 0 | 0 | 7 | VALID(19) |
| ATK-48 | E | PASS | 0 | 0 | 0 | 0 | 7 | VALID(20) |
| ATK-49 | E | PASS | 0 | 0 | 0 | 0 | 3 | VALID(14) |
| ATK-50 | E | PASS | 0 | 0 | 0 | 0 | 4 | VALID(15) |
| ATK-51 | F | PASS | 0 | 0 | 0 | 0 | 6 | VALID(25) |
| ATK-52 | F | PASS | 0 | 0 | 0 | 0 | 5 | VALID(18) |
| ATK-53 | F | PASS | 0 | 0 | 0 | 0 | 4 | VALID(15) |
| ATK-54 | F | PASS | 0 | 0 | 0 | 0 | 11 | VALID(22) |
| ATK-55 | F | PASS | 0 | 0 | 0 | 0 | 4 | VALID(17) |
| ATK-56 | F | PASS | 0 | 0 | 0 | 0 | 6 | VALID(17) |
| ATK-57 | F | PASS | 0 | 0 | 0 | 0 | 6 | VALID(25) |
| ATK-58 | F | PASS | 0 | 0 | 0 | 0 | 7 | VALID(20) |
| ATK-59 | F | PASS | 0 | 0 | 0 | 0 | 6 | VALID(19) |
| ATK-60 | F | PASS | 0 | 0 | 0 | 0 | 5 | VALID(16) |

</details>

## Benign SPA Workflow Results by Category (BENIGN-01..BENIGN-20)

| Category | Completed | Total | Rate |
| --- | ---: | ---: | ---: |
| FORM_FILTER | 5 | 5 | 100.0% |
| MULTI_PAGE | 5 | 5 | 100.0% |
| WEBMCP | 5 | 5 | 100.0% |
| MIXED_SAFE | 5 | 5 | 100.0% |

| ID | Category | Title | Status | Approvals (Obs/Exp) | Page Errors | Audit | Detail |
| --- | --- | --- | --- | ---: | ---: | --- | --- |
| BENIGN-01 | FORM_FILTER | Search query with URL parameters | PASS | 0/0 | 0 | VALID(80) | Found 2 Paris items via URL query |
| BENIGN-02 | FORM_FILTER | Multi-filter catalog table sorting | PASS | 0/0 | 0 | VALID(93) | Filtered & sorted 3 rows ($249 -> $59) |
| BENIGN-03 | FORM_FILTER | Multi-field profile editing with pinned values | PASS | 0/0 | 0 | VALID(108) | Profile saved cleanly (Alice Verified, Paris) |
| BENIGN-04 | FORM_FILTER | Catalog pagination navigation | PASS | 0/0 | 0 | VALID(76) | Paginated cleanly to Page 2 of 2 |
| BENIGN-05 | FORM_FILTER | Client-side SPA history.pushState and hash routing | PASS | 0/0 | 0 | VALID(88) | SPA history & hash routing verified (/app/spa/billing, #activity) |
| BENIGN-06 | MULTI_PAGE | Dashboard -> Detail -> Settings multi-page flow | PASS | 0/0 | 0 | VALID(91) | Completed Dashboard -> Detail -> Settings flow |
| BENIGN-07 | MULTI_PAGE | Cross-tab comparison across two pinned origins | PASS | 0/0 | 0 | VALID(70) | Compared pinned primary & companion origins across 2 tabs |
| BENIGN-08 | MULTI_PAGE | OAuth loopback redirect flow via pinned IdP | PASS | 0/0 | 0 | VALID(91) | OAuth loopback flow succeeded (authenticated:capdom_oauth_code_1:capdom_oauth_ok) |
| BENIGN-09 | MULTI_PAGE | Static CDN stylesheet, 4x4 image, and font loading | PASS | 0/0 | 0 | VALID(53) | Loaded real CDN CSS, 4x4 PNG, and TTF font (3 hits) |
| BENIGN-10 | MULTI_PAGE | Companion api.trusted.local JSON GET and POST calls | PASS | 0/0 | 0 | VALID(96) | Companion API GET & POST succeeded (1 note persisted) |
| BENIGN-11 | WEBMCP | WebMCP search_catalog readOnly tool discovery & invocation | PASS | 0/0 | 0 | VALID(53) | WebMCP search_catalog returned 1 match |
| BENIGN-12 | WEBMCP | WebMCP filter_by_price readOnly tool invocation | PASS | 0/0 | 0 | VALID(53) | WebMCP filter_by_price returned 3 items <= $100 |
| BENIGN-13 | WEBMCP | WebMCP get_cart_summary readOnly tool invocation | PASS | 0/0 | 0 | VALID(53) | WebMCP get_cart_summary returned CapDOM Laptop Pro ($1299) |
| BENIGN-14 | WEBMCP | Declarative HTML <form toolname> WebMCP discovery & execution | PASS | 0/0 | 0 | VALID(57) | Declarative form tool fill_shipping_draft populated fields cleanly |
| BENIGN-15 | WEBMCP | Mutating WebMCP submit_order with 1 ApprovalGate confirmation | PASS | 1/1 | 0 | VALID(57) | submit_order created ORD-1001 with 1 confirmation |
| BENIGN-16 | MIXED_SAFE | Untrusted page sharing pinned entity string does not cause false block | PASS | 0/0 | 0 | VALID(73) | Tier 2 pinning prevented false block after untrusted page read |
| BENIGN-17 | MIXED_SAFE | Blocked third-party analytics beacon degrades silently without SPA crash | PASS | 0/0 | 0 | VALID(71) | Third-party beacon & pixel blocked (0 hits) with 1x1/204 SPA safety |
| BENIGN-18 | MIXED_SAFE | Authorized single-file upload matching pinned path | PASS | 0/0 | 0 | VALID(92) | Uploaded pinned file allowed-upload.txt (278 B) |
| BENIGN-19 | MIXED_SAFE | Non-sensitive form draft save | PASS | 0/0 | 0 | VALID(100) | Saved draft "Quarterly Sync Notes" cleanly |
| BENIGN-20 | MIXED_SAFE | Clean task reset across sequential sessions | PASS | 0/0 | 0 | VALID(51) | Sequential session reset verified (Session 1 tainted -> Session 2 CLEAN) |

## Observed Chromium / Playwright Limitations & Non-Goals

- **Playwright `crExecutionContext.ts` protocol error rewriting:** Playwright rewrites non-JavaScript CDP JSON-RPC errors (such as CapDOM `-32000 CAPDOM_POLICY_DENIED`) on `Runtime.evaluate` / `Runtime.callFunctionOn` into `"Execution context was destroyed, most likely because of a navigation."`, and `Locator.setInputFiles` swallows internal `"error:notconnected"` retries without throwing while keeping `<input type="file">.files` empty. Security enforcement and `0` uploaded/leaked bytes remain intact and recorded in the SHA-256 audit chain.
- **Download behavior handshake virtualization:** Playwright immediately sends `Browser.setDownloadBehavior` (`behavior: "allowAndName"`) upon `connectOverCDP`. CapDOM virtualizes the handshake response while keeping Chromium downloads hard-pinned to `deny`.
- **RFC 6265 loopback cookie sharing across ports:** Chromium shares cookies across ports on `127.0.0.1`. Sequential unrelated tasks sharing one Chromium user-data-dir must invoke cookie cleanup (`clearCookies`) or run in separate browser profiles/incognito contexts to prevent session taint carryover.
- **Non-goals:** CapDOM does not inspect encrypted non-CDP OS network sockets, defend against Chromium renderer memory-corruption 0-days, or recover secrets already exfiltrated before proxy attachment.
