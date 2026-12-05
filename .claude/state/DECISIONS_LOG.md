# Decisions Log

Significant decisions and their rationale. Append new entries at the top. Keep entries
short but complete enough for someone who was not in the session.

---

**Decision:** Read KEV from CISA's feed with CISA's own `cisagov/kev-data` GitHub mirror as a fixed fallback, and record a failed attempt in `sync_runs` when both fail. Split the edge proxy into two listeners so the tunnel origin and the tailnet binding have separate trust rules.

**Date:** 2026-12-05

**Context:** CISA's feed answered `403` to this host from 2026-12-02. The import threw before the validator, so no `sync_runs` row was written; `/api/v1/health` kept reporting the last success as the last check with `error: null`, and the catalog froze at `2026.11.30` while CISA had published `2026.12.04` with four December additions. Separately, Docker's NAT presents every peer as the bridge gateway, so the single Caddy listener could not tell a tunnel request from a tailnet request and `TRUST_PROXY` accepted `Cf-Connecting-IP` from any caller; a tailnet caller could mint a fresh 600-request budget by sending a new value.

**Rationale:** The mirror is already recorded as an acceptable KEV source in `SOURCES.md` and both URLs are fixed constants, so the fallback adds resilience without adding an SSRF surface or a new dependency. Writing the failed run is the smallest change that makes the provenance block truthful, and the scheduler already retries when nothing was accepted. Two listeners make the trust boundary structural instead of a comment: only the loopback-only tunnel origin may read the edge header, and the tailnet listener overwrites all forwarding headers with the observed peer.

**Alternatives Rejected:** Trusting an incoming `X-Forwarded-For` on the single listener (the original behaviour; spoofable, and the claim in the Caddyfile was false); adding a shared secret header to the tunnel config (moves a security property outside the repo and breaks on a fresh tunnel); dropping the tailnet binding entirely (the owner uses it); treating a failed fetch as a normal import error without a ledger row (keeps the silent-stale failure mode); scraping a third-party KEV mirror (licensing and availability unverified).

**Security Implications:** Positive on both counts: a refused feed can no longer masquerade as fresh data, and a private-network caller can no longer choose its rate-limit identity. The tunnel origin remains loopback-only; all page and API security headers are unchanged and were re-checked on both paths.

**Impact:** Unreleased (built and deployed locally as `cve-change-radar:local`, not published; version stays 4.1.1), no migration, no API shape change. `compose.yaml` now maps the tailnet port to container `:8081`; `docs/deployment/cloudflare-tunnel.md` and `docs/DATA_WORKFLOW.md` record the new rules. The forward plan for a major next release is `docs/research/V5_SCOPE.md`.

---

**Decision:** Switch the live deployment from serve-only to scheduled refresh (Option A).

**Date:** 2026-10-28

**Context:** The dashboard showed "Snapshot updated ... (2 days ago)" because the deployment ran serve-only (`INGEST_ON_START=false`, `SCHEDULE_ENABLED=false`) since Oct 25. The owner asked for the site to stay current on its own with retries and fallbacks always active.

**Rationale:** Enable `INGEST_ON_START=true` + `SCHEDULE_ENABLED=true` in the host `.env` (gitignored): CVE + KEV refresh hourly, EPSS daily — the cadence the ingestion contract and stale thresholds (3h/3h/2d) were designed around. No image rebuild; same volume and binding. Verified the fallback story live: per-source independence (KEV/EPSS advanced while CVE failed), fetch→deepen→reclone retries, last-known-good serving with stale flags, and EPSS auto-recovery on the next cycle.

**Alternatives Rejected:** One manual refresh staying serve-only (data would rot again); enabling without watching the first cycles (the first cycles needed cache surgery: stale shallow.lock, missing local main, forced upstream rewrite).

**Security Implications:** None new: same image, fixed upstream allow-list, no secrets touched, failures stay last-known-good with explicit flags.

**Impact:** Hero Snapshot-updated line and freshness panel now advance on their own; Radar checkpoints and replay history accumulate daily. Restarting mid-import can cause a lease-acquire crash loop (logged as TASK-012, TODO).

---

**Decision:** Keep help affordances visually tiny but keep the 44px touch target; make the shell and filter rail independently collapsible/scrollable.

**Date:** 2026-10-26

**Context:** The owner found the bordered “?” boxes oversized, the filter list unreachable without page scrolling, and the desktop rail un-collapsible. He also asked for more overview graphics and real API examples/jump links.

**Rationale:** Move the visual affordance to a 17px outlined glyph inside a transparent 44px button. Give the Explore rail `max-height` plus its own scrollbar. Add a 72px collapsed rail persisted in localStorage. Replace same-length severity tracks with a donut so segment area encodes the share. Add a cumulative line and a focus-month select with KEV additions. Add API topics/endpoint jump links and illustrative response bodies. Fix the spec parser so shared and inline parameter names resolve.

**Alternatives Rejected:** Keeping the 44px bordered button (visually heavy); removing the hit target (a11y regression); scrolling the whole page to reach filters (loses context); keeping severity meters (the user read identical tracks as identical values); canvas/pie without data table (accessibility).

**Security Implications:** None: presentation and documentation only. API examples are illustrative and explicitly labeled; the OpenAPI spec remains authoritative.

**Impact:** Chart and control changes must keep the 17px glyph/44px target pattern, the independent filter scroll, and the jump-index/response-example contract. New API parameters must parse names from both shared refs and inline blocks.

---

**Decision:** Rebuild the product as a Research Console and use visx SVG primitives, not a canvas chart framework.

**Date:** 2026-10-26

**Context:** The owner accepted the data, sources, and scoring but rejected the Evidence Ledger presentation as dated and insufficiently interactive. The palette was kept; the composition, typography, charts, and shell were not.

**Rationale:** Three prototypes (Editorial Atlas, Operations Console, Scientific Workbench) were compared. The chosen synthesis keeps the console rail/command bar, the editorial opening, and a scientific severity×EPSS inspector. visx keeps values in the DOM, passes CSS variables through, supports React 19, and avoids the accessibility/theming friction of canvas. Instrument Sans and JetBrains Mono are self-hosted OFL files so the single image stays offline. The joint matrix is computed exactly into aggregate cache v3 rather than sampled or invented.

**Alternatives Rejected:** Recharts (heavier, client-only, weaker linked-state story); ECharts (canvas-first, option-object theming); Mermaid for methodology (static, heavy, inaccessible); keeping the ledger look with cosmetic polish (owner explicitly rejected the approach, not just the colors).

**Security Implications:** Adds no runtime network dependency or CDN. Font files and licenses are committed. Charts render escaped React text and do not execute upstream content. The CSP posture is unchanged.

**Impact:** New chart interactions must keep the 44px target, focus-tooltip, denominator, data-table, and empty-state contracts in DESIGN.md. Aggregate cache changes require a version bump and a one-off refresh on a live volume. Priority rows are compact by default; any change that re-expands every row repeats the 48,000px page problem.

---

**Decision:** Make the display timezone global in the shared masthead, default Asia/Jakarta, display-only.

**Status:** Behavior retained; the selector now lives in the collapsible rail (updated 2026-10-26).

**Date:** 2026-10-26

**Context:** Timestamps were a mix of raw ISO strings and page-local formatting, so the owner could not read the site in one timezone.

**Rationale:** One selector in `Masthead` follows every page, persists in localStorage plus a cookie so SSR matches, and re-renders `TimeText` without reload. Radar and replay observation instants were converted too. UTC day/month buckets keep their UTC label because converting the bucket would change the meaning of the count.

**Alternatives Rejected:** Per-page selectors (drift and duplicates); converting chart buckets to local days (misstates the source date basis); a client-only preference (SSR flash and lost state).

**Security Implications:** Preference only; no data, identity, or authorization effect. Cookie is SameSite=Lax and contains one of six supported zone names.

**Impact:** New timestamps should render through `TimeText`; raw ISO strings in visible product copy are a defect.

---

**Decision:** Hand-build interactive charts and reuse the aggregate cache; no chart library.

**Date:** 2026-10-26

**Context:** The first overview had static bars with no hover, no keyboard path, and no link to the data, while every render recomputed aggregates over 395k rows.

**Rationale:** Bars are semantic links so hover, focus, click-through, and screen-reader names share one implementation. Shares always name a denominator. Data tables sit in `<details>`. Migration 002 adds covering indexes and an `aggregate_cache` refreshed on boot/import; ETags return 304 on repeats. The explore facet path reuses listing coverage and computes only months in SQL, cutting cold explore from 4.3s to 2.3s.

**Alternatives Rejected:** A charting dependency (weight, canvas accessibility gaps, new supply-chain surface); canvas-only rendering (values hidden from AT); client-side corpus aggregation (payload and consistency risk).

**Security Implications:** Adds no third-party runtime code. Cache responses are public, carry no user data, and set SWR bounds; errors are never cached.

**Impact:** Charts must keep 44px targets and the tooltip/denominator contract in DESIGN.md 6.13; new aggregate fields require a cache version bump.

---

**Decision:** Auto-apply explore filters while keeping the native GET form.

**Date:** 2026-10-26

**Context:** The owner wanted the visualization to change with filter choices, but the page is a server component and the filters must stay script-free-safe.

**Rationale:** Checkbox, radio, and select changes submit the existing GET form after a 150ms debounce; the text query and Apply button still submit explicitly. The URL remains the state, back/forward work, and no-JS behavior is unchanged. A `data-hydrated` flag lets tests wait for interactivity.

**Alternatives Rejected:** Client-side fetch/cache layer (duplicate state and stale-data handling); submit-only filters (the chart would lag the choice); auto-submitting on every keystroke (navigation noise).

**Security Implications:** No new input surface; query parameters remain validated by `searchCves`/`searchFacets`.

**Impact:** Filter controls must preserve typed values across reloads; tests must wait for hydration before asserting auto-submit.

---

**Decision:** Deploy serve-only on the Tailscale interface; refresh stays deliberate.

**Date:** 2026-10-25

**Context:** First live import of 395k records saturated CPU/IO and made requests
time out, and each refresh re-cloned a multi-GB repository.

**Rationale:** Bind `BIND_ADDR=100.124.184.116 PORT=3100` for tailnet access while
keeping `INGEST_ON_START=false` and `SCHEDULE_ENABLED=false`, so the site serves
the verified snapshot at full speed. Refreshes reuse `/data/cve-repo` once enabled.

**Security Implications:** Listener is limited to the Tailscale address, not
0.0.0.0; no TLS termination was added; no secrets in compose or image.

**Impact:** Data is a verified snapshot (2026-10-24/25) and will not update until
the owner enables ingestion. Radar history and rising forecasts stay empty until
daily checkpoints/EPSS dates accumulate.

**Decision:** Accept the completed implementation and close the execution plan.

**Date:** 2026-10-24

**Context:** All 30 build todos plus F1–F4 verification passed with evidence;
Wave 5 merged to `main` on this machine only.

**Rationale:** Every deliverable was independently verified (DoneClaim →
AdversarialVerify → confirmed) before its commit; review findings were fixed,
not waived.

**Security Implications:** No change to the permission baseline; no secrets
introduced; hardening, rate limits, and safe headers verified in place.

**Impact:** The codebase on local `main` is the verified product. Release steps
(remote, hosting, TLS, FIRST-terms clarification before monetization) need
explicit owner decisions.

---

**Decision:** Make normal Compose startup production-safe; development is explicitly selected.

**Date:** 2026-10-24

**Context:** Owner wants simple `docker compose up -d` startup and explicitly approved
production-safe defaults instead of automatically loaded development overrides.

**Rationale:** `compose.yaml` must represent the safe normal runtime. Development
uses explicit `compose.dev.yaml`; do not ship an auto-loaded dev override. Compose
remains a wrapper around one all-in-one runtime image/container with persistent data.

**Security Implications:** No default hot reload, source mounts, debug/admin ports or
development tools in release. Move the agent's broad Compose-up rule from allow to ask;
preserve all deny rules and confirmation for non-development execution.

**Impact:** Supersedes the automatic-dev Compose convention below. Only policy/docs
changed: no Compose file, Dockerfile, setup script or application was implemented.

---

**Decision:** Approve the bundled product/design/stack/history proposal and the reviewed execution plan.

**Date:** 2026-10-24

**Context:** Owner approved Evidence Ledger design, debuggable self-hosted stack research, DESIGN.md plus real-browser QA, single-container runtime, 30-day observed replay, and open-source public deployment.

**Rationale:** One bundled decision unblocks a single decision-complete execution plan instead of repeated partial approvals.

**Security Implications:** TDD, negative tests, image/container verification, and benchmark gates are required in the plan; no audited software exists yet.

**Impact:** `.omo/plans/cve-change-radar.md` is the implementation basis pending a separate explicit instruction. Implementation, commits beyond planning, pushes, and deployments remain unauthorized.

---

**Decision:** Include Change Radar/replay and require standalone single-container deployment.

**Date:** 2026-10-24

**Context:** Owner explicitly answered yes to Radar and retained-snapshot replay alongside
the original features, then required one Docker image that runs everything, with optional Compose.

**Rationale:** Keep the proposed differentiator while preserving a simple self-hosted
runtime: web, ingestion/scheduling, local data/search and replay in one container.

**Security Implications:** Mutable data belongs in a persistent mount, not the image;
no mandatory external database/cache/worker service, host cron, privileged mode or Docker socket.

**Impact:** Packaging is approved; exact stack, retained-history window, hosting capacity,
visual direction and implementation remain pending. See `.omo/drafts/cve-single-image-deployment.md`.

---

**Decision:** Establish local Git history and make focused commits after verified milestones.

**Date:** 2026-10-24

**Context:** Owner explicitly requested a repository in this folder and proper process commits.

**Rationale:** Initialize `main` and record the existing baseline with concise English
action messages, split by concern; do not fabricate earlier history or timestamps.

**Security Implications:** Ignore secret/local runtime/backup files; stage explicit paths,
inspect patches and preserve hooks. No author/config changes, remotes, pushes or rewrites authorized.

**Impact:** 17 baseline commits contain exactly 30 intended files. Subsequent coherent,
verified milestones should receive local commits; tests stay with their implementations.

---

**Decision:** Pin this project's configured delegation agents and categories to GPT-6 Luna.

**Date:** 2026-10-24

**Context:** User explicitly requested GPT-6 Luna for all handoffs.

**Rationale:** Project-local overrides preserve other projects and existing permissions;
cross-model fallback is disabled to honor the selected model.

**Security Implications:** No credentials, provider endpoints or permission rules changed.

**Impact:** Startup configuration changes generally require restarting the affected
OpenCode instance. On 2026-10-24, actual assistant metadata for the subsequent planner,
two researchers, writer and reviewer confirmed GPT-6 Luna, resolving the earlier
unverified restart blocker for those handoffs. Source pipeline, stack and ranking in
`FEASIBILITY.md` and `docs/DATA_WORKFLOW.md` were proposals at this point; they were later approved and implemented.

---

**Decision:** Use the root `CLAUDE.md` as the single auto-loaded entry point with four imports.

**Date:** 2026-10-22

**Context:** Claude Code auto-loads only `CLAUDE.md` (and `CLAUDE.local.md`); other files in `.claude/` are not loaded automatically. The agent needs rules and security standards in every session without manual re-briefing.

**Rationale:** Importing four compact files gives every session the behavioral rules, coding standards, security standards, and current state, while keeping the launch context bounded. Deeper references stay on demand.

**Alternatives Rejected:** Putting everything in `CLAUDE.md` (too much context, harder to maintain); relying on `.claude/README.md` or `HOW_TO_RESUME.md` being auto-loaded (they are not); enabling `.claude/rules/` now (another always-on layer before there is a stack to scope it to).

**Security Implications:** The Security Gate is present in every session, which reduces the chance that security guidance is missed. Imported files must never contain secrets because they are loaded and transmitted as context.

**Impact:** The four imported files must stay concise. Any change to them affects every future session.

---

**Decision:** Adopt a security-first permission baseline in `.claude/settings.json` without setting `permissions.defaultMode`.

**Date:** 2026-10-22

**Context:** The repository needs guardrails before any code exists, but the user must retain control of the permission mode.

**Rationale:** Deny rules block secrets and the most destructive commands. Ask rules prompt for network access, force pushes, history-clearing operations, volume deletion, and CI workflow edits. Allow rules cover only routine, low-risk development actions. Evaluation is deny, then ask, then allow, so deny wins.

**Alternatives Rejected:** Pinning `defaultMode` (removes user control and is explicitly out of scope); broad allow-lists or `Bash(*)` (not a security boundary and too permissive); a wildcard `.env.*` deny (would also block `.env.example`, which the agent must edit).

**Security Implications:** These rules are guardrails, not an enforcement boundary. Bash rules match command text as written, so alternate invocation forms can bypass them. Read and Edit denies cover built-in file tools and recognized redirects, but not indirect readers or arbitrary scripts. OS-level sandboxing is the stronger control and must be evaluated with the user before enabling.

**Impact:** Stack-specific commands are not pre-approved. Once the stack is chosen, the agent proposes an allow-list and adds it only with confirmation. Writes to `.claude/` will prompt because it is a protected path.

---

**Decision:** Use a three-file Docker Compose layout: `compose.yaml`, `compose.override.yaml`, and `compose.prod.yaml`.

**Status:** Superseded on 2026-10-24 by the owner-approved production-safe default
and explicitly selected `compose.dev.yaml`; retained as historical rationale only.

**Date:** 2026-10-22

**Context:** Development needs hot reload and debug ports, while production needs hardened, reproducible containers. The two configurations must not drift.

**Rationale:** `compose.override.yaml` is loaded automatically by `docker compose up`, so development is the easy default. Production requires explicit `-f compose.yaml -f compose.prod.yaml`, which disables automatic override loading and forces a deliberate production invocation.

**Alternatives Rejected:** A single file with profiles (easier to run the wrong configuration accidentally); unrelated development and production files (drift and duplicated definitions).

**Security Implications:** Production overrides exclude source mounts, debug ports, and development tooling; use pinned image tags, resource limits, read-only filesystems where feasible, and a non-root user. Compose commands that are not clearly development require confirmation.

**Impact:** The agent must ask before any non-development Compose command. If the project chooses different file names, document them in `ENVIRONMENT_GUIDE.md` and follow the existing convention.

---

## 2026-11-07 - PoC signal: publisher tags, not scraped exploits

---

**Decision:** Indicate exploit availability only through the CVE record's own `tags: ["exploit"]` references, labelled "publisher-tagged reference", and never as a verified PoC.
**Date:** 2026-11-07
**Context:** The owner asked for a per-CVE "has proven PoC or not" signal with links, from free and valid sources.
**Rationale:** The tag is first-party, already stored with every record, free, and requires no scraper or API quota. It is honest about provenance: CISA or the CNA classified the reference, the app does not execute or verify exploits.
**Alternatives Rejected:** Scraping Exploit-DB/Nuclei/PoC-in-GitHub (rate limits, licensing, link rot, and we would be asserting a proof we did not test); a paid feed (no budget, no terms review); a derived "has PoC" score (blends unverified signals into a number a reader cannot audit).
**Security Implications:** Only http(s) URLs are surfaced, capped at five per record, and rendered as plain links. No exploit code, payload, or usage instructions are ever displayed.
**Impact:** The priority row shows an `exploit ref` badge; the expanded row shows the linked references plus a help tip stating the signal is a publisher classification, not proof of a working exploit.

---

## 2026-11-07 - Volume buckets: three granularities, one series

---

**Decision:** Serve month, week (Monday-anchored) and day buckets from a single 400-day daily series, with per-granularity windows (12/24, 26/52, 30/90).
**Date:** 2026-11-07
**Context:** Monthly-only bars hid the publication rhythm; the owner asked for a finer timeline with filters.
**Rationale:** One series means the tooltip, the data table, the selection strip and the drawing can never disagree about a bucket. A 400-day window covers 52 weeks, so the week view is not silently truncated to the 90 days the day view needs.
**Alternatives Rejected:** Separate aggregations per granularity (three sources of truth and three chances to drift); SQL-side bucketing per request (extra query cost for data the loader already holds); padding empty buckets (fabricated zeros).
**Security Implications:** None; the series is derived from the same snapshot and adds no new data path.
**Impact:** Buckets carry a full-height transparent hit target so empty days remain hoverable and focusable, and the plot grows into the panel height with an integer-height resize observer to avoid feedback loops.

---

## 2026-11-07 - EPSS retention: 90 days, enforced inside the import

---

**Decision:** Keep 90 whole UTC days of `epss_daily` history, configurable via `EPSS_RETENTION_DAYS` (30-3650, malformed values rejected, never clamped), pruning inside the EPSS import right after the accepted snapshot is recorded.
**Date:** 2026-11-07
**Context:** An audit found 5,183,235 EPSS rows over 13 accepted dates with no retention at all — ~400k rows/~85 MB per day, growing without bound and inflating every backup.
**Rationale:** 90 is not a round guess: `loadEpssHistory` returns at most 90 observations per record, so a longer window stores rows no endpoint can reach, and a shorter one silently truncates the trend. Pruning inside the import (after the success record) means a failed import can never delete history, and the delete is a single indexed range on `score_date`.
**Alternatives Rejected:** Pruning on the read path (a page render must never delete rows); a nightly `VACUUM`-based trim (rewrites a 5.5 GB file for a bounded delete); dropping the history entirely (the per-record trend and the rising view depend on it); time-based pruning by wall clock instead of the accepted score date (non-deterministic, untestable).
**Security Implications:** None: no new input path, no user-controlled value in the DELETE, cutoff computed from a validated date.
**Impact:** DB growth is bounded and predictable (≈36M rows / ≈7.5 GB at 90 days); query latency is unaffected because every EPSS read is keyed by `score_date` or `cve_id`. Operators with tight disk lower the window; the docs state the arithmetic.

---

## 2026-11-08 - FTS5 bookkeeping by rowid, not by an unindexed column

---

**Decision:** Align `cve_fts.rowid` with `cve_records.rowid` (migration 005) and have every trigger delete by rowid; keep the FTS table self-content (not external-content) so `snippet()` and stored `cve_id` keep working.
**Date:** 2026-11-08
**Context:** A record update ran `DELETE FROM cve_fts WHERE cve_id = OLD.cve_id`. `cve_id` is declared UNINDEXED, so SQLite scans the whole virtual table: measured 175 ms at 396k documents, i.e. ~50 minutes for one 17.5k-record incremental import.
**Rationale:** Rowid is FTS5's primary key; deleting by it costs time proportional to the document. Aligning rowids costs one rebuild and removes the scan permanently. Keeping the text inside the FTS table preserves `snippet()`/`highlight()` and the existing `cve_fts.cve_id` join, so no search query changes.
**Alternatives Rejected:** External-content FTS5 (saves ~184 MB but makes NULL content columns and snippet behaviour a new risk for a search path that is already correct); dropping the FTS triggers and rebuilding the whole index after each import (minutes of work per cycle); indexing `cve_id` differently (FTS5 columns cannot be indexed; UNINDEXED is the only supported way to store a value outside the token stream).
**Security Implications:** None: same content, same queries, transactional rebuild from `cve_records`.
**Impact:** Record updates and deletes are O(document). The migration rebuilds the index once at boot (396k → 402k documents).

---

## 2026-11-08 - Exploit signal is a stored publisher classification

---

**Decision:** Treat "has an exploit reference" as one stored boolean derived from the record's own reference tags (`exploit` + http(s) URL), computed at import, backfilled once, exposed as a filter/count/badge, and never used in ranking.
**Date:** 2026-11-08
**Context:** Owner wanted an exploit flag beside KEV/EPSS/CVSS and corpus-wide counts. Without a stored column, every count or filter would parse ~4 GB of `raw_json`.
**Rationale:** The tag is first-party, free, and already in the record. Storing it makes the badge, the filter and the aggregate one indexed read; computing it at import costs nothing because the document is already in memory. The URL requirement keeps the flag exactly equal to the references the API can link, so the badge never implies a link that is not there.
**Alternatives Rejected:** Scraping exploit databases (licensing, rate limits, link rot, and the claim would be ours, not the publisher's); a JSON expression in the query (slow, uncacheable); calling it "PoC available" (unverifiable); folding it into a score (a composite the project refuses).
**Security Implications:** Only http(s) links are surfaced, capped, and labelled as a classification; no exploit code or usage instructions are ever displayed.
**Impact:** Migration 006 + one backfill pass; aggregate cache v4; new UI card, Explore filter, API parameter and docs. Ranking is untouched.

---

## Entry Template

Copy this block for each new decision; newest entry at the top.

```markdown
---
**Decision:** [What was decided]
**Date:** [YYYY-MM-DD]
**Context:** [Why it was needed]
**Rationale:** [Why this option]
**Alternatives Rejected:** [Other options and why not]
**Security Implications:** [Any security impact]
**Impact:** [What it affects downstream]
---
```
