# Data Workflow and Ranking Contract

**Implemented contract.** The deployed site and API follow this workflow. If this
document and the code differ, the code and its tests are authoritative; update this
document in the same change. See [feasibility](../FEASIBILITY.md),
[source audit](research/SOURCES.md) and [competitor audit](research/COMPETITORS.md)
for the historical evidence and limitations.

## Scope and Field Mapping

Use locally imported CVE List V5, CISA KEV and FIRST EPSS. Visitor-facing search and
lists read local data, not upstream APIs. No paid model or generated summary is needed.
Default search and all ranked views include only current `PUBLISHED` CVE records.

| Feature                | Shipped input and treatment                                                                                                                                      |
| ---------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| ID/text search         | Validated ID, supplied title, descriptions and supplied product/vendor labels; local text index, no guaranteed nickname matching                                 |
| Description excerpt    | Prefer first `en`/`en-*` CNA description in source order; otherwise first supplied description with language label; missing text says "Description not supplied" |
| Title                  | Supplied CNA title, otherwise CVE ID; do not invent an advisory name                                                                                             |
| Official link          | Build `https://www.cve.org/CVERecord?id=<CVE-ID>` from validated ID; no dedicated local detail page required                                                     |
| Published-volume chart | Publication timestamp and current state, not year encoded in ID; UTC calendar buckets                                                                            |
| KEV and EPSS views     | Exact-ID joins, with source dates, model and join coverage shown                                                                                                 |
| Severity filters       | Primary CNA metric policy below; unknown/legacy explicitly separate                                                                                              |
| Vendor filter          | Substring over KEV catalog vendor/product labels (KEV-listed records only); parameterized LIKE with ESCAPE, wildcards literal                                    |
| Rising forecast        | Two dated EPSS probabilities from the same model; not social attention                                                                                           |

Descriptions remain original upstream text. A display excerpt is at most 320 Unicode
code points plus an ellipsis if shortened; preserve full text locally and render as
plain text. Language fallback is not a translation. Escape output and retain provenance.
Curated aliases/spotlights are optional future editorial data, not upstream guarantees.

For date filters use UTC `[start, end)` intervals. Daily/monthly cumulative charts
are retrospective counts under the accepted current records; corrections/rejections
can change historical totals. Missing publication dates go to an explicit unknown
bucket and are excluded from dated buckets, with coverage shown. Do not estimate all
unpublished reservations, annual counts from ID numbers, or total worldwide exploitation.
Keep syntactically valid source dates unchanged even when the source documents a
historical anomaly; annotate known affected cohorts and link the source issue/note.
Do not locally guess corrected dates or substitute reservation/ID-year dates. Rebucket
only after an upstream correction, recording the old/new source revision. Invalid
date syntax fails import validation; a documented semantic anomaly is a distinct flag.
Severity distributions show version groups and unscored counts/denominators; an
unscored CVE is not low severity. Do not imply different CVSS versions are calibrated alike.

## CVE Ingestion Proposal

1. Pin a Git revision of CVE List V5. Read CVE record files in the full `cves/`
   tree at that revision; exclude repository metadata/delta manifests from the
   record-file enumeration. Save upstream repository identity and revision.
   The runtime image bundles `git` plus CA certificates so this clone/fetch
   refreshes in-container over HTTPS; the first refresh clones a large
   repository (gigabytes, minutes), and the worker logs a `source-start` line per source before its
   job runs plus runs at a lower OS priority so web requests win contention.
   The checkout is a persistent cache at `<DATA_DIR>/cve-repo` (override with
   `CVE_REPO_DIR`): first run clones shallow (`CVE_CLONE_DEPTH`, default 1),
   later runs `git fetch` incrementally in that same single working tree and
   diff against the last imported SHA, so refreshes never re-clone and the
   import never holds two full checkouts at once. The cache is never deleted
   automatically; a corrupt (non-repo) directory is re-cloned with a
   `cve-cache-corrupt-reclone` log line, and `CVE_REPO_CACHE_RESET=true`
   forces a clean re-clone. Expected disk: ~5-6 GB shallow; every cycle logs
   `cve-cache-size` with the measured bytes.
2. For incremental imports, fetch upstream and pin the next revision. Compare it
   with the last successfully imported revision; enumerate added, changed and deleted
   paths, reading candidate files from the new revision rather than a moving branch.
3. Apply changes idempotently. Rejections leave ordinary lists/counts; deletions
   leave the current dataset. Retain provenance/tombstones for explaining changes.
4. If the previous revision is unavailable, history discontinuous, or continuity
   cannot be established, reconcile the complete pinned tree. Do not publish a
   partial changed-file result as a full corpus.
5. Validate and stage the resulting complete local dataset before publishing its
   revision. Parse and stage the corpus in bounded batches (session-scoped
   staging tables, one bounded transaction per batch), then merge into the live
   tables in a single final transaction so partial state is never visible.
   A successful import is the only event that advances the import checkpoint.

**Alternative: release assets.** Seed a dated full baseline and track its identity.
Hourly assets are cumulative since that baseline, not independent prior-hour events.
Reapplication must be idempotent. At day rollover, establish the matching new baseline
before applying its delta; recover missed days/expired history via a fresh baseline
and reconciliation. An hourly delta does not prove all intermediate historical events.
Do not mix unrelated baselines or require an expired rolling delta log for recovery.

## KEV and EPSS Ingestion

- Read KEV from CISA's feed, falling back to CISA's own `cisagov/kev-data` GitHub
  mirror when the primary host refuses the request (an edge filter answered `403`
  to this deployment's network on 2026-12-05, freezing the catalog at
  `2026.11.30` while the mirror carried `2026.12.04`). Both URLs are fixed
  constants; a failed attempt writes a `sync_runs` row with `status = 'failed'`
  so `/api/v1/health` reports the error instead of the last success.
- Import KEV as a complete validated catalog snapshot. Validate declared/actual
  counts, unique valid IDs, required fields and catalog date/version. Replace current
  membership only after validation; removal means not in the new catalog, not no
  historical exploitation. Save membership history separately from the current flag.
- Import EPSS as a complete daily CSV. Read its comment metadata, require expected
  columns, validate ID uniqueness and finite numeric probabilities/percentiles in
  `[0,1]`, and retain exact source decimals, score date and model version.
- Use one accepted EPSS date/model for current comparisons; a missing current row
  is unknown. Do not fill it invisibly from an older date. Real zero remains known.
- Store unmatched KEV/EPSS IDs and report join coverage; do not manufacture CVE
  records to satisfy a join. CVE-source updates can later resolve an unmatched ID.
- Historical analysis uses dated historical files or retained daily observations,
  never the assumption that the moving current-file URL preserves past versions.

### Ransomware use: `kev_entries.ransomware_known`

The catalog's `knownRansomwareCampaignUse` string is stored as an integer and
projected as a tri-state. The mapping lives in exactly one place
(`kevRansomwareUseOf` in `app/api/v1/_lib/records.ts`):

| Stored | Catalog says | API `ransomwareUse` | Legacy `ransomwareKnown` |
| ------ | ------------ | ------------------- | ------------------------ |
| `1`    | Known        | `known`             | `true`                   |
| `0`    | Unknown      | `unknown`           | `false`                  |
| `NULL` | nothing      | `unstated`          | `null`                   |

`0` and `NULL` are different facts and are never collapsed: `0` is the
catalog's own Unknown value, `NULL` is the catalog saying nothing. Neither is a
ransomware-free statement, and no surface renders one.

KEV dates and text are catalog facts, not our analysis: `dateAdded` is when the
catalog listed the entry (not first-exploit time), `dueDate` is the deadline for
the named federal directive (not a universal SLA), and
`requiredAction`/`vulnerabilityName` are quoted verbatim. Absent text is stored
and served as `NULL`/`null`, never an empty string; the API block carries
`ransomwareUse` additively and keeps `ransomwareKnown` as a legacy alias.

## Validation and Publication

Validate records with the matching declared `dataVersion` schema. Accept known
supported valid versions; an unsupported version is an explicit failed/quarantined
import, not silently discarded content. Preserve all raw containers/provider fields.
Malformed present IDs, structures or numbers fail validation; absent optional
values remain unknown. ISO-8601 datetimes without a timezone suffix are accepted
and interpreted as UTC; other malformed timestamps fail validation. Record files
larger than the per-record cap (default 16 MiB, `CVE_MAX_RECORD_BYTES`) are
quarantined. A quarantined set at or below max(50, 0.1% of scanned records) is
tolerated: the good records publish, and the quarantine list, count, and reasons
are stored in `sync_runs` and logged as a structured warning. Above that ceiling
the import fails closed: last-known-good data is preserved and the import
checkpoint does not advance. Record anomalies and coverage without inventing values.

Each source refresh is independent. Build an immutable local publication manifest that
references accepted CVE/KEV/EPSS versions. Advance valid sources atomically while
retaining any failed source's last-known-good snapshot, with a visible stale/error
flag. One failed source must not freeze unrelated successful source updates. Initial
publication requires an accepted snapshot of each core source; no missing feed is
substituted with fabricated zeros or empty memberships.

Daily observed checkpoints retain bounded observed lists, not complete
enumerations: each materialized view holds at most `CHECKPOINT_TOP_N` entries
(default 500, env-overridable and validated) built through the limit-aware
ranking getters, with per-record snapshots kept only for retained IDs. The
manifest records the applied bound as `boundedTopN` alongside the full
eligible cohort count and cohort identity; replay responses surface
`boundedTopN` with an explicit bounded-list notice so a replay never implies
completeness. Bounding keeps the daily write to seconds and the payload to
kilobytes on a full-size corpus instead of pinning the worker and starving
request handling.

The checkpoint writer runs in the ingestion worker, never in a request. After
every cycle in which at least one source was accepted it freezes exactly one
checkpoint for the current UTC date. A second cycle on the same UTC date writes
none, because checkpoints are immutable; a cycle where every source failed
writes none, because it moved no accepted data. Source pins are the accepted
versions the importers already recorded in `sync_runs` (the last succeeded run
per source; for KEV the observed catalog date the accepted catalog wrote), the
policy version is the current `RADAR_POLICY_VERSION`, and the per-view cap is
the validated `CHECKPOINT_TOP_N` resolver. The write is fail-soft: a missing
accepted pin, a rejected bound, or a store error is logged as
`checkpoint-write-failed` and the cycle still completes, so a checkpoint fault
never blocks an import or the next source.

Retain source URI, revision/version/date, retrieval time, content hash, validation
status, last attempt, last successful check, last accepted import and error status.
A locally computed hash identifies bytes; it is not a publisher authenticity signature.
Reimporting identical bytes/revision yields the same normalized result without duplicates.
A successful unchanged check updates health, not record-modified dates.

## Primary CVSS Proposal

This is a deterministic editorial selection for one displayed metric, not an
official reconciliation of providers. Preserve every original metric for inspection.

1. Consider valid original CNA CVSS base metrics only for the primary metric.
2. Prefer version 4.0, then 3.1, then 3.0, then 2.0.
3. Within the chosen version, choose the highest published base among scenarios,
   explicitly labeled "worst CNA-provided scenario"; tie-break by vector ASCII ascending.
4. If score/vector tie, retain scenario/source order as the final deterministic tie.
5. Preserve and distinguish all other CNA and ADP metrics, source/provider, version,
   vector and scenario. ADP-only scores are visible as secondary metrics, not silently
   promoted by this policy. No valid CNA metric means unknown primary.

### Secondary CVSS projection

Every preserved metric other than the one the primary rule selected is projected
for display as `cvssSecondary`. It is context only and is never a second primary.

- **Ordering**, deterministic: ADP before CNA, then version preference 4.0 > 3.1
  > 3.0 > 2.0, then base score descending on exact decimal text
  > (`compareDecimalStrings`), then stored source order.
- **Bounded**: at most four metrics reach the payload; the rest stay in
  `cvss_metrics` for inspection, never truncated silently into the UI.
- **Validity**: malformed scores are skipped, never rendered or defaulted.
- **Labeling**: each entry carries `label: secondary (context only)` and the
  block carries a coverage note stating the same guard.
- Secondary metrics never become primary, never feed ranking or ordering, never
  change severity bands, filters, or any eligibility rule. `cvssSecondary` is an
  additive API field: `cvssPrimary` keeps its exact previous shape and `hasAdp`
  remains as a compatibility alias for the pre-E1 flag.

CVSS v2-only is legacy-scored and is not called critical. Modern primary v3/v4
base >=9 qualifies for the new-critical view. This deliberately limits
coverage; NVD or ADP-based enrichment needs an approved revised selection policy.

## CVSS Metrics Persistence

Every CVSS object in `containers.cna.metrics[]` and `containers.adp[].metrics[]`
(cvssV2_0/cvssV3_0/cvssV3_1/cvssV4_0) is preserved in `cvss_metrics` with origin
(CNA/ADP), provider shortName, version, exact base-score text, vector, and
source order. The importer replaces metrics per cve_id inside the same publish
transaction (delete-then-insert; removals ride the records foreign key), so
re-imports never duplicate and severity filters stay in lockstep with records.
The 001 schema predates the `provider` column; the importer adds it additively
when absent, never dropping data. Volumes populated before this existed are
repaired with `npm run backfill:cvss` (`scripts/backfill-cvss.mjs`), which
replays the same extraction from stored `raw_json` in keyset chunks with no
network, git, or re-clone, and is safe to re-run.

## Ranking Contract v1

No custom 0-100 composite is produced. Multiplying CVSS by EPSS or combining them
with arbitrary weights does not create a calibrated probability or risk score.
This site proposes explainable ordering and displays existing source scores.

For all views first join against current `PUBLISHED` CVEs. Missing optional values
are explicitly unknown; sort raw, unrounded source values, not formatted display text.
Probability/delta comparisons use exact source-decimal arithmetic: binary floating
point subtraction must not break a mathematically equal-delta tie. Round for display only.

**Default priority** compares these keys in order, stopping at the first difference:

1. KEV member before not listed in accepted KEV snapshot.
2. Within that tier, EPSS present before unknown.
3. Within scored records, EPSS probability descending (actual zero remains scored).
4. Known publication timestamp before unknown.
5. Publication timestamp descending.
6. CVE ID ASCII ascending.

**Known exploited:** KEV members, `dateAdded` descending then ID ASCII ascending.
This date is catalog addition, not proven first exploitation or current attack volume.

**Highest forecast:** known EPSS, raw probability descending, known publication before
unknown, publication descending, ID ASCII ascending. Display score date and model.
`display_probability_percent = 100 * epss`; `display_percentile = 100 * percentile`.
A 96th percentile is not a 96% exploitation probability.

**New critical:** let `T` be stored UTC publication cutoff. Include publication times
in `[T - 30*24h, T)` and primary modern CVSS >=9.0. Order publication descending,
then ID ASCII ascending. Unknown, legacy-only and ADP-only primary cases are ineligible,
not low severity. No mixed-version numeric severity ordering is implied.

**Rising forecast:** let `d` be the accepted current EPSS UTC score date. Require
observations on exactly `d` and `d-7` calendar days with the same model version.
`delta_pp = 100 * (epss[d] - epss[d-7])`. Include positive changes only; sort delta
descending, current raw probability descending, ID ASCII ascending. Missing dates
and model transitions are ineligible, not zero or interpolated data. This is a
forecast movement list, not social popularity or observed exploitation telemetry.

**KEV due soon:** KEV members with a valid catalog remediation `dueDate` only.
Sort due ascending (overdue first, no upper cutoff), ID ASCII ascending.
Missing or malformed due dates are ineligible, never defaulted. Due dates are
federal remediation deadlines from the catalog (`requiredAction` names the
directive; `knownRansomwareCampaignUse` flags stated ransomware use), not
exploit predictions. Live-only: retained checkpoints keep their five-view
contract, so replay never serves this view.

Stale source data retains its dated values and stale label; it is never relabeled
as a current-day forecast. A headline CVE is not guaranteed to rank first. Optional
editorial spotlighting must be labeled and separate from this automated ordering.

## Worked Examples

Synthetic IDs/values below are invented, not claims about real vulnerabilities.
Assume publication timestamps equal/known except where stated.

| Case                       | Inputs                                                                    | Required outcome                                                          |
| -------------------------- | ------------------------------------------------------------------------- | ------------------------------------------------------------------------- |
| Evidence tier dominates    | `CVE-2099-0001`: KEV, EPSS unknown; `CVE-2099-0002`: not listed, EPSS .99 | 0001 first despite missing score                                          |
| Probability within a tier  | Two nonmembers, p .80 vs .20; the .20 record is newer                     | .80 first; publication recency does not override p                        |
| Zero vs unknown            | 0003 not listed, EPSS 0; 0004 not listed, unknown                         | 0003 first; do not coerce unknown to 0                                    |
| Display rounding           | 0005 EPSS .12344; 0006 .12341; both display 12.34%                        | 0005 first using raw probability                                          |
| Complete numeric/date tie  | 0007 and 0008 share tier, p and publication timestamp                     | 0007 first by ASCII ID                                                    |
| Known vs missing date      | 0010 dated, 0011 undated; same tier/p                                     | 0010 first                                                                |
| Timestamp tie-break        | Same tier/p, publication 23 Oct vs 22 Oct                                 | 23 Oct first                                                              |
| KEV-specific ordering      | Listed dates 23 Oct vs 22 Oct; the older entry has greater EPSS           | 23 Oct first in known-exploited view; EPSS is not its sort key            |
| Forecast-specific ordering | A nonmember p .90 vs KEV member p .10                                     | .90 first in highest-forecast view; KEV is not its sort key               |
| CNA source policy          | ADP v4 10.0 exists but no valid CNA metric                                | Primary unknown; secondary retained; new-critical ineligible              |
| Version preference         | CNA v4 8.5 and CNA v3.1 9.8                                               | Primary v4 8.5, new-critical ineligible under this policy                 |
| Scenario and vector ties   | Same preferred version: 9.2 vs 8.5; equal 9.2 vectors B vs A              | Choose 9.2, then vector A; final equal-vector tie uses source order       |
| Legacy-only metric         | CNA v2 10.0 only                                                          | Legacy-scored, not critical                                               |
| Rising calculation         | Model A on both dates, p .10 then .18                                     | +8 percentage points, not +80 percentage points                           |
| Rising ties                | Same model: .10 to .18 and .20 to .28                                     | Equal +8-point delta; .28 current p first, then ID if current p also ties |
| Model boundary             | Model A p .10, model B p .80                                              | Ineligible for rising; no +70-point spike claim                           |
| Missing history            | Current p known, no exact d-7 row                                         | Ineligible; do not substitute nearest day or 0                            |
| Date boundary              | CVSS 9.8 modern; published at T-30d vs exactly T                          | First included, second excluded                                           |
| New-critical order         | Two eligible records, different publication times                         | Newer first; equal timestamp uses ID, not CVSS magnitude                  |

## Freshness Proposal

Refresh targets: CVE hourly; KEV hourly with conditional requests where supported;
EPSS daily after expected publication; CISA Vulnrichment SSVC enrichment daily.
These are our targets, not upstream SLAs.

The worker wakes every 60 min (the shortest configured interval) and then runs only
the sources whose **own** interval has elapsed: CVE and KEV hourly, EPSS and SSVC
every 24 h. Gating on each source's last attempt is what makes those targets real;
before the gate one cycle ran all four every hour, so EPSS was re-imported 24 times
a day.

**Tick jitter.** The wake is not exact, so due-ness carries a grace window: a
source is due when `now >= nextDueAt - 120 s`, and the grace is never more than a
quarter of that source's interval (a 60 s interval gets 15 s). Without it a cycle
that starts seconds before a boundary skipped the source and it waited a whole
interval — observed on 2026-11-22, when an 08:47:55 tick was 12 s ahead of CVE's
08:48:07 due time and CVE/KEV were effectively polled every 2 h.

**Adaptive wake.** After every cycle the scheduler wakes at
`min(tick, earliest due)` — `nextDueAt - grace` for each source — clamped to a
30 s floor. A source left due in 12 s is picked up in 12 s rather than a full
tick, which is the second half of the same guarantee; the 60 min tick stays the
ceiling so an idle cycle is still cheap. The cycle's `ingest-gate` line reports
the delay it armed as `nextWakeInMs`.

**Retry rule.** An attempt that accepted nothing new — a failure such as EPSS
answering 403 before today's file exists, or an unchanged feed returning the same
accepted version — makes that source due again after 60 min, not after its full
interval. Only a freshly accepted version spends the source's whole interval.
Without this, an early 403 or an unchanged fetch would postpone the publication
that follows by up to a day. Each cycle logs one `ingest-gate` line naming what ran
and why each remaining source was skipped (`interval` = its own cadence is still
open, `retry` = the 60 min retry window is still open).

A `sync_runs` row left in `running` by a killed process is swept at worker boot
(before the first cycle): older than **2 hours** is marked `interrupted` with a note,
never deleted, and its timestamps are left as recorded. Freshness reads only
accepted (`succeeded`) rows, so an abandoned attempt never moves an accepted pin or
a checkpoint.

Flag CVE/KEV when last successful check is **more than 3 hours** old, even if unchanged.
Flag SSVC enrichment when the last successful cycle is **more than 2 days** old.
Do not flag an old vulnerability merely because its record has not changed.
Flag EPSS when its accepted score date is **older than 2 UTC calendar days**.
Keep last-known-good data with visible per-source timestamps and errors during outages.

## Time-to-Exploitation (publication → KEV confirmation)

Derived entirely from two retained columns: `cve_records.date_published` and
`kev_entries.date_added`. No feed, no estimate.

- Delay = whole days from publication to catalog confirmation.
- Buckets: `listed on/before publication` (a real case: CISA sometimes lists a
  vulnerability before its CVE record is published), `0–30d`, `31–90d`,
  `91–365d`, `1–5y`, `over 5y`. Nothing is clamped to zero.
- The Sankey flows publication-year cohorts (newest first; years at or below
  2021 collapse into one labelled "2021 or earlier" node) into those buckets.
- **Median** delay counts only confirmations that happened _after_
  publication; the pre-publication bucket is reported separately.
- Records missing either date are excluded and counted in the caption
  (`excluded`), so the denominator is always visible.
- Computed per request over the KEV cohort (~1.8k rows) rather than cached, so
  it can never disagree with the tables it reads.

## SSVC Enrichment (CISA Vulnrichment)

Source: `github.com/cisagov/vulnrichment`, CC0-1.0, cloned into
`<DATA_DIR>/vulnrichment-repo` (shallow, incremental fetch, same cache
discipline as the CVE checkout). Only rows for KEV-listed CVE ids are read:
the filename carries the id, so the walk never opens an unwanted record.

Stored verbatim per record, in `ssvc_records`:

- `Exploitation`: `none` | `poc` | `active`
- `Automatable`: `yes` | `no`
- `Technical Impact`: `partial` | `total`

Rules: a record without a published SSVC block stays **absent** (explicit
"no SSVC block published"), never defaulted and never treated as safe. The
`ssvc-active` view is defined only over `Exploitation = active`, ordered by
technical impact total-first, automatable yes-first, then the **KEV catalog
date descending** (newest exploitation confirmation first), then raw EPSS
descending, then ID. Recency is a published date, never an estimate: without
it an ancient record with a high forecast outranks a fresh confirmation, which
is defensible on paper and useless in practice. The view also accepts a
recency window (`since` = 30/90/365 days, absent = all time) applied to the KEV
catalog date. All ordering keys are published values — this project still
computes no composite score. Refresh is daily; staleness is measured against
the last successful cycle (2 days), not a score date.

## Relation Graph Contract (v2)

The graph is a view over retained rows, not a new snapshot: nodes are
KEV-listed PUBLISHED records; edges join shared catalog CWEs, normalized
vendor labels, and reference hostnames only. Always ego-centered (explicit
focus, else the highest-EPSS record); node cap default 120 (max 300), edge
cap 1500, both ridden in the response with a `truncated` flag. No
text-similarity edges, no silent sampling. Watch lists and the display theme
are browser-private preferences (localStorage, never cookies or server
state) and carry no data contract.

## Aggregate Cache (read-path performance)

Hot paths (overview page, `/api/v1/overview`, `/api/v1/status`,
`/api/v1/health`) read the precomputed `aggregate_cache` table (migration 002) instead of recomputing GROUP BY / COUNT(*) / full-corpus sorts per
request. Cache schema version 6 stores day/month counts, severity bands, the
linear EPSS histogram, the nine-bin log EPSS histogram, the exact
severity×EPSS matrix with KEV counts, KEV months, corpus totals (including the
unscored split below), and the bounded top heads for the two slowest priority
lists. A snapshot whose `version` is not the current one is treated as absent,
so readers rebuild instead of serving a payload with missing keys. Refresh rules:

- The worker refreshes the cache after **every** settled cycle — the scheduler
  reports each cycle through `onCycleComplete`, and a cycle where one source
  failed still refreshes, because the sources that succeeded moved the data.
  Refreshing only on boot left the cache stale after the first scheduled cycle and
  pushed every overview render to live full-corpus queries until the next restart
  (4.3 s vs 0.28 s).
- "Did the inputs move?" is answered by the **acceptance ledger** (`sync_runs`),
  not by `MAX(source_revision)` over the records: an incremental import stamps only
  the rows it touched, so the maximum is a lexicographic coincidence. The snapshot
  records the accepted CVE revision, KEV version, SSVC revision and EPSS score
  date (cache version 6), and `aggregatesAreCurrent` compares those four. Measured consequence of the old
  "refresh only an empty cache" rule: 4.2 s per overview render until the next
  forced refresh, versus 0.26 s with a current cache. An unchanged cycle skips the
  refresh, so the ~8 s recompute does not run hourly for nothing.
- `refreshAggregates` is idempotent (recompute + INSERT OR REPLACE) and
  bounded: every section is a GROUP BY over indexed columns (per-day,
  per-month, per-band, per-model) — the full corpus is never materialized in
  JS memory.
- Readers fall back to live queries when the cache key is absent, its version is
  stale, or its inputs moved (`readCurrentAggregates`), so an empty or old cache is
  never an outage — and a snapshot whose refresh failed is never served under a
  newer revision. Response shapes are identical either way.
- The severity-band section uses a SQL mirror of `selectPrimaryCvss`
  (preferred version, then max base within it); vector/sourceOrder tie-breaks
  cannot change a band and are therefore out of scope for the mirror.
- **Unscored split (`secondaryOnly` / `noMetric`).** `unscored` is the
  `unknown` severity band: PUBLISHED records with no valid CNA metric (same
  origin/version/plain-decimal predicate as `selectPrimaryCvss`). Two additive
  counters divide that cohort by what a reader can still inspect, both from
  SQL only — never `raw_json`:
  - `secondaryOnly` — no valid CNA metric, but at least one valid ADP metric
    (the same validity rules on `origin = 'ADP'`). The ADP score is secondary
    context: it is never promoted to primary and never feeds a band, filter,
    ranking, or eligibility rule.
  - `noMetric` — no valid CNA metric and no valid ADP metric. A data gap,
    never low severity.
    The two are an exact partition: `secondaryOnly + noMetric === unscored`
    holds on every snapshot and is asserted in `tests/aggregates-coverage.test.ts`.
    `/api/v1/overview` exposes both in its `coverage` block as additive fields;
    other list endpoints keep the five-key coverage they had.
- One-off refresh without an import cycle:
  `REFRESH_AGGREGATES_ONCE=true node dist/worker.mjs`
  (Compose: `docker compose exec app env REFRESH_AGGREGATES_ONCE=true node
worker.mjs`).

Success GET responses carry `Cache-Control: public, max-age=30,
s-maxage=60, stale-while-revalidate=300` plus a strong ETag derived from the
aggregate revision and request shape (304 on `If-None-Match`); every error
response carries `Cache-Control: no-store` (never cached, never revalidated).

## Import Cost

A refresh cycle must be proportional to what actually changed. Four rules
enforce that, each one written after measuring the opposite on the production
volume (401k records, 5.2M EPSS rows):

- **Stale git locks.** A process killed mid-fetch leaves `.git/*.lock` behind and
  every later fetch fails with "Another git process seems to be running" — the
  corpus stays frozen while the log reports failures. The importer clears locks
  older than the fetch timeout before retrying (`cve-cache-lock-cleared`), because
  nothing else writes to the checkout.
- **Ref resolution.** A bare branch name resolves against
  `refs/remotes/origin/<branch>` first, then the local branch. `git fetch origin
main` moves the remote-tracking ref and leaves the local branch frozen, so
  resolving the local branch pinned the importer to the first checkout forever:
  the logs looked fresh (fetches succeeded hourly) while the corpus sat 11 days
  behind. `revisionCandidates()` owns the order; explicit SHAs, tags and `HEAD`
  keep their literal meaning.
- **Content identity.** The stored receipt is the git tree id
  (`git-tree:<sha>`), not a re-hash of the tree. Git had already hashed every
  blob; re-reading 4.3 GB to recompute a digest turned a 17.5k-file update into
  20+ minutes of IO.
- **FTS bookkeeping.** FTS triggers delete by `rowid`, and the FTS rowid equals
  `cve_records.rowid` (migration 005). The old trigger deleted with `WHERE
cve_id = OLD.cve_id`; `cve_id` is an UNINDEXED FTS5 column, so each delete
  scanned all 396k documents — 175 ms apiece, ~50 minutes for one 17.5k-record
  update. Deleting by rowid is proportional to the document.
- **CVE revision short-circuit.** An unchanged revision returns before listing
  the record tree (`cve-diff-path: unchanged`).
- **Phase timings.** Every import logs `cve-import-phase` with `phase`, `ms`,
  `totalMs`, and its own counts (`list-record-files`, `content-identity`,
  `diff-scope`, `staging`, `publish`), so a slow cycle is diagnosable from the
  log alone instead of a profiler.
- **KEV**: the corpus membership check (`SELECT cve_id FROM cve_records`) runs
  once per import and is reused for the unmatched-ID report. Calling it inside
  the per-entry predicate made a 1.7k-entry catalog scan 396k rows 1.7k times —
  minutes of CPU per cycle, for a report nobody sees change.
- **EPSS**: byte-identical CSV short-circuits (`epss-unchanged`), and the
  history is stored in the slimmed shape from migration 008 (~40 MB/day).

Measured on the production volume: a boot cycle went from 7m30s of CPU to 38-52s
with the KEV step at 1.3s instead of ~7 minutes; the first 11-day catch-up
(17,579 changed paths, 17,109 published + 470 rejected) now stages in 1.8s and
publishes in 4.5s; the WAL stays in the low hundreds of KB.

## Exploit-Tagged References (classification, not a verdict)

CVE V5 references carry publisher tags. `exploit` marks a reference the CNA or
CISA classified as exploit code, and it appears on ~12% of the current corpus
(46,463 of 401,935 published records after the v2 pass).

- The rule is one walker (`exploitReferenceUrls`): any CNA **or** ADP reference
  tagged `exploit` with an http(s) URL. `containers.cna` is an object while
  `containers.adp` is an array of containers, and most tags arrive through ADP,
  so treating ADP as a single object silently drops them.
- The URL requirement keeps the flag identical to the linked references the API
  returns, so a badge can never promise a link that does not exist — the case
  that exposed the ADP shape was a filtered row reporting `tagged` with no links.
- The flag is stored on `cve_records.has_exploit_ref` (migration 006) with a
  partial index, set by the importer from the document it already parsed.
- Rows imported before the migration are filled once by
  `backfillExploitRefsOnce`, recorded in `maintenance_runs` (v2 re-ran after the
  URL rule tightened: 401,935 scanned, 2 corrected).
- Aggregate cache v4 carries `exploitRef { tagged, taggedKev, taggedScored }`,
  so the overview panel and any filter cost one indexed count.
- The API exposes the same signal twice: `exploitReferenceStatus`/
  `exploitReferences` on a record, and `?exploit=tagged` as a list filter.
- Nothing here ranks, scores, or claims a working exploit. The UI says so in the
  panel subtitle, the row badge tooltip, and the filter's help tip.

## CWE Taxonomy Catalog (local reference data)

CWE ids already travel with KEV rows and record attributes; the catalog adds the
published label, class, description, and reference mitigation text for those
ids. It is **reference data**, not a live feed: MITRE publishes versioned packs
that change infrequently, so the catalog is acquired by an infrequent importer
job and every visitor-facing read is purely local.

- **Tables (migration 009, additive).** `cwe_catalog_meta` is a pinned one-row
  pointer (`id = 1`) holding `version`, `source`, `source_hash`, `retrieved_at`,
  `status`, `record_count`, and `notes`. `cwe_entries` is keyed by normalized
  `cwe_id` (`CWE-<n>`) with `name`, optional `abstraction` (Base/Class/Variant as
  published), `status` (Draft/Stable/Deprecated as published), `summary`,
  optional `mitigation`, `version`, and `updated_at`. No fact table changes; a
  taxonomy refresh never rewrites a CVE/KEV/SSVC row.
- **Indexes:** the `cwe_entries.cwe_id` primary key only. Lookups are point
  lookups and batched `IN` reads; the row count is bounded by the taxonomy.
- **Status states.** `empty` = no accepted catalog has ever been published (no
  meta row). `ready` = the accepted catalog matches the meta row and may be
  served. `stale` = a refresh failed and the catalog must not be presented as
  current. `unavailable` = the catalog could not be read. In this step only
  `ready` serves entries; `stale`, `unavailable`, and `empty` all resolve ids as
  `taxonomy-unavailable` with no name, and the recorded provenance stays visible
  so a later step can decide whether to serve last-known-good.
- **Resolution states.** `known` = the id exists in `cwe_entries` (name, and
  whichever optional fields the taxonomy published). `unmapped` = a
  valid-shaped id absent from the catalog, or an input that has no valid CWE id
  shape; the raw id is retained rather than dropped. `taxonomy-unavailable` =
  no accepted catalog, so no label is claimed. The canonical URL is derived from
  the id, never stored.
- **Read path never touches upstream.** `getCweCatalogMeta`/`resolveCweIds` in
  `src/lib/cwe-catalog.ts` only read SQLite: no fetch, no unzip, no parser, no
  cache. Inputs are normalized (`CWE-79`, `cwe-79`, `79` → `CWE-79`), deduped,
  and queried in bounded `IN` batches; no caller-supplied shape throws an
  error. Acquisition and CSV parsing are owned by the importer's parsing
  modules (`src/lib/zip.ts`, `src/lib/cwe-import.ts`); this read path never
  imports them.
- **Acquisition parsing contract (importer step 2a, no fetch yet).** MITRE
  publishes each view as `CSV.zip`. `src/lib/zip.ts` reads it with Node
  built-ins only (`node:zlib`), no new production dependency: locate the End of
  Central Directory, read the single central-directory record, then the one
  local file header. Stored (method 0) and deflate (method 8 via
  `inflateRawSync`) are supported. Sizes come from the central directory, never
  from the local header, and every rejection is a typed `ZipExtractError` with
  a stable code: `not-zip`, `entry-count` (zero or several entries),
  `encrypted`, `unsupported-method`, `multi-disk`, `zip64`, `declared-size`,
  `inflated-size`, or `corrupt`. The caller must pass `maxUncompressedBytes`;
  the declared size is checked against it and the same value is handed to zlib
  as `maxOutputLength`, so a small deflate stream that would expand past the
  cap is stopped before it allocates. `src/lib/cwe-import.ts` then parses the
  extracted CSV with a bounded RFC 4180 reader (`parseCsvRows`): quoted fields,
  embedded commas and line breaks, doubled quotes, CRLF or LF, and a final line
  without a newline. Blank lines are dropped; an unterminated quoted field or
  text after a closing quote is a typed `CweImportError`, and input above
  `CWE_CSV_MAX_BYTES` is rejected rather than truncated. `mapCweCsv` maps by
  header name, case-insensitively (`cwe-id`/`id`, `name`, `abstraction`,
  `status`, `description`, `mitigation`), ignores unknown columns, normalizes
  ids with `normalizeCweId`, skips and counts rows whose id is unusable, whose
  name is blank, or whose normalized id repeats, strips CR/LF inside fields to
  single spaces, and truncates `summary`/`mitigation` at 600 Unicode code
  points with `…` (absent fields stay `null`, not `""`). Caps: **16 MiB** for
  CSV text (`CWE_CSV_MAX_BYTES`, also the value the importer passes as the zip
  entry cap) and **600 code points** per long field. No fetch, worker wiring,
  UI, or database write in this step.
- **Acquisition and publication (step 2b).** `refreshCweCatalog(db, options)` in
  `src/lib/cwe-import.ts` is the only writer of `cwe_entries` /
  `cwe_catalog_meta`, and it composes fetch → `extractSingleEntryZip` →
  `parseCsvRows` → `mapCweCsv` → one transaction. The pin is the “Research
  Concepts” view, `https://cwe.mitre.org/data/csv/1000.csv.zip` (verified
  2026-11-14: HTTP 200, `application/zip`, 644,612 bytes, one 3.2 MB CSV, 956
  entries); `CWE_CSV_URL` may override it but must be an absolute https URL, so
  the worker cannot be pointed at plaintext. Caps: **8 MiB** downloaded zip,
  **64 MiB** extracted CSV entry, **16 MiB** parsed CSV text, **30 s** fetch,
  **300 chars** per stored reason. `version` is `<view id>-<accepted entry
count>` (`1000-956`), because the published CSV carries no version marker;
  `source_hash` (SHA-256 of the accepted zip bytes) is the exact pin.
- **Refresh cadence.** MITRE republishes the pack rarely, so the worker does not
  poll it on the hourly ingest cadence: an attempt is due only when the accepted
  catalog's `retrieved_at` is more than **24 h** old (or the catalog is not
  `ready`), tracked in-process and seeded from the meta row at boot. In practice
  that is at most one HTTP request per day per process, and one per restart.
  `CWE_REFRESH_ENABLED=false` disables it; `REFRESH_CWE_ONCE=true node
dist/worker.mjs` performs exactly one attempt (no gate) and exits non-zero if
  it failed, which is also the on-demand retry for a stale catalog. The toggle
  is **fail-closed**: only the exact strings `true` and `false` (after trim) are
  accepted. An absent variable keeps the default ON — the job is already
  24 h-gated and hash-conditional — but any other value, including an empty
  string or a plausible typo like `yes` or `TRUE`, disables the job and logs one
  `cwe-refresh-config-invalid` event (`{ event, value }`) with the rejected
  value collapsed to one line and capped at 64 characters. A malformed value is
  never read as consent to contact upstream.
- **Conditional fetch.** When the downloaded bytes hash to the accepted
  `source_hash` nothing is parsed and nothing is written: the run reports
  `unchanged` and the accepted pin (and every row's `updated_at`) stays put. The
  one exception is a hash match on a row that is not `ready` while its entries
  are still intact — a transient failure, not new data — where the pointer is
  restored to `ready` without re-parsing. Re-downloading an unchanged pack is
  therefore cheap and side-effect free.
- **Failure semantics (last-known-good).** A refresh never deletes rows. Any
  failure — non-https URL, HTTP error, timeout, oversize payload, unreadable zip,
  malformed CSV, a CSV that maps to zero entries, or a database error — sets
  `status='stale'` and stores a sanitised reason (single line, credentials
  stripped from URLs, ≤300 chars) in `notes`, then returns
  `{ status: "failed", reason }` instead of throwing. The read path already
  treats `stale` as “no labels”, so a failed refresh withdraws the `ready` claim
  while the previous rows remain available for the next successful publish.
  The publish itself is ONE transaction (`DELETE` + inserts + meta upsert): a
  failure mid-publish rolls the whole thing back, so the catalog is never seen
  half-replaced. The refresh is deliberately **not** a scheduler source: it has
  no fact-table impact, so it cannot contribute to `failed`/readiness or block
  an import, and the worker only logs `cwe-refresh`, `cwe-refresh-unchanged`, or
  `cwe-refresh-failed` before moving on.
- **Markers are stripped at ingest and again at projection.** `summary`/
  `mitigation` carry MITRE's published wording, including the `::PHASE:…::`
  markers the CSV uses inside “Potential Mitigations”. Those markers are
  publishing markup, so the importer strips them **before** the 600-code-point
  cap: truncating raw text can cut a pair in half and strand its opener, and a
  stored value must never hold a partial marker. The read path applies
  `stripCweMarkers` again when it projects a `CweRef`: every `::…::` run (opened
  by a doubled colon, closed by the next doubled colon, single colons allowed
  inside) is removed, a trailing unterminated marker segment is dropped, and
  the result has its whitespace collapsed and is trimmed. A field that ends up
  empty is omitted rather than emitted as `""`; nothing here throws, so
  malformed text degrades to text instead of failing a response.
- **Taxonomy states in payloads.** The three read states appear exactly where a
  reader is inspecting one record: `GET /api/v1/cves/{cveId}` serves a top-level
  `cweDetails: CweRef[]` aligned with (and deduped like) `kev.cwes`, and every
  priority row carries the additive `kev.cweDetails`. In both cases an id is
  never omitted: with no accepted catalog every entry is `taxonomy-unavailable`
  with its canonical MITRE `url`, a valid-shaped id missing from the catalog is
  `unmapped`, and only `known` carries a `name` plus whatever
  `abstraction`/`summary`/`mitigation` the taxonomy actually published. List,
  search, and bulk rows stay ID-only (`kev.cwes`) by design, so page cost never
  grows with taxonomy lookups. States are never collapsed, and a failed refresh
  withdraws the `ready` claim without removing ids from any list.
- **Catalog provenance in the envelope.** Both label-bearing responses also
  carry an additive `cweCatalog: { status, version, retrievedAt, source }`
  envelope block next to `data` (the detail route and every priority list).
  `version` is the accepted `<view id>-<entry count>` (e.g. `1000-956`) and is
  `null` when no catalog is accepted. Presentation rule that depends on it: the
  priority row's mitigation disclosure labels itself
  `Mitigation (reference, MITRE CWE <version>)` from this value — no surface
  hard-codes a catalog version, and an absent version never invents one. The
  mitigation body is the projected (marker-stripped) text, so no `::` marker
  renders.

## Retention (bounded growth)

Every table is bounded by the corpus except `epss_daily`, which gains one row per
scored CVE per accepted score date. At the current corpus that is ~400k rows and
~40 MB (table plus indexes, the migration-008 shape) per day, so an unbounded
table would reach tens of millions of rows within months and inflate both the
volume and the nightly backup.

The window is `EPSS_RETENTION_DAYS` (whole UTC days counted back from the
accepted score date, default **45**, range 30-3650; a malformed value is rejected,
never clamped). The default is a storage budget with a product justification, not
a round number: `loadEpssHistory` returns at most 45 observations per record, so 45
stored days are exactly the rows an endpoint can reach — a longer window stores
rows no endpoint reaches, a shorter one truncates the trend. The sparkline
downsamples, and the rising view compares exactly `d` with `d-7`, so six weeks is
a month of margin over what the features need.

Migration 008 slims the storage shape without touching a single query: the table
is `WITHOUT ROWID` with the primary key ordered `(score_date, cve_id,
model_version)`, so the clustered key _is_ the score-date index every read needs
and the separate covering index is redundant. Measured on the production volume
(6.0M rows, 15 days) on the same data:

| Shape                             | Table  | Indexes      | Total      | Per day     |
| --------------------------------- | ------ | ------------ | ---------- | ----------- |
| 001 (rowid + covering index)      | 353 MB | 314 + 267 MB | 935 MB     | 62.3 MB     |
| 008 (WITHOUT ROWID, clustered PK) | 359 MB | 240 MB       | **599 MB** | **39.9 MB** |

So the whole window is ~1.8 GB at 45 days (18M rows) instead of ~5.6 GB at 90
days at the old shape. The read plans are unchanged: `EXPLAIN QUERY PLAN` for the
aggregate count, the newest-date join, per-record history and the retention scan
all hit the clustered key or the per-record index, and measured no slower
(count-newest 50→23 ms, joins and history <1 ms).

`model_version` is still repeated per row. Moving it to an `epss_runs` table
measured a further −17% (455 MB), but it rewrites ~70 query sites including the
ranking paths; the migration above deliberately leaves that for its own change,
with its own evidence.

- Pruning runs inside the EPSS import, after the accepted snapshot is recorded,
  so a failed import never deletes history.
- It is a single indexed `DELETE ... WHERE score_date < cutoff` and idempotent:
  the same accepted date always keeps the same set of days, so a restart
  mid-cycle deletes nothing extra.
- A re-downloaded file whose bytes match the accepted run is not re-inserted:
  the import records the run and logs `epss-unchanged` instead of rewriting
  ~400k rows and every index on each boot.
- The worker logs `epss-retention` with `prunedRows`, `oldestKept`, and
  `keepDays` whenever a prune actually removed rows.
- The window bounds disk and backup time, not query latency: every read is keyed
  by `score_date` (or by `cve_id` through the primary key), so the planner never
  scans the older history.
- Nothing prunes `cve_records`, `cvss_metrics`, `kev_*`, `ssvc_records`,
  `cve_tombstones`, or `sync_runs`; they are bounded by the corpus, not by time.

### Measured behaviour (production volume, 5.2M EPSS rows)

The mechanism was verified on a **copy** of the live database rather than by
lowering the window on the real one, so no history was destroyed to prove it:

| Step                                                             | Result                                                 |
| ---------------------------------------------------------------- | ------------------------------------------------------ |
| Delete 11 days (3,180,434 rows) with `WHERE score_date < cutoff` | 28.1 s, oldest retained becomes the cutoff day exactly |
| Rows before / after                                              | 5,183,235 → 2,002,801                                  |
| Free pages created                                               | 132,670 (~520 MB, reused by later inserts)             |
| Steady-state cost                                                | one day of history per day (~400k rows, ~2.5 s)        |

Deleting rows does **not** shrink the file: SQLite reuses the freed pages, so the
database sits at its high-water mark and stays there while the window is stable.
`VACUUM` reclaims the space but needs a write lock and roughly the database size
in free disk, so it is a deliberate maintenance step, never automatic.

Migration 007 also drops `idx_epss_daily_score_date`: the covering index
`idx_epss_daily_score_cve (score_date, cve_id, model_version, epss)` has the same
leading column, and `EXPLAIN QUERY PLAN` for every EPSS read is identical with
and without it (50 ms vs 51 ms on the same volume). Removing it saves ~180 MB and
one index update per inserted row, which matters because the importer writes
~400k rows a day.

The methodology page states the window and the oldest retained score date from
the live database, using the same constants the code uses
(`EPSS_RETENTION_DAYS_DEFAULT`, `EPSS_HISTORY_CAP`), so the stated numbers cannot
drift from the behaviour.

## Security and Acceptance Gates

Treat upstream text/URLs/archives as untrusted. Validate bounded input/schema,
parameterize local queries, encode output, and allow only safe web URL schemes for
reference links. Do not fetch arbitrary record URLs server-side or execute PoCs.
If archives are used, constrain entry paths/counts, expanded size and compression
ratio; reject traversal, symlinks and decompression bombs. Hash/log metadata, not secrets.

Before website implementation, owner approval is required for scope, source-use
purpose, these ranking/missing-data policies, stack and hosting. Before launch:

- Test imports: same revision twice, add/change/delete/reject, history gap, day
  rollover, missed EPSS day, model transition, unmatched joins and failed source.
- Verify failed refreshes preserve last-known-good data and do not freeze valid feeds.
- Test all worked ranking examples, unknown values, exact cutoffs and source provenance.
- Test language/missing excerpts, local-only search, ID links, unsafe text and URLs.
- Approve benchmark targets **before** running them: corpus revision/size, resources,
  import durations, storage/peak memory, query mix/concurrency and search latency.
- Measure full CVE import, coverage, sustained incremental recovery and actual hosting
  cost. None of these operational results has been measured in this documentation pass.

The full EPSS structural check in the source audit is not a full application benchmark.

## Documentation Verification

On 2026-10-24, an in-memory synthetic driver passed **31 assertions** covering
the shipped view orders, CVSS selection, known-zero versus missing values, decimal
ties, exact cutoff dates, missing history and model transitions. Fixtures used exact
scaled integers for probability arithmetic, not rounded display values. This checks
documented examples, not a production ingestion/search implementation.

Local Markdown file targets and fenced-code balance were checked across the four
audit documents with no broken local file links. Markdown LSP diagnostics were
unavailable because no Markdown language server is configured. A single read-only
reviewer rechecked corrected feature coverage, date anomalies and ranking examples;
no further material findings remained in those checks. Launch gates above remain open.
