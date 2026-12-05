# v5 scope: researched 2026-12-05

Question: what would be a genuinely **major** next step for Kevelry after v4 (the
AI research desk), without breaking the contracts that make the product
trustworthy — read-only, anonymous, one image, free feeds only, no composite
score, and "unknown stays unknown"?

This is a research record, not a commitment. Every external claim below was
fetched on **2026-12-05** from this host; anything not verified is labelled
**unverified** and is not a build dependency.

## Method

1. Re-read the implemented contract (`CONTEXT.md`, `DESIGN.md`,
   `docs/DATA_WORKFLOW.md`, `docs/research/SOURCES.md`,
   `docs/research/V3_SCOPE.md`) so a proposal cannot quietly contradict it.
2. Probe first-party endpoints and repositories with plain HTTP; record status,
   content type and byte size.
3. Measure the **local** corpus where the feature depends on data already held
   (`cve_records.raw_json`), so coverage is a measurement, not a guess.
4. Rank candidates by capability change, not by code volume, and say what each
   one would cost and what it would falsely imply.

## Verified live (2026-12-05)

| Source                                                                            | Check                                                      | Result                                                                                                                                                                 |
| --------------------------------------------------------------------------------- | ---------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| CVE Record Format schema (`CVEProject/cve-schema`, `main`)                        | `GET …/schema/CVE_Record_Format.json`                      | `200`, 72,841 B; defines `cpeApplicability`, `cpeMatch`, `vulnerable`, `versionStartIncluding`, `versionEndExcluding`                                                  |
| Local corpus: CNA CPE applicability (live volume, 2026-12-05; grows hourly)       | `cve_records` where `raw_json` contains `cpeApplicability` | **49,428 of 419,323 published records (11.8%)** carry it; all under `containers.cna`                                                                                   |
| Local corpus: CPE rule shape                                                      | 500-record sample, parsed                                  | 2,105 `cpeMatch` entries (4.21/record), **2,100 (99.8%) version-ranged**, 0 exact-version; ~208k rules projected (projection, not a count)                             |
| OSV bulk dumps (`osv-vulnerabilities.storage.googleapis.com/<Ecosystem>/all.zip`) | `HEAD` per ecosystem                                       | npm 223,354,081 B · PyPI 38,469,227 · Go 13,154,387 · Maven 10,586,445 · Packagist 11,514,575 · RubyGems 5,453,824 · crates.io 4,068,896 · NuGet 2,824,811 — all `200` |
| OSV Go dump, unpacked                                                             | 10,106 JSON records                                        | 63 MB on disk; every record carries `modified`; 2,000 records parsed in 56 ms                                                                                          |
| OSV query API                                                                     | `POST /v1/query` `lodash@4.17.20` (npm)                    | `200`; 4 advisories, each with `aliases` (e.g. `CVE-2021-23337`), `modified`, range events                                                                             |
| OSV schema (`ossf/osv-schema`, `main`)                                            | `GET …/validation/schema.json`                             | `200`, 17,430 B; range types `SEMVER`, `ECOSYSTEM`, `GIT`; events `introduced`, `fixed`, `last_affected`                                                               |
| OSV data licences                                                                 | raw `LICENSE` per upstream database                        | GitHub Advisory DB **CC-BY-4.0**; Go vulndb **BSD-3-Clause**; RustSec **CC0-1.0**; per-ecosystem notices required                                                      |
| CycloneDX specification                                                           | GitHub releases                                            | `1.7.2`, published 2026-09-17                                                                                                                                          |
| SPDX specification                                                                | GitHub releases                                            | `3.0.1`, published 2024-12-17                                                                                                                                          |
| purl specification                                                                | repo metadata                                              | public repo, `NOASSERTION` licence metadata — **licence must be checked before vendoring**                                                                             |
| `sqlite-vec`                                                                      | GitHub + npm registry                                      | GitHub metadata Apache-2.0; npm manifest `MIT OR Apache-2.0`; 8,296 stars, not archived, npm `0.1.9`                                                                   |
| CISA KEV: primary vs mirror                                                       | `GET` both from the app container                          | primary `403` (edge filter), `cisagov/kev-data` mirror `200`, 1,915,270 B, catalog `2026.12.04` — the unreleased 2026-12-05 fix relies on this                         |

## The recommendation: v5 = "Exposure Lens"

**One sentence.** Kevelry stops only describing the vulnerability weather and
starts answering **"is this stack affected, by which record, and what is the
fixed version?"** — locally, anonymously, with the same evidence rules that
govern the rest of the console.

### Why this is a v5, not a v4.x

It changes the product's **unit of work**: from "a CVE" to "a component in a
stack", and from "what is happening" to "what applies to me". That requires four
new planes, each of which is a subsystem rather than a view:

1. **A second data plane.** OSV ecosystem dumps (8 dumps, ~300 MB compressed,
   measured above) with delta sync by `modified`, plus a one-time extraction of
   `cpeMatch` rules from the CVE records already held (49,428 records today).
2. **A matching engine.** Version-range evaluation per ecosystem (semver-like
   for npm/Go/crates, PEP 440 for PyPI, NuGet and RubyGems orderings, Maven's
   own scheme) and CPE 2.3 vendor/product/version matching — with an explicit
   "not comparable" outcome instead of a false clean.
3. **A new surface.** A stateless matcher route and a `/exposure` workbench that
   parses a lockfile or SBOM in the browser and sends only `purl@version` pairs.
4. **A new honesty budget.** Coverage is partial in two directions (OSV covers
   packages; CPE covers 11.8% of CVEs), so the UI must make "no published
   machine-readable applicability" a first-class answer.

### What a reader does with it

| Input                                 | Output                                                                                                                     |
| ------------------------------------- | -------------------------------------------------------------------------------------------------------------------------- |
| `package-lock.json`, `go.sum`, SBOM   | Affected components with advisory id, CVE alias, fixed version, and the exact matched range                                |
| `CycloneDX 1.7` or `SPDX 3.0.1` JSON  | The same, from the document's components (purl preferred)                                                                  |
| A product + version ("FortiOS 7.4.1") | CPE-derived matches where the CNA published applicability; otherwise the honest "no machine-readable applicability" state  |
| Any matched CVE                       | Existing KEV / EPSS / SSVC overlays and the record page, with the range that produced the match shown as evidence          |
| Export                                | A reproducible JSON/Markdown report pinned to source versions (CVE revision, OSV `modified`, KEV catalog, EPSS score date) |

### Design constraints this must respect

- **No account, no inventory on the server.** The SBOM is parsed in the browser;
  the request carries component identifiers, not the document. Nothing is stored.
- **No scan result that claims safety.** "No match" always names the corpus and
  the coverage limit that produced it (`0 of 2,431 advisories for this package
matched at 4.17.20; 118 components had no machine-readable applicability`).
- **No composite score.** Ordering stays a named list or an explicit filter;
  exposure results are grouped by evidence tier, not by an invented number.
- **Read-only API stays read-only.** The matcher is a `POST` outside `/api/v1`
  (the same boundary the assistant already uses), or a `GET` with a bounded
  component list — decide before implementation, not during.
- **Free feeds only.** OSV and the CVE records are free; licences and attribution
  are per ecosystem and must ship in `/api-docs` and the README.

### Size, honestly

| Work item                  | Estimate                                                                                                 |
| -------------------------- | -------------------------------------------------------------------------------------------------------- |
| OSV importers + delta sync | 1 module, 8 allow-listed ecosystems, 1–2 migrations, fixture suite; npm dump is the long pole (223 MB)   |
| CPE extraction + backfill  | 1 migration + one pass over `raw_json`; the 500-sample parse is fast, the full `LIKE` scan measured 63 s |
| Version comparators        | 4–5 comparators + property tests; the correctness risk lives here, not in the UI                         |
| Matcher + API              | 1 route, caps, rate budget, cache; stateless and bounded                                                 |
| `/exposure` workbench      | new page, SBOM/lockfile parsers in the browser, result table, export; the largest UI job since Explore   |
| Performance gate           | join ≥300k range rows against a 2,000-component SBOM under a stated budget on this host                  |
| Total                      | comparable to the v3 epic set, larger than any single v4 release — which is the point of calling it v5   |

### Security review of the feature itself (before it exists)

- **Untrusted documents.** Cap bytes, component count and string length; parse
  JSON only (no XML entity expansion, no archive extraction on the server).
- **Version strings** are attacker-controlled: comparators must be linear and
  total, with a hard timeout; a pathological version never hangs a request.
- **Amplification.** One component can match hundreds of advisories; cap results
  per component and per response, and report the remainder count.
- **No SSRF.** OSV and CVE fetches use fixed URLs only, like the KEV importer.
- **Licence compliance.** Per-ecosystem attribution is part of the definition of
  done, not a follow-up.
- **No false assurance.** A component with no comparable version, or a CVE with
  no machine-readable applicability, is reported as unknown — never as clean.

## Ranked alternatives

### 2. Hybrid semantic retrieval over the whole corpus

`sqlite-vec` 0.1.9 (verified) plus a local embedding model would let a reader ask
"memory corruption in image parsers" and get records that never say those words.
**Why not v5 now:** it is a retrieval-quality upgrade to an existing capability,
and it adds a model, an index and re-embedding on every import — a large cost for
a benefit that does not change what the product can answer.

### 3. Verifiable evidence bundles (signed checkpoints)

Checkpoints already exist and are immutable. An append-only hash chain plus an
Ed25519 signature (Node `crypto`, no dependency) and a public verification page
would let anyone prove what the console said yesterday. **Why not v5 now:** high
trust value, but narrow — it strengthens existing answers rather than adding a
capability. A good companion pillar inside v5, or a v4.2 if v5 slips.

### 4. MCP server for agents

Exposing the existing read tools to agent runtimes is distribution, not a new
capability, and the assistant's tool layer already proves the contracts. Worth
doing after v5, with the same budgets and citation rules.

### 5. CWE → CAPEC defensive playbooks

Tempting and on-brand, but CAPEC's current data access and reuse terms were
**not verified in this session**. Not proposed as a v5 dependency until that
check is done; do not cite it as researched.

## Explicit non-goals

- Accounts, server-side asset inventory, or stored SBOMs.
- A scanner that reports "clean" or a risk score.
- Exploit or PoC content; the safety stance is unchanged.
- Commercial feeds (Snyk, Shodan CVEDB, vendor scores) — reuse is not free.
- Replacing `osv-scanner`/Trivy for CI; this is a reader-facing console, not a
  build gate.

## Sequencing if approved

1. **Spike (timeboxed).** Import the Go dump (13 MB, measured) into a scratch
   table; match 20 known `Go` modules by purl; prove version comparators on real
   advisories before touching npm.
2. **CPE extraction** from existing `raw_json` into a queryable table; publish the
   measured coverage (11.8% today) on the methodology page.
3. **Matcher API** behind an off-by-default flag, with negative and adversarial
   tests (bad purl, huge SBOM, incomparable version, withdrawn advisory).
4. **Workbench UI** with browser-side parsing and a downloadable, source-pinned
   report.
5. **npm/PyPI importers** only after the Go spike's performance gate passes; the
   223 MB npm dump is the cost driver.

**Exit criteria for calling it v5:** a reader can paste a real `package-lock.json`
and a CycloneDX SBOM, get matched advisories with fixed versions and honest
unknowns, export a report that names every source pin, and the whole path holds
its latency budget on this host without storing the document.

## Open questions for the owner

1. May the matcher be a `POST` outside `/api/v1` (assistant precedent), or must
   the public contract stay `GET`-only end to end?
2. Is "product + version" (CPE) in scope for v5, or is the package/SBOM path
   enough for the first release?
3. Which ecosystems are mandatory at launch — npm + PyPI + Go, or all eight
   measured above?
4. Should the export be a signed bundle (alternative 3) from day one?

## Sources

All fetched 2026-12-05 from this host unless stated otherwise.

- CVE Record Format schema: https://raw.githubusercontent.com/CVEProject/cve-schema/main/schema/CVE_Record_Format.json
- OSSF OSV schema: https://raw.githubusercontent.com/ossf/osv-schema/main/validation/schema.json
- OSV data guide: https://google.github.io/osv.dev/data/
- OSV ecosystem dumps: `https://osv-vulnerabilities.storage.googleapis.com/<Ecosystem>/all.zip`
- OSV query API: https://api.osv.dev/v1/query
- CISA KEV mirror: https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json
- CISA KEV primary feed: https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json (403 from this network)
- CycloneDX releases: https://github.com/CycloneDX/specification/releases
- SPDX releases: https://github.com/spdx/spdx-spec/releases
- purl spec: https://github.com/package-url/purl-spec
- sqlite-vec: https://github.com/asg017/sqlite-vec · https://registry.npmjs.org/sqlite-vec
- Local measurements: `cve_records` on the deployed SQLite volume (`/data/cve.db`),
  2026-12-05; sample sizes and projections are stated inline.

## Appendix — audit findings that prompted this research (2026-12-05)

Full e2e pass: unit suite (1,274), Playwright (165), live header/route/rate-limit
probes, ingest ledger, backups, dependency audit, secret scan.

| #   | Finding                                                                                                                                                                                                                                                                   | Severity                                                      | Status                                                                                                                  |
| --- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------- |
| 1   | KEV catalog frozen since 2026-12-02: primary feed answered `403`, no `sync_runs` row, `/api/v1/health` showed `error: null`, catalog stuck at `2026.11.30` while `2026.12.04` was published. The assistant answered "0 KEV additions this month" from the stale snapshot. | High (data integrity + false answer)                          | **Fixed** (unreleased local build, 2026-12-05: official mirror fallback + recorded failure + named feed), verified live |
| 2   | Rate-limit identity spoofable on the tailnet binding: a new `Cf-Connecting-IP`/`X-Forwarded-For` value gave a fresh 600/min bucket (confirmed: `599` remaining per new value)                                                                                             | Medium (private network, but the Caddyfile claimed otherwise) | **Fixed** (unreleased local build, 2026-12-05: two listeners), verified live                                            |
| 3   | `/api/v1/health` reports `status: "ok"` while a source is stale; staleness is only visible inside `provenance.sources.*`                                                                                                                                                  | Low (monitor contract)                                        | Reported, not changed — a `degraded` value is a product/contract decision                                               |
| 4   | Rate-limited assistant responses carry a full provenance block with every source `null` (the limiter runs before the database read)                                                                                                                                       | Low (cosmetic)                                                | Reported, not changed                                                                                                   |
| 5   | dev-dependency advisories (vitest/tinypool/cross-spawn) — not in the production image; `npm audit --omit=dev` is clean                                                                                                                                                    | Low                                                           | Reported; the fix is a vitest major, so it belongs in a tooling task                                                    |
| 6   | Search rejects strings that look like SQL injection (`' OR 1=1--`) with `400 BAD_QUERY`, even though queries are parameterized                                                                                                                                            | Low (false positive)                                          | Reported; deliberate heuristic, not a vulnerability                                                                     |

Verified clean in the same pass: page CSP with per-request nonce and
`strict-dynamic`; API CSP `default-src 'none'`; `nosniff`, `DENY`, `no-referrer`,
HSTS, `Permissions-Policy`; no `X-Powered-By`; no `.env`/source/database
exposure; CVE-id traversal rejected; 40-param and 5 KB URL bounds; v1 POST/PUT/
DELETE `405`; CORS not granted to an unknown origin; ETag/`304`; generic error
bodies with request ids; assistant body cap, unknown-key rejection, magic-byte
image checks, weaponisation refusal with zero provider calls, 10/min burst limit
with `Retry-After`; SSRF allow-list and redirect re-check on the web tool;
backups 4/4 (freshness, integrity, no raw dump, retention); no secret-shaped
strings in tracked files; `npm audit --omit=dev` clean.
