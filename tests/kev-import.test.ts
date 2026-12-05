// New-test justification (plan todo 9): the KEV snapshot importer is the
// first feed that flips a current-membership flag with separate history, so
// tests must prove what the contract stubs cannot: validation rejects a
// tampered/partial catalog before any write, membership replacement is
// atomic, removals keep history rows, and unmatched IDs never manufacture
// CVE records. Fixtures use synthetic CVE-2099 IDs; the live URL appears
// only in the skipped-by-default smoke test below.

import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";

import { type CveDatabase, openDatabase } from "../src/lib/db";
import {
  KEV_FEED_FALLBACK_URL,
  KEV_FEED_URL,
  KevImportError,
  fetchKevCatalogWithFallback,
  importKevCatalog,
  importKevFromUrl,
} from "../src/lib/kev-import";

const tempDirs: string[] = [];
const openDbs: CveDatabase[] = [];

function makeDb(): CveDatabase {
  const dir = mkdtempSync(path.join(tmpdir(), "cve-kev-test-"));
  tempDirs.push(dir);
  const db = openDatabase({ dataDir: dir });
  openDbs.push(db);
  return db;
}

afterEach(() => {
  while (openDbs.length > 0) {
    (openDbs.pop() as CveDatabase).close();
  }
  while (tempDirs.length > 0) {
    rmSync(tempDirs.pop() as string, { recursive: true, force: true });
  }
});

const STAMP_A = "2026-10-20T19:30:00.000Z";
const STAMP_B = "2026-10-21T19:30:00.000Z";
const NOW_A = "2026-10-20T20:00:00.000Z";
const NOW_B = "2026-10-21T20:00:00.000Z";

function kevEntry(cveId: string, dateAdded = "2026-10-18") {
  return { cveID: cveId, dateAdded, vendorProject: "Vendor", product: "Product" };
}

function catalog(catalogVersion: string, dateReleased: string, entries: unknown[]) {
  return {
    catalogVersion,
    dateReleased,
    count: entries.length,
    vulnerabilities: entries,
  };
}

function seedCve(db: CveDatabase, cveId: string): void {
  db.runBoundedWrite(() => {
    db.handle
      .prepare(
        "INSERT INTO cve_records (cve_id, data_version, state, description, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)",
      )
      .run(cveId, "5.1", "PUBLISHED", "Seed record", NOW_A, NOW_A);
  });
}

function membership(db: CveDatabase): string[] {
  const rows = db.handle
    .prepare("SELECT cve_id FROM kev_entries ORDER BY cve_id ASC")
    .all() as Array<{ cve_id: string }>;
  return rows.map((row) => row.cve_id);
}

function history(db: CveDatabase) {
  return db.handle
    .prepare(
      "SELECT cve_id, date_added, catalog_date, removed_in_catalog FROM kev_history ORDER BY cve_id ASC, id ASC",
    )
    .all() as Array<{
    cve_id: string;
    date_added: string;
    catalog_date: string;
    removed_in_catalog: string | null;
  }>;
}

describe("KEV snapshot importer (todo 9)", () => {
  it("scans the CVE corpus once per import, not once per catalog entry", () => {
    const db = makeDb();
    try {
      // 400 entries with no matching CVE records: the pathological case for a
      // predicate that re-reads the corpus per entry.
      const entries = Array.from({ length: 400 }, (_, index) => ({
        cveID: `CVE-2099-${String(index + 1).padStart(4, "0")}`,
        dateAdded: "2026-10-01",
        vendorProject: "Acme",
        product: "Widget",
        vulnerabilityName: `Issue ${index}`,
      }));
      const raw = {
        title: "Known Exploited Vulnerabilities Catalog",
        catalogVersion: "2026.10.01",
        dateReleased: "2026-10-01T00:00:00.000Z",
        count: entries.length,
        vulnerabilities: entries,
      };

      let corpusScans = 0;
      const prepare = db.handle.prepare.bind(db.handle);
      db.handle.prepare = ((sql: string) => {
        if (/FROM\s+cve_records/i.test(sql)) corpusScans += 1;
        return prepare(sql);
      }) as typeof db.handle.prepare;

      const result = importKevCatalog(db, raw, { now: "2026-10-01T00:00:00.000Z" });
      expect(result.total).toBe(400);
      expect(result.unmatched).toHaveLength(400);
      expect(corpusScans).toBe(1);
    } finally {
      db.close();
    }
  });

  it("publishes a first catalog and diffs a second one with history preserved", () => {
    const db = makeDb();
    seedCve(db, "CVE-2099-0001");
    seedCve(db, "CVE-2099-0002");

    const first = importKevCatalog(
      db,
      catalog("2026.10.20", STAMP_A, [kevEntry("CVE-2099-0001"), kevEntry("CVE-2099-0002")]),
      { now: NOW_A },
    );
    expect(first.ok).toBe(true);
    expect(first.total).toBe(2);
    expect(first.added).toEqual(["CVE-2099-0001", "CVE-2099-0002"]);
    expect(membership(db)).toEqual(["CVE-2099-0001", "CVE-2099-0002"]);

    const second = importKevCatalog(
      db,
      catalog("2026.10.21", STAMP_B, [kevEntry("CVE-2099-0002"), kevEntry("CVE-2099-0003")]),
      { now: NOW_B },
    );
    expect(second.added).toEqual(["CVE-2099-0003"]);
    expect(second.removed).toEqual(["CVE-2099-0001"]);
    // Removal flips current membership but keeps the history row.
    expect(membership(db)).toEqual(["CVE-2099-0002", "CVE-2099-0003"]);
    const removedRow = history(db).find((row) => row.cve_id === "CVE-2099-0001");
    expect(removedRow).toMatchObject({
      cve_id: "CVE-2099-0001",
      catalog_date: STAMP_A,
      removed_in_catalog: "2026.10.21",
    });
    // dateAdded stays catalog-entry metadata; no first-exploit inference column exists.
    const columns = db.handle.prepare("PRAGMA table_info(kev_entries)").all() as Array<{
      name: string;
    }>;
    expect(columns.map((c) => c.name).sort()).toEqual(
      [
        "catalog_date",
        "cve_id",
        "date_added",
        "due_date",
        "product",
        "ransomware_known",
        "recorded_at",
        "required_action",
        "vendor_project",
        "vulnerability_name",
      ].sort(),
    );
  });

  it("stores enrichment evidence and degrades malformed fields to null", () => {
    const db = makeDb();
    seedCve(db, "CVE-2099-0001");
    seedCve(db, "CVE-2099-0002");
    const result = importKevCatalog(
      db,
      catalog("2026.10.20", STAMP_A, [
        {
          ...kevEntry("CVE-2099-0001"),
          dueDate: "2026-11-10",
          requiredAction: "Apply mitigations per vendor instructions.",
          vulnerabilityName: "Edge gateway overflow",
          knownRansomwareCampaignUse: "Known",
          cwes: ["CWE-78", "CWE-78", "bogus", 42],
        },
        {
          ...kevEntry("CVE-2099-0002"),
          dueDate: "tomorrow-ish",
          knownRansomwareCampaignUse: "Unknown",
        },
      ]),
      { now: NOW_A },
    );
    expect(result.ok).toBe(true);
    const rows = db.handle
      .prepare(
        "SELECT cve_id, due_date, required_action, vulnerability_name, ransomware_known FROM kev_entries ORDER BY cve_id ASC",
      )
      .all() as Array<{
      cve_id: string;
      due_date: string | null;
      required_action: string | null;
      vulnerability_name: string | null;
      ransomware_known: number | null;
    }>;
    expect(rows).toEqual([
      {
        cve_id: "CVE-2099-0001",
        due_date: "2026-11-10",
        required_action: "Apply mitigations per vendor instructions.",
        vulnerability_name: "Edge gateway overflow",
        ransomware_known: 1,
      },
      {
        cve_id: "CVE-2099-0002",
        due_date: null,
        required_action: null,
        vulnerability_name: null,
        ransomware_known: 0,
      },
    ]);
    const cwes = db.handle
      .prepare("SELECT cve_id, cwe_id FROM kev_cwes ORDER BY cve_id ASC, cwe_id ASC")
      .all() as Array<{ cve_id: string; cwe_id: string }>;
    expect(cwes).toEqual([{ cve_id: "CVE-2099-0001", cwe_id: "CWE-78" }]);
  });

  it("aborts on a tampered declared count with last-known-good intact", () => {
    const db = makeDb();
    const good = catalog("2026.10.20", STAMP_A, [kevEntry("CVE-2099-0001")]);
    expect(importKevCatalog(db, good, { now: NOW_A }).ok).toBe(true);

    const tampered = {
      catalogVersion: "2026.10.21",
      dateReleased: STAMP_B,
      count: 3,
      vulnerabilities: [kevEntry("CVE-2099-0001"), kevEntry("CVE-2099-0002")],
    };
    expect(() => importKevCatalog(db, tampered, { now: NOW_B })).toThrowError(KevImportError);
    expect(membership(db)).toEqual(["CVE-2099-0001"]);
    expect(history(db)).toHaveLength(1);
    const runs = db.handle
      .prepare("SELECT status, revision FROM sync_runs WHERE source = ? ORDER BY id ASC")
      .all("kev") as Array<{ status: string; revision: string | null }>;
    expect(runs).toEqual([
      { status: "succeeded", revision: "2026.10.20" },
      { status: "failed", revision: null },
    ]);
  });

  it("rejects duplicate IDs, invalid IDs, and malformed dates without partial writes", () => {
    const db = makeDb();
    expect(
      importKevCatalog(db, catalog("2026.10.20", STAMP_A, [kevEntry("CVE-2099-0001")]), {
        now: NOW_A,
      }).ok,
    ).toBe(true);

    const badCatalogs = [
      catalog("2026.10.21", STAMP_B, [kevEntry("CVE-2099-0001"), kevEntry("CVE-2099-0001")]),
      catalog("2026.10.21", STAMP_B, [kevEntry("NOTACVE")]),
      catalog("2026.10.21", STAMP_B, [kevEntry("CVE-2099-0002", "October 21st, 2026")]),
      { catalogVersion: "", dateReleased: STAMP_B, count: 0, vulnerabilities: [] },
      { catalogVersion: "2026.10.21", dateReleased: "not-a-date", count: 0, vulnerabilities: [] },
      { catalogVersion: "2026.10.21", dateReleased: STAMP_B, count: 0 },
    ];
    for (const bad of badCatalogs) {
      expect(() => importKevCatalog(db, bad, { now: NOW_B })).toThrowError(KevImportError);
    }
    // Stale-state guarantee: every failure preserved the accepted snapshot.
    expect(membership(db)).toEqual(["CVE-2099-0001"]);
    expect(history(db)).toHaveLength(1);
  });

  it("reports unmatched IDs without manufacturing CVE records", () => {
    const db = makeDb();
    seedCve(db, "CVE-2099-0001");
    const outcome = importKevCatalog(
      db,
      catalog("2026.10.20", STAMP_A, [kevEntry("CVE-2099-0001"), kevEntry("CVE-2099-0777")]),
      { now: NOW_A },
    );
    expect(outcome.unmatched).toEqual(["CVE-2099-0777"]);
    const cveRows = db.handle.prepare("SELECT COUNT(*) AS n FROM cve_records").get() as {
      n: number;
    };
    expect(cveRows.n).toBe(1);
  });

  it("reimporting the identical catalog is a no-op diff", () => {
    const db = makeDb();
    const fixture = catalog("2026.10.20", STAMP_A, [kevEntry("CVE-2099-0001")]);
    const first = importKevCatalog(db, fixture, { now: NOW_A });
    const second = importKevCatalog(db, fixture, { now: NOW_B });
    expect(first.added).toEqual(["CVE-2099-0001"]);
    expect(second.added).toEqual([]);
    expect(second.removed).toEqual([]);
    expect(membership(db)).toEqual(["CVE-2099-0001"]);
    expect(history(db)).toHaveLength(1);
  });

  it("accepts full-timestamp dateAdded values alongside calendar dates", () => {
    const db = makeDb();
    const outcome = importKevCatalog(
      db,
      catalog("2026.10.20", STAMP_A, [
        kevEntry("CVE-2099-0001", "2026-10-18T00:00:00.000Z"),
        kevEntry("CVE-2099-0002", "2026-10-19"),
      ]),
      { now: NOW_A },
    );
    expect(outcome.ok).toBe(true);
    expect(membership(db)).toEqual(["CVE-2099-0001", "CVE-2099-0002"]);
  });

  it.skip("live smoke: fetches and validates the real KEV catalog (needs network)", async () => {
    expect(KEV_FEED_URL).toMatch(/^https:\/\/www\.cisa\.gov\//);
    const { raw, feed } = await fetchKevCatalogWithFallback();
    expect(feed).toMatch(/^(primary|mirror)$/);
    const db = makeDb();
    const outcome = importKevCatalog(db, raw, { now: new Date().toISOString() });
    expect(outcome.ok).toBe(true);
    expect(outcome.total).toBeGreaterThan(0);
  });
});

// The live failure this suite pins (2026-12-05): CISA's feed answered `403` to
// this host, the import threw before the validator, and no `sync_runs` row was
// written — so health reported the last success as the last check with
// `error: null` while the catalog aged for days. These tests use fake fetchers
// and synthetic records; the network is never touched.
describe("KEV feed fallback and failed-attempt evidence", () => {
  function jsonResponse(body: unknown, status = 200): Response {
    return new Response(JSON.stringify(body), {
      status,
      headers: { "content-type": "application/json" },
    });
  }

  function runs(
    db: CveDatabase,
  ): Array<{ status: string; revision: string | null; error: string | null }> {
    return db.handle
      .prepare("SELECT status, revision, error FROM sync_runs WHERE source = 'kev' ORDER BY id ASC")
      .all() as Array<{ status: string; revision: string | null; error: string | null }>;
  }

  const LIVE = catalog("2026.12.04", STAMP_B, [kevEntry("CVE-2099-0100")]);

  it("uses CISA's GitHub mirror when the primary feed refuses the request", async () => {
    const db = makeDb();
    const calls: string[] = [];
    const feeds: string[] = [];
    const fetcher = (async (input: string | URL | Request) => {
      const url = typeof input === "string" ? input : input.toString();
      calls.push(url);
      if (url === KEV_FEED_URL) return new Response("Access Denied", { status: 403 });
      if (url === KEV_FEED_FALLBACK_URL) return jsonResponse(LIVE);
      throw new Error(`unexpected url ${url}`);
    }) as typeof fetch;

    const outcome = await importKevFromUrl(db, {
      fetcher,
      now: NOW_B,
      onFeed: (feed) => feeds.push(feed),
    });
    expect(outcome.catalogVersion).toBe("2026.12.04");
    // The mirror answered, and the caller can say so: fresh data is not proof
    // that the primary feed is healthy.
    expect(outcome.feed).toBe("mirror");
    expect(feeds).toEqual(["mirror"]);
    expect(calls).toEqual([KEV_FEED_URL, KEV_FEED_FALLBACK_URL]);
    expect(membership(db)).toEqual(["CVE-2099-0100"]);
    expect(runs(db)).toMatchObject([{ status: "succeeded", revision: "2026.12.04" }]);
  });

  it("does not touch the mirror when the primary feed answers", async () => {
    const calls: string[] = [];
    const fetcher = (async (input: string | URL | Request) => {
      calls.push(typeof input === "string" ? input : input.toString());
      return jsonResponse(LIVE);
    }) as typeof fetch;

    const fetched = await fetchKevCatalogWithFallback(fetcher);
    expect(fetched.feed).toBe("primary");
    expect(fetched.raw).toMatchObject({ catalogVersion: "2026.12.04" });
    expect(calls).toEqual([KEV_FEED_URL]);
  });

  it("records a failed sync run when both feeds fail, naming both attempts", async () => {
    const db = makeDb();
    const fetcher = (async () => new Response("nope", { status: 503 })) as typeof fetch;

    await expect(importKevFromUrl(db, { fetcher, now: NOW_B })).rejects.toBeInstanceOf(
      KevImportError,
    );
    const [run] = runs(db);
    if (run === undefined) throw new Error("expected one failed sync run");
    expect(run.status).toBe("failed");
    expect(run.revision).toBeNull();
    expect(run.error).toContain(KEV_FEED_URL);
    expect(run.error).toContain(KEV_FEED_FALLBACK_URL);
    expect(membership(db)).toEqual([]);
  });

  it("keeps both feed URLs pinned to official https hosts", () => {
    expect(KEV_FEED_URL).toMatch(/^https:\/\/www\.cisa\.gov\//);
    expect(KEV_FEED_FALLBACK_URL).toMatch(/^https:\/\/raw\.githubusercontent\.com\/cisagov\//);
  });
});
