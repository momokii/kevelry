import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";

import type { CveImportOutcome } from "../src/lib/cve-import";
import type { CveDatabase } from "../src/lib/db";
import { openDatabase } from "../src/lib/db";
import type { EpssImportResult } from "../src/lib/epss-import";
import type { KevImportResult } from "../src/lib/kev-import";
import { IngestionScheduler } from "../src/lib/schedule";
import {
  acquireLeaseWithRetry,
  createSourceJobs,
  resolveBackupDir,
  resolveRestoreDir,
  resolveRunRestoreOnce,
  resolveCvePin,
  resolveCweRefreshEnabled,
  resolveIngestOnStart,
  resolveRunBackupOnce,
  resolveRunVerifyOnce,
  resolveVerifyDir,
  resolveWarmAggregatesOnce,
  runWorker,
  type SourceJobDeps,
  type WorkerLog,
} from "../src/worker";

const tempDirs: string[] = [];
const openHandles: CveDatabase[] = [];
const schedulers: IngestionScheduler[] = [];

function makeDb(): CveDatabase {
  const dir = mkdtempSync(path.join(tmpdir(), "worker-"));
  tempDirs.push(dir);
  const db = openDatabase({ dataDir: dir });
  openHandles.push(db);
  return db;
}

function track(scheduler: IngestionScheduler): IngestionScheduler {
  schedulers.push(scheduler);
  return scheduler;
}

afterEach(async () => {
  while (schedulers.length > 0) {
    const scheduler = schedulers.pop() as IngestionScheduler;
    try {
      await scheduler.shutdown();
    } catch {
      // Best-effort shutdown before directory removal.
    }
  }
  while (openHandles.length > 0) {
    const handle = openHandles.pop() as CveDatabase;
    try {
      handle.close();
    } catch {
      // Best-effort close before directory removal.
    }
  }
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop() as string;
    rmSync(dir, { recursive: true, force: true });
  }
});

const CVE_OUTCOME: CveImportOutcome = {
  ok: true,
  revision: "abc123def456",
  reconciledFull: true,
  alreadyCurrent: false,
  transitions: { added: [], changed: [], deleted: [], rejected: [] },
  quarantined: [],
  contentHash: "deadbeef",
};

const KEV_RESULT: KevImportResult = {
  ok: true,
  catalogVersion: "2026.10.25",
  catalogDate: "2026-10-25T00:00:00.000Z",
  total: 2,
  added: [],
  removed: [],
  unmatched: [],
};

const EPSS_RESULT: EpssImportResult = {
  scoreDate: "2026-10-24",
  modelVersion: "v2025.03.14",
  rowCount: 10,
  unmatched: [],
  contentHash: "cafef00d",
  prunedRows: 0,
  oldestKept: "2026-10-24",
  alreadyCurrent: false,
};

function okDeps(): SourceJobDeps & { calls: Record<"cve" | "kev" | "epss", number> } {
  const calls = { cve: 0, kev: 0, epss: 0, ssvc: 0 };
  return {
    calls,
    cveImport: () => {
      calls.cve += 1;
      return CVE_OUTCOME;
    },
    kevImport: async () => {
      calls.kev += 1;
      return KEV_RESULT;
    },
    epssImport: async () => {
      calls.epss += 1;
      return EPSS_RESULT;
    },
    // Injected so no test ever syncs the real 380 MB vulnrichment checkout.
    ssvcImport: async () => {
      calls.ssvc += 1;
      return { revision: "rev-ssvc", parsed: 1 };
    },
  };
}

const sleep = (ms: number): Promise<void> => new Promise((resolve) => setTimeout(resolve, ms));

describe("createSourceJobs", () => {
  it("resolves the CVE pin with configurable clone timeout and depth", () => {
    expect(resolveCvePin({})).toMatchObject({ cloneTimeoutMs: 3_600_000, cloneDepth: 1 });
    expect(resolveCvePin({ CVE_GIT_TIMEOUT_MS: "60000", CVE_CLONE_DEPTH: "0" })).toMatchObject({
      cloneTimeoutMs: 60_000,
      cloneDepth: 0,
    });
  });
  it("reports the EPSS outcome so unchanged and pruned cycles are observable", async () => {
    const db = makeDb();
    type EpssReport = {
      scoreDate: string;
      alreadyCurrent: boolean;
      prunedRows: number;
      oldestKept: string | null;
      keepDays: number;
    };
    const reports: EpssReport[] = [];
    const jobs = createSourceJobs(db, {
      ...okDeps(),
      epssRetentionDays: 90,
      onEpssReport: (report: EpssReport) => reports.push(report),
      epssImport: async () => ({
        ...EPSS_RESULT,
        prunedRows: 1234,
        oldestKept: "2026-08-09",
      }),
    });
    await jobs.epss({ signal: new AbortController().signal, now: new Date() });
    expect(reports).toEqual([
      {
        scoreDate: EPSS_RESULT.scoreDate,
        alreadyCurrent: false,
        prunedRows: 1234,
        oldestKept: "2026-08-09",
        keepDays: 90,
      },
    ]);

    // An identical file reports alreadyCurrent and rewrites nothing.
    const unchanged = createSourceJobs(db, {
      ...okDeps(),
      onEpssReport: (report: EpssReport) => reports.push(report),
      epssImport: async () => ({ ...EPSS_RESULT, alreadyCurrent: true }),
    });
    await unchanged.epss({ signal: new AbortController().signal, now: new Date() });
    expect(reports[1]).toMatchObject({ alreadyCurrent: true, prunedRows: 0 });
  });

  it("maps each importer result to its SourceRefreshOutcome version pin", async () => {
    const db = makeDb();
    const jobs = createSourceJobs(db, okDeps());
    const now = new Date();
    await expect(jobs.cve({ signal: new AbortController().signal, now })).resolves.toEqual({
      ok: true,
      version: CVE_OUTCOME.revision,
    });
    await expect(jobs.kev({ signal: new AbortController().signal, now })).resolves.toEqual({
      ok: true,
      version: KEV_RESULT.catalogVersion,
    });
    await expect(jobs.epss({ signal: new AbortController().signal, now })).resolves.toEqual({
      ok: true,
      version: EPSS_RESULT.scoreDate,
    });
  });

  it("names the feed that served the KEV catalog, so a mirrored day is visible", async () => {
    const db = makeDb();
    const feeds: string[] = [];
    const jobs = createSourceJobs(db, {
      cveImport: async () => CVE_OUTCOME,
      kevImport: async () => ({ ...KEV_RESULT, feed: "mirror" }),
      epssImport: async () => EPSS_RESULT,
      onKevFeed: (feed) => feeds.push(feed),
    });
    await jobs.kev({ signal: new AbortController().signal, now: new Date() });
    expect(feeds).toEqual(["mirror"]);
  });

  it("reports no feed when an injected import does not know one", async () => {
    const db = makeDb();
    const feeds: string[] = [];
    const jobs = createSourceJobs(db, {
      cveImport: async () => CVE_OUTCOME,
      kevImport: async () => KEV_RESULT,
      epssImport: async () => EPSS_RESULT,
      onKevFeed: (feed) => feeds.push(feed),
    });
    await jobs.kev({ signal: new AbortController().signal, now: new Date() });
    expect(feeds).toEqual([]);
  });

  it("maps a failed CVE import (ok:false) to a failed outcome, never a false success", async () => {
    const db = makeDb();
    const failedOutcome: CveImportOutcome = {
      ...CVE_OUTCOME,
      ok: false,
      quarantined: [{ source: "cve", reason: "boom", identifier: "cves/x.json" }],
    };
    const jobs = createSourceJobs(db, {
      cveImport: () => failedOutcome,
      kevImport: async () => KEV_RESULT,
      epssImport: async () => EPSS_RESULT,
    });
    const ctx = { signal: new AbortController().signal, now: new Date() };
    await expect(jobs.cve(ctx)).resolves.toMatchObject({ ok: false, version: null });
    const outcome = await jobs.cve(ctx);
    expect(outcome.error).toContain("quarantined 1 record(s)");
  });

  it("converts importer throws into failed outcomes instead of throwing", async () => {
    const db = makeDb();
    const jobs = createSourceJobs(db, {
      cveImport: () => {
        throw new Error("clone exploded");
      },
      kevImport: async () => {
        throw new Error("kev down");
      },
      epssImport: async () => {
        throw new Error("epss down");
      },
    });
    const now = new Date();
    const ctx = { signal: new AbortController().signal, now };
    await expect(jobs.cve(ctx)).resolves.toMatchObject({ ok: false, version: null });
    await expect(jobs.kev(ctx)).resolves.toMatchObject({ ok: false, version: null });
    await expect(jobs.epss(ctx)).resolves.toMatchObject({ ok: false, version: null });
    const cveOutcome = await jobs.cve(ctx);
    expect(cveOutcome.error).toContain("clone exploded");
  });

  it("a failing source does not prevent the other sources from advancing", async () => {
    const db = makeDb();
    const deps = okDeps();
    deps.cveImport = () => {
      deps.calls.cve += 1;
      throw new Error("cve clone failed");
    };
    const jobs = createSourceJobs(db, deps);
    const scheduler = track(
      new IngestionScheduler({ db, jobs, manual: true, holderId: "worker-test" }),
    );
    expect(scheduler.start()).toBe(true);
    await scheduler.runCycle();
    const health = scheduler.getStatus();
    expect(health.sources.cve.lastError).toContain("cve clone failed");
    expect(health.sources.cve.acceptedVersion).toBeNull();
    expect(health.sources.kev.acceptedVersion).toBe(KEV_RESULT.catalogVersion);
    expect(health.sources.epss.acceptedVersion).toBe(EPSS_RESULT.scoreDate);
  });
});

describe("runWorker", () => {
  it("runs exactly one initial cycle and logs per-source results", async () => {
    const dir = mkdtempSync(path.join(tmpdir(), "worker-init-"));
    tempDirs.push(dir);
    const deps = okDeps();
    const logs: WorkerLog[] = [];
    const { db, scheduler, scheduleEnabled } = await runWorker({
      dataDir: dir,
      scheduleEnabled: false,
      deps,
      installHandlers: false,
      log: (entry) => {
        logs.push(entry);
      },
    });
    openHandles.push(db);
    track(scheduler);
    expect(scheduleEnabled).toBe(false);
    expect(deps.calls).toMatchObject({ cve: 1, kev: 1, epss: 1, ssvc: 1 });

    const cycles = logs.filter((entry) => entry.event === "ingest-cycle");
    // Four sources: cve, kev, epss, ssvc enrichment.
    expect(cycles).toHaveLength(4);
    expect(new Set(cycles.map((entry) => entry.source))).toEqual(
      new Set(["cve", "kev", "epss", "ssvc"]),
    );
    for (const entry of cycles) {
      expect(entry.ok).toBe(true);
    }
    expect(logs.some((entry) => entry.event === "worker-idle")).toBe(true);
  });

  it("logs a fallback line when the KEV catalog came from the mirror", async () => {
    const dir = mkdtempSync(path.join(tmpdir(), "worker-kev-feed-"));
    tempDirs.push(dir);
    const logs: WorkerLog[] = [];
    const { db, scheduler } = await runWorker({
      dataDir: dir,
      scheduleEnabled: false,
      deps: {
        ...okDeps(),
        kevImport: async () => ({ ...KEV_RESULT, feed: "mirror" }),
      },
      installHandlers: false,
      log: (entry) => logs.push(entry),
    });
    openHandles.push(db);
    track(scheduler);
    // Fresh data is not the same fact as a healthy primary feed: the operator
    // must be able to see that the mirror answered.
    expect(logs.find((entry) => entry.event === "kev-feed-fallback")).toMatchObject({
      event: "kev-feed-fallback",
      source: "kev",
      feed: "mirror",
    });
  });

  it("writes one daily checkpoint after an accepted cycle and none on a repeat cycle", async () => {
    const dir = mkdtempSync(path.join(tmpdir(), "worker-checkpoint-"));
    tempDirs.push(dir);
    const logs: WorkerLog[] = [];
    const today = new Date().toISOString().slice(0, 10);
    const recordRun = (handle: CveDatabase, source: string, revision: string): void => {
      handle.runBoundedWrite(() => {
        handle.handle
          .prepare(
            "INSERT INTO sync_runs (source, started_at, finished_at, status, revision, content_hash, error) VALUES (?, ?, ?, ?, ?, ?, ?)",
          )
          .run(
            source,
            new Date().toISOString(),
            new Date().toISOString(),
            "succeeded",
            revision,
            null,
            null,
          );
      });
    };

    const { db, scheduler } = await runWorker({
      dataDir: dir,
      scheduleEnabled: false,
      deps: {
        cveImport: (handle) => {
          recordRun(handle, "cve", "rev-worker-aaa");
          return CVE_OUTCOME;
        },
        kevImport: async (handle) => {
          recordRun(handle, "kev", "2026.11.14");
          return KEV_RESULT;
        },
        epssImport: async (handle) => {
          recordRun(handle, "epss", `${today}@v2025.03.14`);
          return EPSS_RESULT;
        },
        ssvcImport: async () => ({ revision: "rev-ssvc", parsed: 1 }),
      },
      installHandlers: false,
      log: (entry) => logs.push(entry),
    });
    openHandles.push(db);
    track(scheduler);

    const dates = (
      db.handle.prepare("SELECT checkpoint_date FROM checkpoints").all() as Array<{
        checkpoint_date: string;
      }>
    ).map((row) => row.checkpoint_date);
    expect(dates).toEqual([today]);
    expect(logs.filter((entry) => entry.event === "checkpoint-written")).toHaveLength(1);
    expect(logs.some((entry) => entry.event === "checkpoint-write-failed")).toBe(false);

    // A second cycle on the same UTC date must not add or overwrite a day.
    await scheduler.runCycle();
    const after = db.handle.prepare("SELECT COUNT(*) AS n FROM checkpoints").get() as { n: number };
    expect(after.n).toBe(1);
    expect(logs.filter((entry) => entry.event === "checkpoint-written")).toHaveLength(1);
  });

  it("sweeps abandoned running rows at boot, before the first cycle", async () => {
    const dir = mkdtempSync(path.join(tmpdir(), "worker-sweep-"));
    tempDirs.push(dir);
    // Seed the ledger the way a killed process leaves it: a run that never closed.
    const startedAt = new Date(Date.now() - 3 * 60 * 60 * 1000).toISOString();
    const seed = openDatabase({ dataDir: dir });
    seed.handle
      .prepare(
        "INSERT INTO sync_runs (source, started_at, finished_at, status, revision, content_hash, error) " +
          "VALUES (?, ?, ?, ?, ?, ?, ?)",
      )
      .run("epss", startedAt, null, "running", null, null, null);
    seed.close();

    const logs: WorkerLog[] = [];
    const { db, scheduler } = await runWorker({
      dataDir: dir,
      scheduleEnabled: false,
      deps: okDeps(),
      installHandlers: false,
      log: (entry) => logs.push(entry),
    });
    openHandles.push(db);
    track(scheduler);

    const row = db.handle
      .prepare("SELECT status, started_at, finished_at FROM sync_runs WHERE source = 'epss'")
      .get() as { status: string; started_at: string; finished_at: string | null };
    expect(row.status).toBe("interrupted");
    expect(row.started_at).toBe(startedAt);
    expect(row.finished_at).toBeNull();
    expect(logs.find((entry) => entry.event === "sync-runs-swept")).toMatchObject({
      interrupted: 1,
      olderThanHours: 2,
    });
  });

  it("logs one ingest-gate line per cycle with what ran and why the rest were skipped", async () => {
    const dir = mkdtempSync(path.join(tmpdir(), "worker-gate-"));
    tempDirs.push(dir);
    const logs: WorkerLog[] = [];
    const { db, scheduler } = await runWorker({
      dataDir: dir,
      scheduleEnabled: false,
      deps: okDeps(),
      installHandlers: false,
      log: (entry) => logs.push(entry),
    });
    openHandles.push(db);
    track(scheduler);

    const first = logs.filter((entry) => entry.event === "ingest-gate");
    expect(first).toHaveLength(1);
    expect(first[0]).toMatchObject({ ran: ["cve", "kev", "epss", "ssvc"], due: { cve: "first" } });

    // Same clock, one minute later: every source just accepted a version, so a
    // second cycle runs nothing and says why.
    await scheduler.runCycle();
    const gates = logs.filter((entry) => entry.event === "ingest-gate");
    expect(gates).toHaveLength(2);
    expect(gates[1]).toMatchObject({
      ran: [],
      skipped: {
        cve: { reason: "interval" },
        kev: { reason: "interval" },
        epss: { reason: "interval" },
        ssvc: { reason: "interval" },
      },
    });
  });

  it("emits source-start for each source before its job runs", async () => {
    const dir = mkdtempSync(path.join(tmpdir(), "worker-start-"));
    tempDirs.push(dir);
    const events: string[] = [];
    const logs: WorkerLog[] = [];
    const { db, scheduler } = await runWorker({
      dataDir: dir,
      scheduleEnabled: false,
      deps: {
        cveImport: () => {
          events.push("job:cve");
          return CVE_OUTCOME;
        },
        kevImport: async () => {
          events.push("job:kev");
          return KEV_RESULT;
        },
        epssImport: async () => {
          events.push("job:epss");
          return EPSS_RESULT;
        },
        ssvcImport: async () => {
          events.push("job:ssvc");
          return { revision: "rev-ssvc", parsed: 1 };
        },
      },
      installHandlers: false,
      log: (entry) => {
        logs.push(entry);
        if (entry.event === "source-start") {
          events.push(`start:${String(entry.source)}`);
        }
      },
    });
    openHandles.push(db);
    track(scheduler);

    const starts = logs.filter((entry) => entry.event === "source-start");
    expect(starts).toHaveLength(4);
    expect(new Set(starts.map((entry) => entry.source))).toEqual(
      new Set(["cve", "kev", "epss", "ssvc"]),
    );
    expect(events).toEqual([
      "start:cve",
      "job:cve",
      "start:kev",
      "job:kev",
      "start:epss",
      "job:epss",
      "start:ssvc",
      "job:ssvc",
    ]);
  });

  it("keeps cycling on intervals only when scheduling is enabled", async () => {
    const enabledDir = mkdtempSync(path.join(tmpdir(), "worker-on-"));
    const disabledDir = mkdtempSync(path.join(tmpdir(), "worker-off-"));
    tempDirs.push(enabledDir, disabledDir);
    const enabledDeps = okDeps();
    const disabledDeps = okDeps();
    const intervalsMs = { cve: 50, kev: 50, epss: 50, ssvc: 50 };

    const enabled = await runWorker({
      dataDir: enabledDir,
      scheduleEnabled: true,
      deps: enabledDeps,
      schedulerOptions: { intervalsMs, holderId: "worker-test-on" },
      installHandlers: false,
      log: () => {},
    });
    openHandles.push(enabled.db);
    track(enabled.scheduler);

    const disabled = await runWorker({
      dataDir: disabledDir,
      scheduleEnabled: false,
      deps: disabledDeps,
      schedulerOptions: { intervalsMs, holderId: "worker-test-off" },
      installHandlers: false,
      log: () => {},
    });
    openHandles.push(disabled.db);
    track(disabled.scheduler);

    expect(enabledDeps.calls).toMatchObject({ cve: 1, kev: 1, epss: 1 });
    expect(disabledDeps.calls).toMatchObject({ cve: 1, kev: 1, epss: 1 });

    await sleep(350);

    expect(enabledDeps.calls.cve).toBeGreaterThan(1);
    expect(enabledDeps.calls.kev).toBeGreaterThan(1);
    expect(enabledDeps.calls.epss).toBeGreaterThan(1);
    expect(disabledDeps.calls).toMatchObject({ cve: 1, kev: 1, epss: 1 });
  });
});

describe("lease-acquire retry (TASK-012)", () => {
  const idleJobs = {
    cve: () => Promise.resolve({ ok: true, version: null }),
    kev: () => Promise.resolve({ ok: true, version: null }),
    epss: () => Promise.resolve({ ok: true, version: null }),
    ssvc: () => Promise.resolve({ ok: true, version: null }),
  };

  it("starts immediately when the lease is free", async () => {
    const db = makeDb();
    const scheduler = track(new IngestionScheduler({ db, jobs: idleJobs, manual: true }));
    const logs: WorkerLog[] = [];
    const acquired = await acquireLeaseWithRetry(scheduler, {
      retries: 3,
      delayMs: 1,
      sleep: () => Promise.resolve(),
      log: (entry) => logs.push(entry),
    });
    expect(acquired).toBe(true);
    expect(logs.filter((entry) => entry.event === "worker-lease-wait")).toHaveLength(0);
  });

  it("out-waits a dead holder instead of failing at once", async () => {
    const db = makeDb();
    const dead = track(new IngestionScheduler({ db, jobs: idleJobs, manual: true }));
    expect(dead.start()).toBe(true);
    const replacement = track(new IngestionScheduler({ db, jobs: idleJobs, manual: true }));
    expect(replacement.start()).toBe(false);
    const logs: WorkerLog[] = [];
    let sleeps = 0;
    const acquired = await acquireLeaseWithRetry(replacement, {
      retries: 3,
      delayMs: 1,
      sleep: () => {
        sleeps += 1;
        // The dead holder's shutdown releases the lease mid-wait.
        if (sleeps === 1) dead.releaseLease();
        return Promise.resolve();
      },
      log: (entry) => logs.push(entry),
    });
    expect(acquired).toBe(true);
    expect(sleeps).toBe(1);
    expect(logs.filter((entry) => entry.event === "worker-lease-wait")).toHaveLength(1);
  });

  it("still fails loudly when a live holder keeps renewing", async () => {
    const db = makeDb();
    const live = track(new IngestionScheduler({ db, jobs: idleJobs, manual: true }));
    expect(live.start()).toBe(true);
    const replacement = track(new IngestionScheduler({ db, jobs: idleJobs, manual: true }));
    const logs: WorkerLog[] = [];
    let sleeps = 0;
    const acquired = await acquireLeaseWithRetry(replacement, {
      retries: 2,
      delayMs: 1,
      sleep: () => {
        sleeps += 1;
        return Promise.resolve();
      },
      log: (entry) => logs.push(entry),
    });
    expect(acquired).toBe(false);
    expect(sleeps).toBe(2);
    expect(logs.filter((entry) => entry.event === "worker-lease-wait")).toHaveLength(2);
  });
});

describe("RUN_BACKUP_ONCE one-shot gate", () => {
  it("resolves the gate and requires a backup directory", () => {
    expect(resolveRunBackupOnce({})).toBe(false);
    expect(resolveRunBackupOnce({ RUN_BACKUP_ONCE: "true" })).toBe(true);
    expect(resolveRunBackupOnce({ RUN_BACKUP_ONCE: "false" })).toBe(false);
    expect(resolveBackupDir({})).toBe(null);
    expect(resolveBackupDir({ BACKUP_DIR: "" })).toBe(null);
    expect(resolveBackupDir({ BACKUP_DIR: "/backups/2026-10-29" })).toBe("/backups/2026-10-29");
  });
});

describe("RUN_VERIFY_ONCE one-shot gate", () => {
  it("resolves the gate and requires a verify directory", () => {
    expect(resolveRunVerifyOnce({})).toBe(false);
    expect(resolveRunVerifyOnce({ RUN_VERIFY_ONCE: "true" })).toBe(true);
    expect(resolveRunVerifyOnce({ RUN_VERIFY_ONCE: "false" })).toBe(false);
    expect(resolveVerifyDir({})).toBe(null);
    expect(resolveVerifyDir({ VERIFY_DIR: "   " })).toBe(null);
    expect(resolveVerifyDir({ VERIFY_DIR: "/verify" })).toBe("/verify");
  });
});

describe("RUN_RESTORE_ONCE one-shot gate", () => {
  it("resolves the gate and requires a restore directory", () => {
    expect(resolveRunRestoreOnce({})).toBe(false);
    expect(resolveRunRestoreOnce({ RUN_RESTORE_ONCE: "true" })).toBe(true);
    expect(resolveRunRestoreOnce({ RUN_RESTORE_ONCE: "false" })).toBe(false);
    expect(resolveRestoreDir({})).toBe(null);
    expect(resolveRestoreDir({ RESTORE_DIR: "  " })).toBe(null);
    expect(resolveRestoreDir({ RESTORE_DIR: "/backups/2026-11-08" })).toBe("/backups/2026-11-08");
  });
});

describe("CWE_REFRESH_ENABLED fail-closed gate", () => {
  it("enables when the variable is absent or exactly true, and disables on false", () => {
    expect(resolveCweRefreshEnabled({})).toBe(true);
    expect(resolveCweRefreshEnabled({ CWE_REFRESH_ENABLED: "true" })).toBe(true);
    expect(resolveCweRefreshEnabled({ CWE_REFRESH_ENABLED: "  true  " })).toBe(true);
    expect(resolveCweRefreshEnabled({ CWE_REFRESH_ENABLED: "false" })).toBe(false);
  });

  it("disables and logs one cwe-refresh-config-invalid event for any other value", () => {
    for (const value of ["yes", "1", "tru", "TRUE", "enabled", ""]) {
      const logs: WorkerLog[] = [];
      const enabled = resolveCweRefreshEnabled({ CWE_REFRESH_ENABLED: value }, (entry) => {
        logs.push(entry);
      });
      expect(enabled, `value ${JSON.stringify(value)} must fail closed`).toBe(false);
      expect(logs).toHaveLength(1);
      expect(logs[0]).toMatchObject({ event: "cwe-refresh-config-invalid" });
    }
  });

  it("keeps the rejected value on one bounded line", () => {
    const logs: WorkerLog[] = [];
    resolveCweRefreshEnabled({ CWE_REFRESH_ENABLED: `y\n${"x".repeat(200)}` }, (entry) =>
      logs.push(entry),
    );
    expect(logs[0]).toMatchObject({ event: "cwe-refresh-config-invalid", value: "y" });

    const long: WorkerLog[] = [];
    resolveCweRefreshEnabled({ CWE_REFRESH_ENABLED: "x".repeat(200) }, (entry) => long.push(entry));
    const rendered = String(long[0]?.value);
    expect(rendered.length).toBeLessThanOrEqual(64);
    expect(rendered.endsWith("…")).toBe(true);
  });
});

describe("WARM_AGGREGATES_ONCE boot warm (perf pass)", () => {
  it("only the exact string true enables the one-off warm", () => {
    // The container entrypoint sets this before the web server binds, so a
    // typo must never silently turn the boot warm off (the first request would
    // then wait on a live full-corpus read).
    expect(resolveWarmAggregatesOnce({})).toBe(false);
    expect(resolveWarmAggregatesOnce({ WARM_AGGREGATES_ONCE: "" })).toBe(false);
    expect(resolveWarmAggregatesOnce({ WARM_AGGREGATES_ONCE: "TRUE" })).toBe(false);
    expect(resolveWarmAggregatesOnce({ WARM_AGGREGATES_ONCE: "1" })).toBe(false);
    expect(resolveWarmAggregatesOnce({ WARM_AGGREGATES_ONCE: "true" })).toBe(true);
  });
});

describe("INGEST_ON_START boot gate (task 37)", () => {
  it("resolves the gate from the environment with a true default", () => {
    expect(resolveIngestOnStart({})).toBe(true);
    expect(resolveIngestOnStart({ INGEST_ON_START: "" })).toBe(true);
    expect(resolveIngestOnStart({ INGEST_ON_START: "true" })).toBe(true);
    expect(resolveIngestOnStart({ INGEST_ON_START: "false" })).toBe(false);
    expect(() => resolveIngestOnStart({ INGEST_ON_START: "yes" })).toThrowError(/INGEST_ON_START/);
  });

  it("skips the initial cycle and logs worker-idle when disabled", async () => {
    const dir = mkdtempSync(path.join(tmpdir(), "worker-no-ingest-"));
    tempDirs.push(dir);
    const deps = okDeps();
    const logs: WorkerLog[] = [];
    const { db, scheduler, scheduleEnabled, ingestOnStart } = await runWorker({
      dataDir: dir,
      scheduleEnabled: false,
      ingestOnStart: false,
      deps,
      installHandlers: false,
      log: (entry) => {
        logs.push(entry);
      },
    });
    openHandles.push(db);
    track(scheduler);
    expect(scheduleEnabled).toBe(false);
    expect(ingestOnStart).toBe(false);
    expect(deps.calls).toMatchObject({ cve: 0, kev: 0, epss: 0 });
    expect(logs.some((entry) => entry.event === "ingest-cycle")).toBe(false);
    const idle = logs.find((entry) => entry.event === "worker-idle");
    expect(idle).toBeDefined();
    expect(idle).toMatchObject({ ingestOnStart: false });
  });

  it("still runs exactly one initial cycle when enabled", async () => {
    const dir = mkdtempSync(path.join(tmpdir(), "worker-ingest-"));
    tempDirs.push(dir);
    const deps = okDeps();
    const logs: WorkerLog[] = [];
    const { db, scheduler, ingestOnStart } = await runWorker({
      dataDir: dir,
      scheduleEnabled: false,
      ingestOnStart: true,
      deps,
      installHandlers: false,
      log: (entry) => {
        logs.push(entry);
      },
    });
    openHandles.push(db);
    track(scheduler);
    expect(ingestOnStart).toBe(true);
    expect(deps.calls).toMatchObject({ cve: 1, kev: 1, epss: 1, ssvc: 1 });
    expect(logs.filter((entry) => entry.event === "ingest-cycle")).toHaveLength(4);
  });
});
