import assert from "node:assert/strict";
import fs from "node:fs/promises";
import path from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { createScratch, removeScratch } from "../dist/scratchSafety.js";
import { readStateJson, withStateRecordLock, writeStateJsonAtomic } from "../dist/stateRecord.js";

const scratch = await createScratch();
try {
  console.log("[state record] a provably dead claim is recovered; a live claim is never stolen");
  const lock = path.join(scratch.root, "record.lock");
  const abandoned = JSON.stringify({ pid: 4_000_000, createdAt: new Date().toISOString() });
  await fs.writeFile(lock, abandoned);
  // ESRCH-dead holder (settings-store parity, 2026-12-26 audit): recovery runs
  // behind the serialized .recover claim and the transaction proceeds.
  await withStateRecordLock(lock, async (assertOwned) => {
    assertOwned();
    assert.match(await fs.readFile(lock, "utf8"), new RegExp(`"pid":${process.pid},`),
      "the recovered claim must name the recovering owner");
  });
  await assert.rejects(() => fs.stat(lock), { code: "ENOENT" }, "a completed recovery must release its claim");
  // A LIVE claim (this same process) is never stolen: the bounded acquire
  // window ends in the honest busy error and the file is retained verbatim.
  const liveClaim = JSON.stringify({ pid: process.pid, createdAt: new Date().toISOString() });
  await fs.writeFile(lock, liveClaim);
  await assert.rejects(() => withStateRecordLock(lock, async () => { throw new Error("task must not run"); }), /busy or abandoned/i);
  assert.equal(await fs.readFile(lock, "utf8"), liveClaim, "a live claim must be retained for reconciliation");
  // Only the live owner releasing — or provable death — clears a claim.
  await fs.unlink(lock);

  console.log("[state record] atomic writes refuse a replaced destination and leave no residue");
  const target = path.join(scratch.root, "record.json");
  const replaced = path.join(scratch.root, "replaced.json");
  await fs.writeFile(replaced, JSON.stringify({ value: "before" }) + "\n");
  const originalOpen = fs.open;
  let injected = false;
  try {
    fs.open = async (file, flags, ...rest) => {
      // A concurrent writer replaces the destination after the transaction read it and before publication.
      if (!injected && String(file).startsWith(replaced + ".")) {
        injected = true;
        await fs.unlink(replaced);
        await fs.writeFile(replaced, JSON.stringify({ value: "concurrent writer" }) + "\n");
      }
      return originalOpen(file, flags, ...rest);
    };
    await withStateRecordLock(lock, async (assertOwned) => {
      await writeStateJsonAtomic(target, { schemaVersion: 1, id: "fixture", value: 1 }, 4096, assertOwned);
      await assert.rejects(() => writeStateJsonAtomic(replaced, { value: "stale transaction" }, 4096, assertOwned), /destination changed/i);
      await assert.rejects(() => writeStateJsonAtomic(target, { value: "x".repeat(5000) }, 4096, assertOwned), /bounded storage limit/i);
      assert.equal((await readStateJson(replaced, 4096)).value, "concurrent writer", "a refused write overwrote a concurrent writer");
      assert.deepEqual((await fs.readdir(scratch.root)).sort(), ["record.json", "record.lock", "replaced.json"], "a refused write left temporary residue");
    });
  } finally { fs.open = originalOpen; }
  assert(injected, "the concurrent-replacement fixture did not run");
  await assert.rejects(() => fs.stat(lock), { code: "ENOENT" }, "a completed transaction must release its claim");
  assert.deepEqual(await readStateJson(target, 4096), { schemaVersion: 1, id: "fixture", value: 1 });

  console.log("[state record] a claim lost during a failing task never masks the task error");
  const lost = path.join(scratch.root, "lost.lock");
  let surfaced;
  try {
    await withStateRecordLock(lost, async () => {
      await fs.unlink(lost);
      await fs.writeFile(lost, JSON.stringify({ pid: 4_000_000, createdAt: new Date().toISOString() }));
      throw new Error("primary task failure");
    });
    assert(false, "a failing task was reported as successful");
  } catch (error) { surfaced = error; }
  assert.equal(surfaced?.message, "primary task failure", `the task failure was masked by: ${surfaced?.message}`);
  assert.match(String(surfaced?.cause?.message ?? ""), /ownership changed/i, "the lost claim must still be reported");
  assert.match(await fs.readFile(lost, "utf8"), /4000000/, "the replacement claim must not be removed by its previous owner");

  console.log("[state record] a missing record still surfaces raw absence, not a wrapped transient");
  await assert.rejects(() => readStateJson(path.join(scratch.root, "absent.json"), 4096), { code: "ENOENT" });

  // A concurrent atomic writer (temp+rename) makes the pathname re-resolve to a
  // complete new version while a bounded read is in flight. Every version is
  // self-describing (revision paired with a deterministic filler length), so a
  // torn or partial read can never satisfy the assertions below.
  const raceFiller = (revision) => "r".repeat(384 + (revision % 16) * 24);
  const writeRaceVersion = async (file, revision) => {
    await fs.writeFile(file, JSON.stringify({ schemaVersion: 1, id: "race", revision, filler: raceFiller(revision) }) + "\n");
  };
  const assertConsistentRevision = (parsed, expectedRevision, label) => {
    assert.equal(parsed.id, "race", `${label}: identity must match`);
    assert.equal(parsed.revision, expectedRevision, `${label}: a torn or unexpected version was delivered`);
    assert.equal(parsed.filler.length, raceFiller(parsed.revision).length, `${label}: content does not match its own revision`);
  };

  console.log("[state record] a record replaced between lstat and open is retried to one consistent version");
  const openRace = path.join(scratch.root, "open-race.json");
  const openRaceNext = path.join(scratch.root, "open-race.next.json");
  await writeRaceVersion(openRace, 0);
  await writeRaceVersion(openRaceNext, 1);
  const originalLstat = fs.lstat;
  let openRaceInjected = 0;
  let openRaceLstats = 0;
  fs.lstat = async (file, ...rest) => {
    const stat = await originalLstat(file, ...rest);
    if (file === openRace && ++openRaceLstats === 1) {
      openRaceInjected += 1;
      // The atomic writer publishes between this lstat and the read's open.
      await fs.rename(openRaceNext, openRace);
    }
    return stat;
  };
  try {
    assertConsistentRevision(await readStateJson(openRace, 4096), 1, "open-race read");
    assert.equal(openRaceInjected, 1, "the open-race fixture did not fire");
    assert.equal(openRaceLstats, 3, "the open-race conflict did not restart the whole bounded read");
  } finally { fs.lstat = originalLstat; }

  console.log("[state record] a record replaced before the final lstat is retried to one consistent version");
  const finalRace = path.join(scratch.root, "final-lstat-race.json");
  const finalRaceNext = path.join(scratch.root, "final-lstat-race.next.json");
  await writeRaceVersion(finalRace, 0);
  await writeRaceVersion(finalRaceNext, 1);
  let finalRaceLstats = 0;
  fs.lstat = async (file, ...rest) => {
    if (file === finalRace && ++finalRaceLstats === 2) {
      // The atomic writer publishes between the consistent read and the
      // caller-visible re-check. Windows refuses a rename while the reader's
      // handle is open, so the publication retries detached (as the module's
      // own writer does on EPERM) and the re-check observes the staged
      // replacement's identity, exactly as a completed temp+rename presents it.
      void (async () => {
        for (let tries = 0; tries < 2000; tries += 1) {
          try { await fs.rename(finalRaceNext, finalRace); return; }
          catch (error) {
            if (!["EPERM", "EACCES", "EBUSY"].includes(error?.code)) throw error;
            await delay(1);
          }
        }
      })();
      return originalLstat(finalRaceNext, ...rest);
    }
    return originalLstat(file, ...rest);
  };
  try {
    assertConsistentRevision(await readStateJson(finalRace, 4096), 1, "final-lstat read");
    assert.equal(finalRaceLstats, 4, "the final-lstat conflict did not restart the whole bounded read");
  } finally { fs.lstat = originalLstat; }

  console.log("[state record] a record that disappears after opening is retried to one consistent version");
  const goneRace = path.join(scratch.root, "gone-race.json");
  await writeRaceVersion(goneRace, 0);
  const goneOriginalOpen = fs.open;
  let goneInjected = 0;
  fs.open = async (file, flags, ...rest) => {
    if (file === goneRace && goneInjected === 0) {
      goneInjected += 1;
      await fs.unlink(goneRace);
      try { return await goneOriginalOpen(file, flags, ...rest); }
      finally { await writeRaceVersion(goneRace, 1); }
    }
    return goneOriginalOpen(file, flags, ...rest);
  };
  try {
    assertConsistentRevision(await readStateJson(goneRace, 4096), 1, "gone-race read");
    assert.equal(goneInjected, 1, "the disappearance fixture did not fire");
  } finally { fs.open = goneOriginalOpen; }

  console.log("[state record] parallel readers never observe a torn version during concurrent atomic replacement");
  const hammerTarget = path.join(scratch.root, "hammer.json");
  const hammerLock = path.join(scratch.root, "hammer.lock");
  const hammerFiller = (revision) => "h".repeat(384 + (revision % 16) * 24);
  const hammerRecord = (revision) => ({ schemaVersion: 1, id: "hammer", revision, filler: hammerFiller(revision) });
  const hammerWrites = 24;
  const hammerReaders = 6;
  let reads = 0;
  const hammerReader = async () => {
    const parsed = await readStateJson(hammerTarget, 4096);
    assert.equal(parsed.id, "hammer", "a torn or foreign version was delivered");
    assert(Number.isInteger(parsed.revision) && parsed.revision >= 0 && parsed.revision <= hammerWrites,
      "an impossible revision was delivered");
    assert.equal(parsed.filler.length, hammerFiller(parsed.revision).length, "content does not match its own revision");
    reads += 1;
  };
  await withStateRecordLock(hammerLock, async (assertOwned) => {
    await writeStateJsonAtomic(hammerTarget, hammerRecord(0), 4096, assertOwned);
    for (let revision = 1; revision <= hammerWrites; revision += 1) {
      // Six overlapping readers per publication; drain each finite burst
      // before starting the next. Continuous reopening on Windows can starve
      // rename indefinitely even with the legitimate bounded retry policy.
      const outcomes = await Promise.allSettled([
        ...Array.from({ length: hammerReaders }, () => hammerReader()),
        writeStateJsonAtomic(hammerTarget, hammerRecord(revision), 4096, assertOwned)
      ]);
      for (const outcome of outcomes) if (outcome.status === "rejected") throw outcome.reason;
    }
  });
  assert.equal(reads, hammerReaders * hammerWrites, "every concurrent read must complete consistently");
  assert.equal((await readStateJson(hammerTarget, 4096)).revision, hammerWrites, "final publication missing");

  assert.deepEqual((await fs.readdir(scratch.root)).sort(),
    ["final-lstat-race.json", "gone-race.json", "hammer.json", "lost.lock", "open-race.json", "record.json", "replaced.json"],
    "the bounded-read regression left temporary residue");

  console.log("state record smoke passed");
} finally {
  await removeScratch(scratch);
}
