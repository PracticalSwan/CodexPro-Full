// Batch 13 baseline measurement harness (PERF-01..03). Measurement only: this
// script is not part of the smoke chain and asserts nothing about performance
// targets. It records deterministic-latency baselines for the seams the
// modernization plan identified, so any later simplification is measured
// against the same corpus. All state lives inside the owned fixture.
// Usage: node scripts/perf-baseline-v0380.mjs [rounds]
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fixtureDir } from './smoke-fixtures.mjs';
import { ActivityRegistry } from '../dist/activity/registry.js';
import { ActivityStore } from '../dist/activity/store.js';
import { OperationStore } from '../dist/operations/store.js';

const rounds = Math.max(5, Math.min(200, Number(process.argv[2] ?? 40)));
const stats = (samples) => {
  const sorted = [...samples].sort((a, b) => a - b);
  const median = sorted[Math.floor(sorted.length / 2)];
  const p95 = sorted[Math.min(sorted.length - 1, Math.floor(sorted.length * 0.95))];
  const mean = samples.reduce((a, b) => a + b, 0) / samples.length;
  return `median=${median.toFixed(3)}ms p95=${p95.toFixed(3)}ms mean=${mean.toFixed(3)}ms n=${samples.length}`;
};
const measure = async (rounds, fn) => {
  const samples = [];
  for (let i = 0; i < rounds; i++) {
    const start = process.hrtime.bigint();
    await fn(i);
    samples.push(Number(process.hrtime.bigint() - start) / 1e6);
  }
  return samples;
};

const home = await fixtureDir('codexpro-perf-baseline-');

// Deterministic synthetic activity corpus: fixed shape, ~180-220 bytes/record.
function activityRecord(sequence, workspaceId) {
  return {
    sequence, timestamp: '2026-12-19T00:00:00.000Z', workspaceId,
    kind: 'tool', action: 'fixture_action', status: 'ok', durationMs: 10 + (sequence % 50),
    relativePaths: ['src/fixture/file.txt'], summary: 'synthetic deterministic fixture summary for baseline measurement'
  };
}
async function seedActivity(store, workspaceId, count) {
  const dir = path.join(store.baseDir, workspaceId);
  fs.mkdirSync(dir, { recursive: true });
  const lines = [];
  for (let i = 1; i <= count; i++) lines.push(JSON.stringify(activityRecord(i, workspaceId)));
  fs.writeFileSync(path.join(dir, 'activity.jsonl'), lines.join('\n') + '\n', { encoding: 'utf8' });
}
// Deterministic synthetic receipt corpus.
function receipt(id, workspaceId, index) {
  return {
    schemaVersion: 1, id, workspaceId, kind: 'fixture_write', state: 'completed',
    startedAt: '2026-12-19T00:00:00.000Z', updatedAt: '2026-12-19T00:00:00.000Z',
    summary: { durationMs: index % 100, exitCode: 0, exitObserved: true, cleanupUnverified: false }
  };
}

const results = [];
console.log(`[perf-baseline] rounds=${rounds} platform=${process.platform} node=${process.versions.node}`);

// PERF-01/02: activity ledger readAll, paged read, and full append path.
{
  const store = new ActivityStore({ baseDir: path.join(home, 'activity') });
  const registry = new ActivityRegistry(store);
  const ws = 'perfws';
  for (const count of [100, 500, 1000, 2000]) {
    await seedActivity(store, ws, count);
    const samples = await measure(rounds, () => store.readAll(ws));
    results.push(`readAll @${count} records: ${stats(samples)}`);
    if (count === 2000) {
      const paged = await measure(rounds, () => store.read({ workspaceId: ws, afterSequence: 1900, limit: 100 }));
      results.push(`paged read(100) @2000: ${stats(paged)}`);
    }
  }
  // Full append path on a full ledger: lastSequence(readAll) + append + rotate(readAll + stringify).
  await seedActivity(store, ws, 2000);
  const appends = await measure(rounds, (i) => registry.append(activityRecord(5000 + i, ws)));
  results.push(`registry.append on 2000-record ledger: ${stats(appends)}`);
}

// PERF-02 isolation: rotate with no rotation needed (byte-cap stringify waste).
{
  const store = new ActivityStore({ baseDir: path.join(home, 'activity-isolated'), maxRecords: 20000, maxBytes: 50_000_000 });
  const ws = 'perfws';
  await seedActivity(store, ws, 2000);
  // rotate is private; approximate its cost via a same-shape read+stringify pass.
  const samples = await measure(rounds, async () => {
    const records = await store.readAll(ws);
    let text = '';
    for (const item of records) text += `${JSON.stringify(item)}\n`;
    return Buffer.byteLength(text, 'utf8');
  });
  results.push(`readAll+full-reserialize (rotate cost share) @2000: ${stats(samples)}`);
}

// PERF-03: operation receipt inventory and save-with-prune, A/B across the
// pre-check boundary: at/below the cap the prune pre-check skips the full
// inventory; above it the full inventory path runs (historical cost).
{
  const ops = new OperationStore({ baseDir: path.join(home, 'operations'), maxReceipts: 256 });
  const ws = 'perfws';
  for (let i = 0; i < 200; i++) await ops.save(receipt(`op${String(i).padStart(4, '0')}`, ws, i));
  const listSamples = await measure(rounds, () => ops.list(ws));
  results.push(`operation list @200 receipts: ${stats(listSamples)}`);
  // Under the cap every save takes the pre-check path (no full inventory).
  const savesUnderCap = await measure(rounds, (i) => ops.save(receipt(`opu${String(i).padStart(4, '0')}`, ws, i)));
  results.push(`operation save, prune pre-check path (200 receipts, under cap): ${stats(savesUnderCap)}`);
  const finds = await measure(rounds, () => ops.findByIdempotencyHash(ws, 'fixture_write', 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'));
  results.push(`findByIdempotencyHash (full strict inventory): ${stats(finds)}`);
  // Fill to the cap: every save crosses it, prune runs the full inventory
  // path and evicts back down, so each measured save pays that cost.
  for (let i = 200; i < 256; i++) await ops.save(receipt(`op${String(i).padStart(4, '0')}`, ws, i));
  const savesOverCap = await measure(rounds, (i) => ops.save(receipt(`opy${String(i).padStart(4, '0')}`, ws, i)));
  results.push(`operation save, full prune inventory path (at cap): ${stats(savesOverCap)}`);
}

for (const line of results) console.log(`[perf-baseline] ${line}`);
console.log('perf baseline harness completed');
assert(true);
