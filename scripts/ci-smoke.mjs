// Hosted CI collects independent smoke failures in one pass. Keep package.json
// as the sole suite manifest, and execute its restricted Node commands directly.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { spawnSync } from "node:child_process";

function parseChain(chain) {
  if (typeof chain !== "string" || !chain) throw new Error("Missing canonical smoke chain.");
  return chain.split(" && ").map(command => {
    if (!/^node scripts\/[a-z0-9-]+\.mjs(?: [A-Za-z0-9_./-]+)*$/.test(command)) {
      throw new Error("Unsupported command in canonical smoke chain: " + command);
    }
    return command.split(" ").slice(1);
  });
}

function runChain(commands, execute, report = console.log) {
  const failures = [];
  let completed = 0;
  for (const args of commands) {
    const label = args.join(" ");
    report("[CI smoke] START " + label);
    const result = execute(args);
    completed++;
    if (result.error || result.signal || !Number.isInteger(result.status)) {
      failures.push({ label, outcome: result.error?.message ?? result.signal ?? "unknown process outcome" });
      report("[CI smoke] ABORT: abnormal child outcome; remaining suites not executed.");
      break;
    }
    if (result.status !== 0) {
      failures.push({ label, outcome: "exit " + result.status });
      report("[CI smoke] FAIL " + label + " (exit " + result.status + ")");
    } else report("[CI smoke] PASS " + label);
  }
  return { completed, total: commands.length, failures, ok: failures.length === 0 && completed === commands.length };
}

function selfTest() {
  const commands = parseChain("node scripts/one-smoke.mjs && node scripts/two-smoke.mjs dist/http.js --expiry && node scripts/three-smoke.mjs");
  assert.deepEqual(commands[1], ["scripts/two-smoke.mjs", "dist/http.js", "--expiry"]);
  assert.throws(() => parseChain("node scripts/one-smoke.mjs && echo unsafe"), /Unsupported/);
  assert.throws(() => parseChain("node scripts/../outside.mjs"), /Unsupported/);
  const quiet = () => {};
  let calls = 0;
  const failed = runChain(commands, () => ({ status: ++calls === 2 ? 1 : 0 }), quiet);
  assert.equal(calls, 3, "ordinary failures must not hide subsequent suites");
  assert.deepEqual(failed.failures, [{ label: "scripts/two-smoke.mjs dist/http.js --expiry", outcome: "exit 1" }]);
  assert.equal(failed.ok, false);
  calls = 0;
  const aborted = runChain(commands, () => { calls++; return { status: null, signal: "SIGTERM" }; }, quiet);
  assert.equal(calls, 1, "an abnormal process outcome must stop the chain");
  assert.equal(aborted.ok, false);
  assert.equal(runChain(commands, () => ({ status: 0 }), quiet).ok, true);
  console.log("CI smoke runner self-test passed");
}

selfTest();
const manifest = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8"));
const commands = parseChain(manifest.scripts.smoke);
if (process.argv.includes("--self-test")) {
  console.log("Canonical smoke chain validated: " + commands.length + " suites");
} else {
  // Aggregate only on disposable hosted runners, not on an operator's live machine.
  if (process.env.GITHUB_ACTIONS !== "true") throw new Error("Use npm run smoke locally; aggregate mode is hosted CI only.");
  const summary = runChain(commands, args => spawnSync(process.execPath, args, { stdio: "inherit", windowsHide: true }));
  console.log("[CI smoke] SUMMARY " + JSON.stringify(summary));
  process.exitCode = summary.ok ? 0 : 1;
}
