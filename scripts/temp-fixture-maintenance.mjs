// Standalone maintenance helper for exact, identity-verified removal of task-owned
// codexpro fixture directories under the canonical OS temporary directory.
//
// Every explicitly passed absolute path is validated before anything is touched:
// it must be absolute, inside the canonical temporary directory, carry a
// `codexpro-` prefixed name, and be a real non-link directory whose native
// realpath equals the input. Only then is its filesystem identity recorded and
// the directory removed with rmSync, which unlinks contained links without
// following them, so a link's outside target always survives. Nothing is ever
// scanned, aged, or removed by name or prefix pattern alone: an input failing any
// check is refused and reported, and the process exits 1 if anything was refused
// or failed.
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const equalPath = (a, b) => process.platform === "win32" ? a.toLowerCase() === b.toLowerCase() : a === b;
const namePattern = /^codexpro-[A-Za-z0-9-]+$/;

const inputs = process.argv.slice(2);
if (inputs.length === 0) {
  console.error("usage: node scripts/temp-fixture-maintenance.mjs <absolute path> [<absolute path> ...]");
  process.exit(1);
}

let tempRoot;
try {
  tempRoot = fs.realpathSync.native(os.tmpdir());
  const tempStat = fs.lstatSync(tempRoot, { bigint: true });
  if (!tempStat.isDirectory() || tempStat.isSymbolicLink() || tempStat.ino === 0n) {
    throw new Error("temporary root is not a plain directory with a filesystem identity");
  }
} catch (error) {
  console.error(`[fixture-maintenance] environment refused: ${error instanceof Error ? error.message : String(error)}`);
  process.exit(1);
}

function isInsideTempRoot(candidate) {
  const rel = path.relative(tempRoot, candidate);
  return rel !== "" && !rel.startsWith("..") && !path.isAbsolute(rel);
}

let removed = 0;
let refused = 0;
let failed = 0;
for (const input of inputs) {
  let target = null;
  let identity = null;
  try {
    if (!path.isAbsolute(input)) throw new Error("path is not absolute");
    target = path.resolve(input);
    if (!isInsideTempRoot(target)) throw new Error("path is not inside the canonical temporary directory");
    if (!namePattern.test(path.basename(target))) throw new Error("name does not match the codexpro- fixture pattern");
    let stat;
    try { stat = fs.lstatSync(target, { bigint: true }); } catch (error) {
      if (error?.code === "ENOENT") throw new Error("path does not exist");
      throw error;
    }
    if (stat.isSymbolicLink()) throw new Error("path is a symbolic link or junction");
    if (!stat.isDirectory()) throw new Error("path is not a directory");
    if (stat.ino === 0n) throw new Error("path has no filesystem identity");
    if (!equalPath(fs.realpathSync.native(target), target)) throw new Error("path is linked or noncanonical");
    identity = { dev: stat.dev, ino: stat.ino, birth: stat.birthtimeNs };
    // Recursive removal unlinks links without following them: the link itself is
    // removed, not its target.
    fs.rmSync(target, { recursive: true, force: true, maxRetries: 20, retryDelay: 150 });
    if (fs.existsSync(target) || fs.lstatSync(target, { throwIfNoEntry: false }) !== undefined) {
      throw new Error("target still present after removal");
    }
    removed += 1;
    console.log(`[fixture-maintenance] removed=${target} dev=${identity.dev} ino=${identity.ino} birth=${identity.birth}`);
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    if (identity === null) {
      refused += 1;
      console.log(`[fixture-maintenance] refused=${target ?? input} reason=${message}`);
    } else {
      failed += 1;
      console.log(`[fixture-maintenance] failed=${target} reason=${message}`);
    }
  }
}
console.log(`[fixture-maintenance] done removed=${removed} refused=${refused} failed=${failed}`);
process.exitCode = refused + failed > 0 ? 1 : 0;
