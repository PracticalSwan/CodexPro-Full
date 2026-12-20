// Read-only recovery inspection for an explicitly identified temporary candidate.
// A matching name or current filesystem identity never establishes ownership,
// restores a scratch receipt, or authorizes retirement/deletion.
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { isFullyQualifiedNativePath } from "./native-path.mjs";

const MAX_ENTRIES = 20_000;
const MAX_MS = 20_000;
const namePattern = /^codexpro-[A-Za-z0-9-]+$/;
const [action, input, ...extra] = process.argv.slice(2);
if (action !== "--inspect" || !input || extra.length) {
  console.error("[fixture-maintenance] refused=explicit --inspect <absolute path> required; removal requires independent reviewed recovery.");
  process.exit(1);
}

const sameObject = (a, b) => a.dev === b.dev && a.ino === b.ino && a.birthtimeNs === b.birthtimeNs &&
  a.isDirectory() === b.isDirectory();
const sameSnapshot = (a, b) => sameObject(a, b) && a.size === b.size &&
  a.mtimeNs === b.mtimeNs && a.ctimeNs === b.ctimeNs && a.nlink === b.nlink;
const deadline = Date.now() + MAX_MS;
const checkBudget = () => {
  if (Date.now() > deadline) throw new Error("inventory time limit exceeded");
};
function ordinary(absolute) {
  checkBudget();
  const before = fs.lstatSync(absolute, { bigint: true });
  if (before.isSymbolicLink() || before.ino === 0n ||
      (!before.isDirectory() && (!before.isFile() || before.nlink !== 1n))) {
    throw new Error("link, hardlink or unsupported filesystem entry");
  }
  if (fs.realpathSync.native(absolute) !== absolute) throw new Error("linked or noncanonical path");
  const after = fs.lstatSync(absolute, { bigint: true });
  if (after.isSymbolicLink() || !sameSnapshot(before, after)) throw new Error("filesystem identity or metadata changed");
  return after;
}

try {
  if (!isFullyQualifiedNativePath(input) || path.resolve(input) !== input) throw new Error("exact absolute native path required");
  const tempRoot = fs.realpathSync.native(os.tmpdir());
  const rootPin = ordinary(tempRoot);
  if (!rootPin.isDirectory()) throw new Error("temporary root is not a directory");
  const relative = path.relative(tempRoot, input);
  if (!relative || relative === ".." || relative.startsWith(".." + path.sep) || path.isAbsolute(relative)) {
    throw new Error("candidate is outside the canonical temporary directory");
  }
  if (!namePattern.test(path.basename(input))) throw new Error("name is not a temporary fixture candidate");
  const ancestors = [];
  for (let parent = path.dirname(input); parent !== tempRoot; parent = path.dirname(parent)) {
    // Strict spelling prevents case-folded containment from substituting an ancestor.
    if (parent === path.dirname(parent)) throw new Error("candidate ancestor is not canonical");
    const pin = ordinary(parent);
    if (!pin.isDirectory() || pin.dev !== rootPin.dev) throw new Error("unsupported ancestor or filesystem boundary");
    ancestors.push([parent, pin]);
  }

  let files = 0, bytes = 0n;
  const observed = [], pending = [input];
  while (pending.length) {
    checkBudget();
    if (observed.length + pending.length > MAX_ENTRIES) throw new Error("inventory entry limit exceeded");
    const absolute = pending.pop();
    const pin = ordinary(absolute);
    if (pin.dev !== rootPin.dev || (absolute === input && !pin.isDirectory())) {
      throw new Error("unsupported candidate or filesystem boundary");
    }
    observed.push([absolute, pin]);
    if (!pin.isDirectory()) { files++; bytes += pin.size; continue; }
    const dir = fs.opendirSync(absolute);
    try {
      for (let child; (child = dir.readSync()) !== null;) {
        checkBudget();
        if (observed.length + pending.length >= MAX_ENTRIES) throw new Error("inventory entry limit exceeded");
        pending.push(path.join(absolute, child.name));
      }
    } finally { dir.closeSync(); }
  }
  for (const [absolute, pin] of observed) {
    if (!sameSnapshot(pin, ordinary(absolute))) throw new Error("inventory changed during inspection");
  }
  for (const [absolute, pin] of ancestors) {
    if (!sameObject(pin, ordinary(absolute))) throw new Error("ancestor identity changed");
  }
  if (!sameObject(rootPin, ordinary(tempRoot))) throw new Error("temporary root identity changed");
  checkBudget();
  console.log(JSON.stringify({
    path: input, ownership: "unverified", mutation_authority: false,
    native_inventory_complete: false, entries: observed.length, files, ordinary_bytes: String(bytes),
    note: "Read-only ordinary inventory; no receipt or approval issued. Native streams and all reparse tags are not certified."
  }));
} catch (error) {
  console.error("[fixture-maintenance] refused=" + (error instanceof Error ? error.message : String(error)));
  process.exitCode = 1;
}
