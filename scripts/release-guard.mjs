import { readFileSync, realpathSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

export const CODEXPRO_PACKAGE = "codexpro-full";
export const CODEXPRO_REPOSITORY = "git+https://github.com/PracticalSwan/CodexPro-Full.git";
export const CODEXPRO_ROOT = realpathSync(resolve(dirname(fileURLToPath(import.meta.url)), ".."));


function canonicalPath(value) {
  try {
    return realpathSync(value);
  } catch {
    return resolve(value);
  }
}

function releaseRootError(actualPath) {
  return new Error(
    `Release commands must run from the CodexPro Full root (${CODEXPRO_ROOT}). ` +
    `Current directory is ${actualPath}. Change directory first; do not use npm --prefix for npm pack or npm publish.`
  );
}

// Public package inventories must never include hidden tool state, even under
// an explicitly included parent directory. Keep this independent of Git ignore.
export function assertPublicPackFiles(files) {
  if (!Array.isArray(files) || files.length === 0) throw new Error("Missing public package inventory.");
  const paths = files.map(entry => String(entry.path ?? "").replaceAll("\\", "/"));
  const forbidden = paths.filter(file => {
    const lower = file.toLowerCase();
    return !lower || lower.split("/").some(part => part.startsWith(".")) ||
      lower === "agents.md" || lower.startsWith("docs/agentic/") ||
      lower.startsWith("docs/superpowers/") || lower.startsWith("profiles/") ||
      lower.startsWith("runtime/");
  });
  if (forbidden.length) throw new Error(`Private or planning files entered the public tarball (${forbidden.length} entries).`);
  return paths;
}

export function assertReleasePackFiles(files) {
  const packedFiles = assertPublicPackFiles(files);
  const requiredRuntimeFiles = ["dist/stdio.js", "dist/http.js", "scripts/codexpro.mjs", "scripts/local-project-settings.mjs", "scripts/settings-storage.mjs", "README.md", "LICENSE",
    // Load-bearing files behind the v0.37.2 candidate: native path validation and
    // the durable state-record, guarded host-entry and host-process modules.
    "scripts/native-path.mjs", "scripts/native-path.d.mts", "dist/stateRecord.js", "dist/entryOps.js", "dist/hostProcesses.js", "dist/processIdentity.js",
    "docs/activity-log.md", "docs/checkpoints.md", "docs/goals.md", "docs/hooks.md", "docs/workspace-policy.md", "docs/testing-labs.md", "docs/usage-workflows.md"];
  const missingRuntimeFiles = requiredRuntimeFiles.filter((file) => !packedFiles.includes(file));
  if (missingRuntimeFiles.length) {
    throw new Error(`Runtime files are missing from the tarball: ${missingRuntimeFiles.join(", ")}.`);
  }
  return packedFiles;
}

export function assertCodexProReleaseEnvironment({ cwd = process.cwd(), env = process.env } = {}) {
  const actualCwd = canonicalPath(cwd);
  if (actualCwd !== CODEXPRO_ROOT) throw releaseRootError(actualCwd);

  if (env.INIT_CWD && canonicalPath(env.INIT_CWD) !== CODEXPRO_ROOT) {
    throw releaseRootError(canonicalPath(env.INIT_CWD));
  }

  const expectedPackageJson = resolve(CODEXPRO_ROOT, "package.json");
  if (env.npm_package_json && canonicalPath(env.npm_package_json) !== canonicalPath(expectedPackageJson)) {
    throw new Error("npm is bound to a different package.json; stop before packing or publishing.");
  }

  const packageJson = JSON.parse(readFileSync(expectedPackageJson, "utf8"));
  if (packageJson.name !== CODEXPRO_PACKAGE) {
    throw new Error(`Expected package name ${CODEXPRO_PACKAGE}; found ${packageJson.name ?? "(missing)"}.`);
  }
  if (packageJson.repository?.url !== CODEXPRO_REPOSITORY) {
    throw new Error("CodexPro Full repository metadata does not match the canonical release repository.");
  }
  if (!/^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/.test(packageJson.version ?? "")) {
    throw new Error("CodexPro Full package.json has an invalid release version.");
  }

  return {
    root: CODEXPRO_ROOT,
    name: packageJson.name,
    version: packageJson.version
  };
}

function isDirectInvocation() {
  return Boolean(process.argv[1]) && pathToFileURL(resolve(process.argv[1])).href === import.meta.url;
}

if (isDirectInvocation()) {
  try {
    const release = assertCodexProReleaseEnvironment();
    console.log(`CodexPro Full release guard: ${release.name}@${release.version}`);
  } catch (error) {
    console.error(`[release guard] ${error.message}`);
    process.exitCode = 1;
  }
}
