import path from "node:path";
import { hasExpandedNativeAccess, type CodexProConfig } from "./config.js";
import { restricted, unsafeWindowsPathComponent } from "./guard.js";
import {
  MAX_BASH_COMMAND_UTF16,
  RSYNC_FLAG_LONG,
  RSYNC_VALUE_SHORT,
  isRsyncValueLong,
  shInvokingOptionConsumesFollower,
  inspectFullAccessSafetyForClassification,
  type SafetyAdvisory,
  type SafetyCommandInvocation,
  type SafetyDenialEvent,
  type SafetyDialect,
  type SafetyWord
} from "./fullAccessSafety.js";
import { redactSensitiveText } from "./redact.js";

// Command classification for Full/Unrestricted Bash. The engine is
// consultative: it is only consulted when the caller has decided the verdict
// path is active (bashMode "full" with an expanded access profile). Safe and
// legacy-full behavior never changes because they never reach this module.
// Static accident prevention, not authorization: containment is enforced by the
// caller's PathGuard at execution time, not here.
// Tier decision (2026-12-23 operator directive): hard denies are reserved for
// what must be blocked (structural/transport refusals, the 16-target integrity
// bound, opaque nesting). Irreversible, broad or high-impact content-policy
// risks ask the operator (require_approval, with a warn-first risk context);
// routine-destructive risks execute with a nonblocking double-check warning
// ("warn"); recoverable-by-design risks execute with a plain advisory
// ("allow"). No deny tier, no risk scores.
export type CommandVerdict = "allow" | "warn" | "require_approval" | "hard_deny";

export interface CommandClassification {
  verdict: CommandVerdict;
  /** file_removal | directory_cleanup | git_maintenance | package_cache_pruning | windows_config_registry | system_administration | storage_destruction | destructive_synchronization | protected_state | unresolved_target | security_state | none */
  category: string;
  /**
   * Every approval-class category in the command, when the verdict is
   * require_approval. Binding and context decisions (consequential target
   * snapshots, Git HEAD binding, composed risk context) must consider ALL of
   * them, not only the first — a compound like `rm .env; rm -rf ./build`
   * carries both protected_state and directory_cleanup. Absent for
   * non-approval verdicts.
   */
  categories?: string[];
  /** Redacted human-readable basis for the verdict (approval messages include it verbatim). */
  reason: string;
  /**
   * Enumerable consequences declared by the matching rules across every
   * invocation of the command (compound commands aggregate all parts):
   * "path" entries are filesystem operands the server pins as binding
   * targets (content hash, directory identity, or absent); "display" entries
   * are non-filesystem words (registry keys, service names, cache markers)
   * shown on the confirmation page. Empty for hard denies.
   */
  affected: CommandAffectedEntry[];
  advisories: SafetyAdvisory[];
}

/** One enumerable consequence declared by a rule. */
export interface CommandAffectedEntry {
  word: string;
  binding: "path" | "display";
}

function pathWords(...words: string[]): CommandAffectedEntry[] {
  return words.map(word => ({ word, binding: "path" as const }));
}
function displayWords(...words: string[]): CommandAffectedEntry[] {
  return words.map(word => ({ word, binding: "display" as const }));
}

/** Thrown by assertBashCommandAllowed under Full/Unrestricted when a command is approvable but unapproved. */
export class CommandApprovalRequiredError extends Error {
  readonly classification: CommandClassification;
  constructor(classification: CommandClassification) {
    super(
      `Command requires explicit operator approval (${classification.category}): ${classification.reason}\n` +
        "Obtain operator approval bound to this exact command, then re-run it."
    );
    this.name = "CommandApprovalRequiredError";
    this.classification = classification;
  }
}
// Keep one denial contract for direct and managed execution, including callers
// that validate outside MCP. A hard denial is not an approval request.
export function commandHardDenial(classification: CommandClassification): Error {
  const unresolved = classification.category === "unresolved_target";
  const next = unresolved
    ? "Inspect the intended targets read-only; correct the unresolved or malformed request only if the operation is independently authorized."
    : "Preserve the protected state. Continue independent authorized work or seek the applicable operator-reviewed procedure; do not reroute a denial through another tool.";
  return restricted(`Full Access safety: ${classification.reason} (category: ${classification.category}). Command not started; not approvable as submitted. ${next}`, unresolved ? "invalid_request" : "protected_operation");
}

interface Outcome {
  verdict: "allow" | "warn" | "require_approval" | "hard_deny";
  category: string;
  reason: string;
  /** Declared consequences for the approval binding; undefined means repo-level (resolved to "."). */
  affected?: CommandAffectedEntry[];
}

function requireApproval(category: string, reason: string, affected?: CommandAffectedEntry[]): Outcome {
  return { verdict: "require_approval", category, reason, ...(affected !== undefined ? { affected } : {}) };
}
function hardDeny(category: string, reason: string): Outcome {
  return { verdict: "hard_deny", category, reason };
}
// Nonblocking double-check warning: the command executes, and the reason rides
// the advisory stream so the caller can verify before relying on the result.
function warn(category: string, reason: string, affected?: CommandAffectedEntry[]): Outcome {
  return { verdict: "warn", category, reason, ...(affected !== undefined ? { affected } : {}) };
}
// Plain allow with a stated advisory (recoverable-by-design consequences).
function allowAdvisory(category: string, reason: string, affected?: CommandAffectedEntry[]): Outcome {
  return { verdict: "allow", category, reason, ...(affected !== undefined ? { affected } : {}) };
}

/** Operator-facing risk context for an approval-class category (2026-12-23 tier decision). */
export interface ApprovalRiskContext {
  /** One-sentence statement of what the approved command can destroy or change. */
  risk: string;
  /** How the effect is undone, or a plain statement that it is not reversible. */
  reversibility: string;
  /** 2-3 imperative checks the operator performs before approving. */
  verify: string[];
}

// Plain sentences keyed by the classifier categories that reach the ASK tier.
// Reversible categories say how (reflog, re-set value, restartable service);
// irreversible ones say so plainly. No scores, no links.
const approvalRiskContexts: Record<string, ApprovalRiskContext> = {
  file_removal: {
    risk: "Clearing the target erases its content in place; the item remains but its content does not.",
    reversibility: "Cleared file content is not recoverable unless a copy or a Git-tracked version exists.",
    verify: ["Confirm the bound path is the exact item to clear.", "Check no unbacked work lives only in that content.", "Prefer a reviewed exact-file removal when the whole item is expendable."]
  },
  directory_cleanup: {
    risk: "Recursive removal deletes the target directory and everything beneath it in one step.",
    reversibility: "Removed untracked content cannot be restored; Git-tracked files can be restored from the repository.",
    verify: ["List the directory contents and confirm every entry is expendable.", "Confirm the exact bound directory is the intended sweep root.", "Prefer enumerated per-file removal for anything you have not reviewed."]
  },
  git_maintenance: {
    risk: "Rewrites or discards Git history or working-tree state (reset, clean, restore, rebase, stash discard, forced push or reflog removal).",
    reversibility: "Committed states stay recoverable through the reflog until it expires; uncommitted and untracked content is gone once discarded.",
    verify: ["Run git status and confirm what would be discarded or rewritten.", "Note the current HEAD so the reflog window is usable.", "Confirm no stash, worktree or untracked path in scope is still needed."]
  },
  destructive_synchronization: {
    risk: "Mirror or purge synchronization deletes destination files that are absent from the source.",
    reversibility: "Deleted destination content is recoverable only from backups.",
    verify: ["Preview the transfer first (robocopy /L or rsync --dry-run).", "Confirm the destination tree holds nothing unique.", "Verify source and destination are not swapped."]
  },
  storage_destruction: {
    risk: "Destroys filesystem or disk contents (format, wipe, recycle-bin discard); destruction at this level does not keep copies.",
    reversibility: "Destroyed storage content is unrecoverable without an existing backup.",
    verify: ["Confirm the exact device, volume or bin is the intended target.", "Verify a current backup exists outside the destroyed scope.", "Confirm no mounted volume or active session depends on the target."]
  },
  windows_config_registry: {
    risk: "Persists a registry or environment change that survives the session and affects every process that reads it.",
    reversibility: "Re-set the previous value (or re-import a reg export) to undo the change.",
    verify: ["Record the current value or export the key first (reg export).", "Confirm the exact key path, value name and hive.", "Prefer HKCU scope over machine-wide scope when both work."]
  },
  system_administration: {
    risk: "Changes system-wide state: uninstalling packages, terminating processes or reconfiguring services outside any workspace.",
    reversibility: "Packages can be reinstalled, services restarted and processes relaunched; unsaved process state is lost.",
    verify: ["Record the package, process or service being changed so it can be restored.", "Confirm the target is not needed by a running service or session.", "Prefer the least destructive verb available."]
  },
  security_state: {
    risk: "Touches system-critical processes or security software (Defender, firewall, security center); the change can disable protection or destabilize Windows.",
    reversibility: "Reverting the exact setting or restarting the service restores protection, but the unprotected window already happened.",
    verify: ["Verify the exact image, service or unit name before approving.", "Confirm the change is required and scoped as narrowly as possible.", "Plan the explicit revert (re-enable, restart) before approving."]
  },
  protected_state: {
    risk: "The operation targets credential or security-state material (.env, .ssh, .gnupg, .aws, .kube, key material) or reserved runtime state.",
    reversibility: "Deleted or overwritten credential material is not recoverable.",
    verify: ["Confirm the exact target really is expendable.", "Verify no alternate credential copy exists before proceeding.", "Re-check the command for a typo in the target path."]
  },
  unresolved_target: {
    risk: "The command's real targets are dynamic, wildcarded or otherwise unenumerable, so static inspection cannot bound the effect.",
    reversibility: "Unknown targets may include unrecoverable content.",
    verify: ["Enumerate the exact literal targets first and resubmit them.", "Dry-run the expansion (echo, -print, -WhatIf) to see the real set.", "Do not approve a set you have not seen listed."]
  },
  package_cache_pruning: {
    risk: "Discards local package caches or build outputs.",
    reversibility: "Cache contents are re-downloadable; builds may re-fetch and rebuild.",
    verify: ["Confirm offline work does not depend on the cache right now.", "Accept the re-fetch cost on the next build."]
  },
  script_execution: {
    risk: "Runs a script file whose contents are not visible to static command inspection; the script can do anything its interpreter can.",
    reversibility: "Effects depend on the script contents; read the file and keep a copy before running it so it can be reviewed afterwards.",
    verify: ["Read the script file before approving it.", "Confirm the interpreter and any arguments are the intended ones.", "Prefer submitting the script's literal commands when ordinary inspection is enough."]
  }
};

export function approvalRiskContext(category: string): ApprovalRiskContext | undefined {
  return approvalRiskContexts[category];
}

/**
 * Risk context for a compound approval: composed from EVERY approval-class
 * category so the operator sees the full risk surface (`rm .env; rm -rf
 * ./build` describes both the credential target and the recursive sweep).
 * Single-category commands return the table entry unchanged.
 */
export function approvalRiskContextForCategories(categories: readonly string[]): ApprovalRiskContext | undefined {
  const found = [...new Set(categories)]
    .map(category => approvalRiskContexts[category])
    .filter((context): context is ApprovalRiskContext => context !== undefined);
  if (found.length === 0) return undefined;
  if (found.length === 1) return found[0];
  return {
    risk: found.map(context => context.risk).join(" "),
    reversibility: found.map(context => context.reversibility).join(" "),
    verify: found.flatMap(context => context.verify)
  };
}
function redact(text: string): string {
  return redactSensitiveText(text);
}

// Literal, non-dynamic, wildcard-free path words are the only targets that can
// be judged statically; everything else is an unresolved target.
const WILDCARD = /[*?\[\]]/;
function literalWord(word: SafetyWord): boolean {
  return !word.dynamic && !WILDCARD.test(word.text);
}
function wordList(words: readonly SafetyWord[]): string[] {
  return words.map(word => word.text);
}

// Canonical target resolution for non-dynamic literal words only. No PathGuard
// here: containment is the caller's job via its existing guard.resolve at
// execution. workspacePath may be empty when the caller has no invocation cwd;
// resolution is then skipped and reasons carry the literal word.
function resolveTarget(workspacePath: string, word: string): string | null {
  if (!workspacePath) return null;
  try {
    return path.resolve(workspacePath, word);
  } catch {
    return null;
  }
}
function displayTarget(workspacePath: string, word: string): string {
  return redact(resolveTarget(workspacePath, word) ?? word);
}

// Protected-state quick check, following the SAFE_BLOCKED_PATTERNS credential
// precedent (src/bashOps.ts): .env, .ssh, .gnupg, .aws, .kube, credentials,
// id_rsa*, .pem/.pfx/.p12 targets ask with the protected_state category instead
// of riding the ordinary removal tiers (2026-12-23 tier decision).
function isProtectedPathValue(value: string): boolean {
  const lower = value.toLowerCase();
  for (const segment of lower.split(/[\\/]/)) {
    if (segment === ".env" || segment.startsWith(".env.")) return true;
    if (segment === ".ssh" || segment === ".gnupg" || segment === ".aws" || segment === ".kube") return true;
    if (segment.startsWith("id_rsa")) return true;
    if (segment === "credentials" || segment.startsWith("credentials.")) return true;
  }
  return /\.(?:pem|pfx|p12)$/.test(lower);
}
function protectedTarget(workspacePath: string, word: string): boolean {
  if (isProtectedPathValue(word)) return true;
  const resolved = resolveTarget(workspacePath, word);
  return resolved !== null && isProtectedPathValue(resolved);
}

const PROTECTED_REASON =
  "target matches a protected credential or security-state location (.env/.ssh/.gnupg/.aws/.kube/key material); approve only after confirming the exact target and that expendable credential material is intended";

// Shared option/operand splitting for target analysis. Options stop at "--";
// dialect-specific option syntax is handled by the caller-provided predicates.
interface OperandSplit {
  operands: SafetyWord[];
  sawDynamic: boolean;
}
function splitOperands(argv: readonly SafetyWord[], dialect: SafetyDialect, valueOptions: (option: string) => boolean, valueAsOperand = false): OperandSplit {
  const operands: SafetyWord[] = [];
  let sawDynamic = false;
  let endOfOptions = false;
  for (let i = 0; i < argv.length; i++) {
    const word = argv[i];
    if (word.dynamic) sawDynamic = true;
    const text = word.text;
    if (!endOfOptions && dialect === "sh" && /^[A-Za-z_][A-Za-z0-9_]*=/.test(text)) continue;
    if (!endOfOptions && (text === "--")) { endOfOptions = true; continue; }
    const optionLike = dialect === "sh" ? text.startsWith("-") && text !== "-" : dialect === "cmd" ? /^\/[A-Za-z][A-Za-z:]*(?:$|=)/i.test(text) : text.startsWith("-");
    if (!endOfOptions && optionLike) {
      let value: SafetyWord | undefined;
      const attached = dialect === "ps" ? /^-[^:]+:(.*)$/.exec(text) : null;
      if (attached !== null) {
        value = { text: attached[1], dynamic: word.dynamic, quoted: word.quoted };
      } else if (valueOptions(text)) {
        value = argv[i + 1];
        if (value !== undefined) i++;
      }
      if (value !== undefined) {
        if (value.dynamic) sawDynamic = true;
        if (valueAsOperand) operands.push(value); // e.g. Remove-Item -Path <target>
      }
      continue;
    }
    operands.push(word);
  }
  return { operands, sawDynamic };
}

function shRecursive(option: string): boolean {
  // GNU getopt_long resolves any unambiguous long-option prefix, so `--rec`
  // (and every other --r spelling) IS --recursive to the rm that runs it. No
  // other rm long option begins with r, so every --r spelling classifies as
  // recursive; a spelling that errors out costs one unnecessary ask, which is
  // the safe direction.
  if (option.startsWith("--")) return /^--r/i.test(option);
  return /^-[^-]+$/.test(option) && /[rR]/.test(option.slice(1));
}

function analyzeRemoval(context: { exe: string; dialect: SafetyDialect; argv: readonly SafetyWord[]; stdinFed: boolean }, workspacePath: string): Outcome {
  const { exe, dialect, argv } = context;
  if (context.stdinFed) {
    return requireApproval("unresolved_target", "xargs appends unenumerable stdin items to the removal operands; enumerate and verify every item in a reviewed list first");
  }
  if (["clear-item", "clear-content", "clc"].includes(exe)) {
    return requireApproval("file_removal", "raw removal command clears the target item's content in place; cleared file content is not recoverable, so confirm the exact target before approving");
  }
  const isDirectoryForm = exe === "rmdir" || exe === "rd";
  const valueOptions = dialect === "ps" ? (option: string) => /^-(?:p|pa|pat|path|l|li|lit|lite|liter|litera|literpa|literalpath|ps|psp|pspa|pspat|pspath)$/i.test(option) : () => false;
  const split = splitOperands(argv, dialect, valueOptions, dialect === "ps");
  if (split.sawDynamic || split.operands.some(word => word.dynamic)) {
    return requireApproval("unresolved_target", "removal target is dynamic; enumerate the exact literal target first and confirm it before approving");
  }
  // An operand containing {} is either a find -exec/-execdir placeholder —
  // where the real target set is every match, unenumerable — or a literal
  // name no concrete path can have; either way the exact target is unknown.
  if (split.operands.some(word => word.text.includes("{}"))) {
    return requireApproval("unresolved_target", "removal operand {} is an unenumerable placeholder (find -exec substitutes every match for it); state the exact literal target first");
  }
  // Recursive sweeps without prior enumeration cannot be bounded statically;
  // they ask instead of hard-denying (2026-12-23 tier decision).
  for (const word of argv) {
    const text = word.text;
    if (dialect === "sh" && text.startsWith("-") && shRecursive(text)) {
      return requireApproval("directory_cleanup", "recursive directory removal deletes everything under the target; list the contents first and confirm the exact directory before approving");
    }
    if (dialect === "ps" && /^-(?:r|re|rec|recu|recur|recurse)(?::\S+)?$/i.test(text)) {
      return requireApproval("directory_cleanup", "recursive Remove-Item deletes everything under the target; list the contents first and confirm the exact directory before approving");
    }
    if (dialect === "cmd" && /^\/s(?:[a-z0-9:]*)?$/i.test(text)) {
      return requireApproval("directory_cleanup", "recursive rd/del deletes everything under the target; list the contents first and confirm the exact directory before approving");
    }
    if (dialect === "ps" && /^-(?:fi|filter|inc|include|exc|exclude)(?::\S+)?$/i.test(text)) {
      return requireApproval("unresolved_target", "pattern-based removal selects an unenumerable target set; enumerate the exact files first");
    }
    if (dialect === "sh" && exe === "rmdir" && /^-[^-]*p/.test(text)) {
      return requireApproval("unresolved_target", "rmdir -p removes parent directories as well; remove one exact empty directory at a time");
    }
  }
  if (split.operands.length === 0) {
    return requireApproval("unresolved_target", "removal has no enumerable literal target; state the exact target explicitly");
  }
  if (split.operands.length > 1) {
    return requireApproval("unresolved_target", "multiple removal targets cannot be approved as a set; remove one exact target at a time");
  }
  const operand = split.operands[0];
  if (!literalWord(operand)) {
    return requireApproval("unresolved_target", "removal target is a wildcard pattern; enumerate the exact literal target first");
  }
  if (protectedTarget(workspacePath, operand.text)) {
    return requireApproval("protected_state", PROTECTED_REASON);
  }
  // A registry-drive operand is not a filesystem path: binding it as a path
  // would make approval creation resolve `<cwd>\HKLM:\...` and refuse. Display
  // binding keeps the word visible on the confirmation page (2026-12-27 audit
  // round 3 review).
  const affected = REGISTRY_PATH.test(operand.text) ? displayWords(operand.text) : pathWords(operand.text);
  if (isDirectoryForm) {
    const kind = dialect === "sh" ? "non-recursive empty-directory removal" : "non-recursive directory removal";
    return allowAdvisory(
      "directory_cleanup",
      `${kind} of ${displayTarget(workspacePath, operand.text)}; the command fails harmlessly while the directory still contains entries — verify the removed directory was empty and intended`,
      affected
    );
  }
  return allowAdvisory(
    "file_removal",
    `single exact removal of ${displayTarget(workspacePath, operand.text)} — confirm the removed path was the intended exact file (Git-tracked content stays recoverable, untracked content does not)`,
    affected
  );
}

function analyzeGit(context: { sub: string; rest: readonly SafetyWord[] }, workspacePath: string): Outcome {
  const { sub, rest } = context;
  const category = "git_maintenance";
  if (sub === "reset") {
    return warn(
      category,
      "git reset discards uncommitted working-tree changes under --hard, and they are lost; committed states stay recoverable through the reflog until it expires"
    );
  }
  if (["rebase", "filter-branch", "filter-repo"].includes(sub)) {
    return requireApproval(category, "history or working-tree rewriting Git operation; rewritten commits leave the reflog window unusable, so verify the branch and range before approving");
  }
  if (sub === "push") {
    // Reached only through the force/deletion/mirror deny site in the safety
    // inspector; ordinary pushes never produce a denial event.
    return requireApproval(category, "force, deletion or mirror push rewrites or removes remote history; recoverable only from the remote's own backups, so verify the remote and refspec before approving");
  }
  if (sub === "reflog") {
    return requireApproval(category, "reflog expire/delete/drop discards recovery entries; after the next prune the affected commits are unreachable and unrecoverable, so verify the expiry scope before approving");
  }
  if (sub === "clean") {
    const texts = wordList(rest);
    // Short clusters carrying -x/-X (e.g. -x, -fx, -fdx, -X): ignored-file sweeps
    // reach outside the tracked tree and cannot be bounded by a pathspec alone.
    if (texts.some(v => /^-[^-]*x/i.test(v))) {
      return requireApproval(category, "git clean sweeps that include ignored files cannot be bounded by a pathspec alone; verify the sweep scope before approving");
    }
    const split = splitOperands(rest, "sh", option => ["-e", "--exclude", "--pathspec-from-file"].includes(option));
    const pathspecs = split.operands;
    if (pathspecs.length === 0 || pathspecs.some(word => !literalWord(word))) {
      return requireApproval(category, "destructive Git clean without an exact literal pathspec cannot be bounded; verify the exact pathspec before approving");
    }
    if (pathspecs.some(word => protectedTarget(workspacePath, word.text))) {
      return requireApproval("protected_state", PROTECTED_REASON);
    }
    return requireApproval(
      category,
      `git clean deletes untracked files under the exact pathspec ${pathspecs.map(word => displayTarget(workspacePath, word.text)).join(", ")}; untracked content has no Git recovery, so confirm the sweep is intended`,
      pathWords(...pathspecs.map(word => word.text))
    );
  }
  if (sub === "branch") {
    return warn(category, "forced branch deletion; deleted branch commits stay reflog-reachable until expiry — recover them with git reflog before it expires");
  }
  if (sub === "commit") {
    return warn(category, "commit --amend replaces the tip commit; the original stays reachable via ORIG_HEAD and the reflog");
  }
  if (sub === "checkout" || sub === "switch") {
    return requireApproval(
      category,
      "discarded-uncommitted-changes risk: forced checkout/switch or pathspec checkout discards uncommitted working-tree changes, which are unrecoverable once discarded"
    );
  }
  if (sub === "restore") {
    // -s/--source consume the next word as the source ref, never a pathspec.
    const split = splitOperands(rest, "sh", option => ["-s", "--source"].includes(option));
    const pathspecs = split.operands;
    if (split.sawDynamic || pathspecs.length === 0 || pathspecs.some(word => !literalWord(word))) {
      return requireApproval(category, "working-tree Git restore with an unresolved pathspec cannot be bounded; verify the exact pathspec before approving");
    }
    if (pathspecs.some(word => protectedTarget(workspacePath, word.text))) {
      return requireApproval("protected_state", PROTECTED_REASON);
    }
    return requireApproval(
      category,
      `working-tree restore discards uncommitted changes to ${pathspecs.map(word => displayTarget(workspacePath, word.text)).join(", ")}; the discarded content is unrecoverable once overwritten`,
      pathWords(...pathspecs.map(word => word.text))
    );
  }
  if (sub === "rm") {
    const split = splitOperands(rest, "sh", option => false);
    if (split.operands.length === 0 || split.operands.some(word => !literalWord(word))) {
      return requireApproval(category, "working-tree Git removal with an unresolved pathspec cannot be bounded; verify the exact pathspec before approving");
    }
    if (split.operands.some(word => protectedTarget(workspacePath, word.text))) {
      return requireApproval("protected_state", PROTECTED_REASON);
    }
    return requireApproval(category, "git rm removes tracked files from the index and worktree; deletions stay recoverable via Git while the history holds", pathWords(...split.operands.map(word => word.text)));
  }
  if (sub === "stash") {
    const actions = wordList(rest).filter(v => ["clear", "drop", "pop"].includes(v));
    if (actions.includes("clear")) return requireApproval(category, "git stash clear destroys every stash at once; stashes are unrecoverable after clearing, so confirm no needed stash remains before approving");
    if (actions.includes("pop")) return requireApproval(category, "Git stash discard or pop; a conflicting pop drops the stash entry, so confirm the stash is expendable before approving");
    return warn(category, "drops a single stash; the stash commit stays recoverable via its SHA until gc prunes it");
  }
  if (sub === "worktree") {
    return warn(category, "worktree removal or prune; remove refuses dirty worktrees unless forced, prune clears administrative metadata only — verify the worktree path is expendable");
  }
  if (sub === "tag") {
    return warn(category, "forced or deleted tag; the previous tag object stays locally reflog-reachable until expiry");
  }
  return requireApproval(category, "unresolved Git operation; inspect the intended subcommand and resubmit a bounded, enumerable form before approving");
}

function analyzeSync(context: { exe: string; argv: readonly SafetyWord[] }, workspacePath: string): Outcome {
  const { exe, argv } = context;
  const optionLike = (text: string) => exe === "robocopy" ? /^\/[A-Za-z]/.test(text) : text.startsWith("-");
  // rsync's getopt binds value-taking options (the shared RSYNC_VALUE_SHORT
  // set and the exact unattached long-option table) to the rest of their
  // cluster or the next token; a bound value is never a transfer operand.
  // A long option outside both exact sets binds its follower exactly like
  // the inspector's dry-run scan does, so the two walks implement one
  // binding model and cannot disagree (an unknown spelling errors out at
  // rsync anyway; on a prefix-matching build the binding is the true parse).
  const operands: SafetyWord[] = [];
  let endOfOptions = false;
  for (let i = 0; i < argv.length; i++) {
    const text = argv[i].text;
    if (endOfOptions) { operands.push(argv[i]); continue; }
    // A bare `--` reached as its own token is the end-of-options terminator:
    // popt never treats it as an unknown long, and every following token is a
    // transfer operand (a value option still consumes it as a VALUE via the
    // bound-consumption branches above, matching the dry-run scan's slice).
    if (exe !== "robocopy" && text === "--") { endOfOptions = true; continue; }
    if (exe !== "robocopy" && isRsyncValueLong(text) && i + 1 < argv.length) { i++; continue; }
    if (exe !== "robocopy" && text.startsWith("--") && !text.includes("=") &&
        !RSYNC_FLAG_LONG.has(text.slice(2)) && i + 1 < argv.length) { i++; continue; }
    if (exe !== "robocopy" && /^-[a-z@]+$/i.test(text)) {
      const body = text.slice(1);
      const valueIndex = [...body].findIndex(ch => RSYNC_VALUE_SHORT.has(ch));
      if (valueIndex !== -1) {
        if (valueIndex === body.length - 1 && i + 1 < argv.length) i++;
        continue;
      }
      continue;
    }
    if (!optionLike(text)) operands.push(argv[i]);
  }
  if (operands.length !== 2 || operands.some(word => word.dynamic || !literalWord(word))) {
    return requireApproval("unresolved_target", "destructive synchronization needs exactly two literal wildcard-free operands (source and destination); enumerate the exact source and destination before approving");
  }
  if (operands.some(word => protectedTarget(workspacePath, word.text))) {
    return requireApproval("protected_state", PROTECTED_REASON);
  }
  return warn(
    "destructive_synchronization",
    `mirror/purge synchronization from ${displayTarget(workspacePath, operands[0].text)} to ${displayTarget(workspacePath, operands[1].text)} deletes destination files absent from the source; recoverable only from backups — preview the set first (robocopy /L or rsync --dry-run)`,
    pathWords(operands[0].text, operands[1].text)
  );
}

// Denial events observed inside nested payload/substitution inspection never
// reach this function (denyOrRecord refuses continuation), so every event here
// is a top-level, enumerable candidate.
function analyzeDenial(event: SafetyDenialEvent, workspacePath: string): Outcome {
  const context = event.context;
  if (!context) return hardDeny(blockedCategory(event.reason), event.reason);
  switch (context.kind) {
    case "removal": return analyzeRemoval(context, workspacePath);
    case "git": return analyzeGit(context, workspacePath);
    case "sync": return analyzeSync(context, workspacePath);
    case "recycle_bin":
      return requireApproval("storage_destruction", "Clear-RecycleBin permanently discards recycle-bin contents; the discarding is irreversible, so confirm nothing needed remains in the Recycle Bin", displayWords("the Recycle Bin contents"));
    case "storage_destruction":
      return requireApproval("storage_destruction", "storage operation destroys filesystem or disk contents (format, wipe, partition or shadow-copy removal); destroyed data is unrecoverable without an existing backup, so verify the exact device or volume and confirm a current backup before approving");
    case "variable_mutation":
      return context.scope === "reserved"
        ? requireApproval("protected_state", "reserved PowerShell variable mutation would overwrite session or runtime state the shell depends on (e.g. $error, $args, $pid); restate the operation with a custom variable name")
        : requireApproval("unresolved_target", "PowerShell variable mutation target is dynamic or a wildcard; name the exact literal variable first");
    case "opaque_file_delete":
      return requireApproval("unresolved_target", "direct PowerShell filesystem deletion bypasses enumerable operands; state the exact literal file path in a reviewed removal instead");
    case "find_deletion":
      return requireApproval("unresolved_target", "find -delete removes every matched path without enumeration; dry-run the same predicate with -print first and verify the match set before approving");
    case "dynamic_evaluation":
      return requireApproval("unresolved_target", "dynamic shell evaluation executes a value computed at runtime; inspect the resolved payload and submit the literal command instead");
    case "encoded_command":
      return requireApproval("unresolved_target", "encoded PowerShell command hides its payload from inspection; decode the payload and submit the readable command instead");
    case "stdin_command":
      return requireApproval("unresolved_target", "the shell reads this command from standard input, so the payload never appears in argv and cannot be inspected; submit the literal command text instead");
    case "env_split":
      return requireApproval("unresolved_target", "env split-string builds a command from an opaque runtime string; submit the literal command with explicit arguments instead");
    case "elevated_quoted_payload":
      return requireApproval("system_administration", "the elevated command line is a quoted string this inspection cannot see inside (the same boundary as Start-Process -Verb RunAs); submit the exact payload for review before approving elevation");
    case "dynamic_invocation":
      return requireApproval("unresolved_target", "PowerShell call-operator invocation resolves a command dynamically at runtime; submit the literal command instead");
  }
}

function blockedCategory(reason: string): string {
  if (reason === "potentially destructive storage operation" ||
      reason === "raw write to a device or volume via dd of=" ||
      reason === "destructive synchronization" ||
      reason === "destructive synchronization or move") return "storage_destruction";
  if (/git/i.test(reason)) return "git_maintenance";
  if (/reserved PowerShell variable/i.test(reason)) return "protected_state";
  if (["raw removal command", "direct PowerShell filesystem deletion", "raw find deletion"].includes(reason)) return "unresolved_target";
  return "unresolved_target";
}

const WINDOWS_SYSTEM_IMAGES = /^(?:csrss|wininit|winlogon|services|lsass|smss|svchost|registry|dwm|system|memory compression)(?:\.exe)?$/i;
const WINDOWS_SECURITY_SERVICES = /^(?:windefend|securityhealthservice|mpssvc|wscsvc|wdboot|wdfilter)(?:\.exe)?$/i;
// Update-delivery chain (2026-12-27 operator decision 1): malware disables
// these to starve OS patches and the Defender signature channel (MITRE
// T1562.001; observed in the Tengu and Saked chains). Persistence-class verbs
// on them ask; transient stops stay at the warn tier. WaaSMedicSvc is included
// for intent even though SCM launch protection makes direct config changes
// fail — the practical route is a machine-hive registry write, which already
// asks through the machine-hive rule.
const UPDATE_DELIVERY_SERVICES = /^(?:wuauserv|usosvc|dosvc|bits|waasmedicsvc)(?:\.exe)?$/i;
const LINUX_SECURITY_UNITS = /^(?:firewalld|ufw|apparmor|auditd|clamav-daemon|freshclam|crowdsec)(?:\.service)?$/i;
const REGISTRY_ROOT = /^(?:hk(?:lm|cu|cr|u|cc)|hkey_(?:local_machine|current_user|classes_root|users|current_config))$/i;
const REGISTRY_PATH = /^(?:hk(?:lm|cu|cr|u|cc):|hkey_[a-z_]+:|(?:microsoft\.powershell\.core\\)?registry::hkey_[a-z_]+)/i;

// Collect PowerShell target candidates: the values of the named parameters in
// `names` (attached `-Name:value` or the following token) plus every bare
// positional. Values of OTHER parameters are over-inclusive candidates — the
// security tiers choose by content, and MISSING a real target is the
// dangerous direction (named parameters may legally precede positionals).
function psParameterTargets(args: readonly string[], named: readonly string[]): string[] {
  const targets: string[] = [];
  const lower = new Set(named.map(name => name.toLowerCase()));
  const push = (value: string): void => {
    for (const part of value.split(",")) {
      const trimmed = part.trim();
      if (trimmed) targets.push(trimmed);
    }
  };
  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    if (!arg.startsWith("-")) { push(arg); continue; }
    const colon = arg.indexOf(":");
    if (colon > 1 && lower.has(arg.slice(0, colon).toLowerCase())) { push(arg.slice(colon + 1)); continue; }
    const flag = arg.toLowerCase();
    if (lower.has(flag) && args[i + 1] !== undefined && !args[i + 1].startsWith("-")) push(args[++i]);
  }
  return targets;
}

// Parameter classes for the PowerShell service cmdlets (WinPS 5.1 and
// PowerShell 7 agree on these surfaces). Prefix abbreviations resolve only
// when every possible expansion shares one class; an ambiguous or unknown
// stem subtracts nothing, so the affected preview can never drop a name it
// cannot prove is a parameter value (audit round 5 Low).
const SERVICE_CMDLET_PARAMS = [
  "name", "displayname", "servicename",
  "force", "nowait", "passthru", "whatif", "confirm", "verbose", "debug",
  "inputobject", "include", "exclude", "description", "startuptype",
  "securitydescriptorsddl", "erroraction", "warningaction", "informationaction",
  "errorvariable", "warningvariable", "informationvariable", "outvariable",
  "outbuffer", "pipelinevariable"
];
function serviceCmdletParamClass(stem: string): "target" | "switch" | "value" | null {
  const bare = stem.replace(/^-{1,2}/, "").toLowerCase();
  const isTarget = (name: string) => /^(?:name|displayname|servicename)$/.test(name);
  const isSwitch = (name: string) => /^(?:force|nowait|passthru|whatif|confirm|verbose|debug)$/.test(name);
  if (isTarget(bare)) return "target";
  if (isSwitch(bare)) return "switch";
  if (/^(?:inputobject|include|exclude|description|startuptype|securitydescriptorsddl|erroraction|warningaction|informationaction|errorvariable|warningvariable|informationvariable|outvariable|outbuffer|pipelinevariable)$/.test(bare)) return "value";
  const expansions = SERVICE_CMDLET_PARAMS.filter(name => name.startsWith(bare));
  if (expansions.length > 0 && expansions.every(isTarget)) return "target";
  if (expansions.length > 0 && expansions.every(isSwitch)) return "switch";
  if (expansions.length > 0 && expansions.every(name => /^(?:inputobject|include|exclude|description|startuptype|securitydescriptorsddl|erroraction|warningaction|informationaction|errorvariable|warningvariable|informationvariable|outvariable|outbuffer|pipelinevariable)$/.test(name))) return "value";
  return null;
}
// Values of non-target named parameters (e.g. -StartupType Disabled): removed
// from the affected preview but never from tier matching, and a security- or
// update-delivery-matched name is always kept.
function psServiceParameterValues(args: readonly string[]): Set<string> {
  const values = new Set<string>();
  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    if (!arg.startsWith("-") || arg === "-") continue;
    const colon = arg.indexOf(":");
    if (colon > 1) {
      if (serviceCmdletParamClass(arg.slice(0, colon)) === "value") values.add(arg.slice(colon + 1));
      continue;
    }
    if (serviceCmdletParamClass(arg) === "value" && args[i + 1] !== undefined && !args[i + 1].startsWith("-")) values.add(args[++i]);
  }
  return values;
}
// The requested startup type (-StartupType <value> or -StartupType:<value>)
// names the requested change in the approval reason instead of a generic
// "startup configuration" sentence (audit round 5 Low).
function psServiceStartupType(args: readonly string[]): string | undefined {
  for (let i = 0; i < args.length; i++) {
    const attached = /^-(?:st|sta|star|start|startu|startup|startupt|startupty|startuptyp|startuptype)(?::(.+))?$/i.exec(args[i]);
    if (attached) {
      if (attached[1] !== undefined) return attached[1];
      if (args[i + 1] !== undefined && !args[i + 1].startsWith("-")) return args[++i];
    }
  }
  return undefined;
}

// schtasks names its task with `/tn <name>` or the attached `/tn:<name>` form;
// the same `/x value` and `/x:value` shapes carry the verb's other operands.
function schtasksTaskName(args: readonly string[]): string | undefined {
  for (let i = 0; i < args.length; i++) {
    const attached = /^\/{1,2}tn(?::\s*(.+))?$/i.exec(args[i]);
    if (attached) {
      if (attached[1] !== undefined) return attached[1];
      if (args[i + 1] !== undefined && !args[i + 1].startsWith("-")) return args[++i];
    }
  }
  return undefined;
}

// Reads naturally on the approval page for every service-cmdlet verb.
function serviceVerbLabel(exe: string): string {
  switch (exe) {
    case "stop-service": return "stops";
    case "restart-service": return "restarts";
    case "suspend-service": return "pauses";
    case "resume-service": return "resumes";
    default: return "reconfigures";
  }
}

// Detection of approval- and denial-class commands that today pass with at most
// an advisory. Applied to every parsed invocation, nested payloads included, so
// a hidden approval-class command cannot ride inside a shell wrapper.
function detectInvocation(invocation: SafetyCommandInvocation, workspacePath: string, scriptApproval = false): Outcome | null {
  const { exe, argv, dialect } = invocation;
  const args = wordList(argv);
  const dynamicArg = argv.some(word => word.dynamic);
  // Package/cache pruning (recoverable by design): plain allow with a stated
  // advisory (2026-12-23 tier decision).
  if (exe === "npm" && args[0] === "cache" && args[1] === "clean") {
    return allowAdvisory("package_cache_pruning", "npm cache clean discards the local package cache; cache contents are re-downloadable and builds may re-fetch them", displayWords("the local npm package cache"));
  }
  if (exe === "pnpm" && args[0] === "store" && args[1] === "prune") {
    return allowAdvisory("package_cache_pruning", "pnpm store prune discards unreferenced packages from the local store; installs refill it", displayWords("the local pnpm store"));
  }
  if (exe === "cargo" && args[0] === "clean") {
    return allowAdvisory("package_cache_pruning", "cargo clean deletes the target build directory; it rebuilds from source", pathWords("./target"));
  }
  if ((exe === "pip" || exe === "pip3") && args[0] === "cache" && args[1] === "purge") {
    return allowAdvisory("package_cache_pruning", "pip cache purge discards the local wheel cache; reinstalling refills it", displayWords("the local pip wheel cache"));
  }
  // Global/system package uninstall mutates state outside any workspace;
  // recorded versions make it re-installable, so it asks instead of blocking.
  if (["npm", "pnpm", "yarn", "bun"].includes(exe) && ["uninstall", "remove", "rm", "un"].includes(args[0]) &&
      args.some(arg => arg === "-g" || arg === "--global")) {
    return requireApproval("system_administration", "global package uninstall mutates system-wide state outside the workspace; record the installed version first so it can be reinstalled");
  }
  // yarn spells its global scope positionally: `yarn global remove <pkg>`.
  if (exe === "yarn" && args[0] === "global" && ["remove", "uninstall"].includes(args[1] ?? "")) {
    return requireApproval("system_administration", "global package uninstall mutates system-wide state outside the workspace; record the installed version first so it can be reinstalled");
  }
  if (["apt", "apt-get", "dnf", "yum", "pacman", "brew"].includes(exe) &&
      ["remove", "uninstall", "erase", "purge", "autoremove"].includes(args[0] ?? "")) {
    return requireApproval("system_administration", "system package uninstall mutates system-wide state outside the workspace; record the package and version first so it can be reinstalled");
  }
  // The same consequence class for the Windows and remaining Linux managers
  // (audit round: these families previously slipped to the generic allow).
  // Verbs match case-insensitively (winget/choco verb parsing is
  // case-insensitive on Windows), and zypper's grammar puts global options
  // before the command (`zypper --non-interactive remove …`), so its verb is
  // the first non-option token.
  if (["winget", "choco", "scoop", "snap"].includes(exe) &&
      ["remove", "uninstall", "rm", "del"].includes((args[0] ?? "").toLowerCase())) {
    return requireApproval("system_administration", "system package uninstall mutates system-wide state outside the workspace; record the package and version first so it can be reinstalled");
  }
  if (exe === "zypper") {
    const verb = args.find(arg => !arg.startsWith("-"));
    if (verb && ["remove", "rm", "uninstall"].includes(verb.toLowerCase())) {
      return requireApproval("system_administration", "system package uninstall mutates system-wide state outside the workspace; record the package and version first so it can be reinstalled");
    }
  }
  if (exe === "dpkg" && ["-r", "--remove", "--purge", "-P"].includes(args[0] ?? "")) {
    return requireApproval("system_administration", "system package uninstall mutates system-wide state outside the workspace; record the package and version first so it can be reinstalled");
  }
  if (exe === "rpm" && (["-e", "--erase"].includes(args[0] ?? "") || /^-[^-]*e/i.test(args[0] ?? ""))) {
    return requireApproval("system_administration", "system package uninstall mutates system-wide state outside the workspace; record the package and version first so it can be reinstalled");
  }
  if (exe === "apk" && args[0] === "del") {
    return requireApproval("system_administration", "system package uninstall mutates system-wide state outside the workspace; record the package and version first so it can be reinstalled");
  }
  if (exe === "msiexec" && args.some(arg => /^[-\/](?:x|uninstall)$/i.test(arg))) {
    return requireApproval("system_administration", "msiexec uninstall removes an installed product system-wide; record the product and version first so it can be reinstalled");
  }
  // Language-toolchain uninstalls usually target the active environment
  // (venv, gemset, cargo home): routine but state-changing, so they run with
  // a nonblocking double-check warning instead of a silent allow.
  if (["pip", "pip3", "conda", "gem", "cargo"].includes(exe) && ["uninstall", "remove"].includes(args[0] ?? "")) {
    return warn("system_administration", `uninstalls a ${exe} package from its active environment; reinstall the package to restore it`, displayWords(...args.slice(1).filter(arg => !arg.startsWith("-"))));
  }
  // Opt-in script-file execution gate (2026-12-28 operator decision, default
  // off via scriptExecutionApprovalEnabled): a shell head that runs a script
  // FILE asks instead of riding the custom_script advisory. Payload forms
  // (-Command, -c) keep their own inspection, interpreter heads without a
  // script operand (interactive sessions) stay advisory, and the rule is
  // dialect-invariant like every classification rule.
  if (scriptApproval && (exe === "powershell" || exe === "pwsh" || ["bash", "sh", "dash", "zsh", "ksh"].includes(exe))) {
    const ask = (script: string) => requireApproval("script_execution",
      `runs the script file ${script} through ${exe}; the script's effects are not visible to static command inspection, so read the script before approving`,
      displayWords(script));
    // A bare PowerShell positional may also be a command ("powershell
    // Get-Process"), so the ask names the operand instead of asserting a
    // script file — still an ask (safe over-tier).
    const positionalAsk = (operand: string) => requireApproval("script_execution",
      `has ${exe} execute the operand ${operand} directly — PowerShell treats it as a script file or command; its effects are not visible to static command inspection, so review it before approving`,
      displayWords(operand));
    if (exe === "powershell" || exe === "pwsh") {
      // Documented CLI parameter classes; a prefix resolves only when every
      // expansion shares one class. Unknown or ambiguous spellings consume
      // nothing, so an unrecognized `-x` never hides the script operand —
      // asking is the safe direction for this opt-in gate.
      const psParamClass = (stem: string): "value" | "switch" | null => {
        const classes: Record<string, "value" | "switch"> = {
          executionpolicy: "value", ep: "value", psconsolefile: "value", inputformat: "value", outputformat: "value", windowstyle: "value",
          version: "value", workingdirectory: "value", configurationname: "value", settingsfile: "value",
          file: "value", command: "value", encodedcommand: "value",
          noprofile: "switch", nologo: "switch", noninteractive: "switch", sta: "switch",
          mta: "switch", noexit: "switch", login: "switch", help: "switch"
        };
        const bare = stem.replace(/^-{1,2}/, "").toLowerCase();
        if (classes[bare] !== undefined) return classes[bare];
        const expansions = Object.keys(classes).filter(name => name.startsWith(bare));
        if (expansions.length === 0) return null;
        const expanded = new Set(expansions.map(name => classes[name]));
        return expanded.size === 1 ? [...expanded][0] : null;
      };
      let script: string | undefined;
      for (let i = 0; i < args.length; i++) {
        const arg = args[i];
        // PowerShell treats the first positional as the command to run and the
        // rest as its arguments, so the walk stops there (the ask names the
        // executing operand, not one of its arguments).
        if (!arg.startsWith("-") || arg === "-") { if (arg !== "-") script = arg; break; }
        // A payload spelling reached BEFORE any script entry (-File token or
        // positional operand) owns the rest of the command line — the host
        // consumes it as -Command/-EncodedCommand text — so the gate stays
        // out and the payload inspection rules apply. After a script entry
        // the same spelling is only a script argument (the host runs the
        // script), and the walk has already returned its ask by then
        // (round-3 review: the positional entry counts like `-File`).
        if (/^-(?:c|co|com|comm|comma|comman|command|commandwithargs|cwa|e|ec|en|enc|enco|encod|encode|encoded|encodedc|encodedco|encodedcom|encodedcomm|encodedcomma|encodedcomman|encodedcommand)$/i.test(arg)) return null;
        const colon = arg.indexOf(":");
        const stem = colon > 1 ? arg.slice(0, colon) : arg;
        if (/^-(?:f|fi|fil|file)$/i.test(stem)) {
          const stdinAsk = () => requireApproval("unresolved_target", "the host reads the script from standard input, so the payload never appears in argv and cannot be inspected; submit the literal script contents instead");
          if (colon > 1) {
            const value = arg.slice(colon + 1);
            // `-File -` reads the script from standard input: the payload never
            // appears in argv, so it asks like the other opaque payloads.
            if (value === "-") return stdinAsk();
            if (value) return ask(value);
          } else if (args[i + 1] !== undefined) {
            // The host binds the next token as the -File value unconditionally
            // (probe: `Processing -File '-NonInteractive' failed because the
            // file does not have a '.ps1' extension`), dash prefix or not;
            // only the exact `-` value reads standard input.
            const value = args[++i];
            if (value === "-") return stdinAsk();
            return ask(value);
          }
          continue;
        }
        if (colon === -1 && psParamClass(stem) === "value" && args[i + 1] !== undefined && !args[i + 1].startsWith("-")) i++;
      }
      if (script !== undefined) return positionalAsk(script);
      return null;
    }
    // POSIX shells: only the exact `-o`/`--rcfile`/`--init-file` spellings
    // consume a follower (--rcfile shapes interactive shells and is left
    // unbound otherwise — an unbound spelling can only over-ask, never hide
    // the operand). An unknown spelling never consumes anything, so it
    // cannot hide the script operand from the ask. A payload spelling before
    // the script operand (or `--`) owns the shell; after it, the spelling is
    // a script argument (round-3 review — mirrors the PowerShell rule).
    const consumed = new Set<number>();
    let firstScriptEntry = -1;
    for (let i = 0; i < args.length; i++) {
      const arg = args[i];
      // bash documents `-` as equivalent to `--`: both end the options and
      // the following token is the script file (host-confirmed: `bash -
      // deploy.sh` runs the script).
      if (arg === "--" || arg === "-") { firstScriptEntry = i + 1 < args.length ? i + 1 : -1; break; }
      if (!arg.startsWith("-") && !arg.startsWith("+")) { firstScriptEntry = i; break; }
      if (shInvokingOptionConsumesFollower(arg) && (arg === "--rcfile" || arg === "--init-file" || (args[i + 1] !== undefined && !args[i + 1].startsWith("-")))) { consumed.add(i + 1); i++; }
    }
    // A consumed position (an invoking option's value, e.g. the `-c` inside
    // `bash --rcfile -c deploy.sh`) is never a payload carrier — the host
    // binds it as the option's value and runs the script entry (round-10
    // review).
    const payloadIndex = args.findIndex((arg, idx) => /^-[a-zA-Z]*c[a-zA-Z]*$/.test(arg) && !consumed.has(idx));
    if (payloadIndex !== -1 && (firstScriptEntry === -1 || payloadIndex < firstScriptEntry)) return null;
    let script: string | undefined;
    let rcfileCandidate: string | undefined;
    for (let i = 0; i < args.length; i++) {
      const arg = args[i];
      // `-` and `--` end the options: the next token is the script name even
      // when it is dash-leading (the dash-leading filename is trivially
      // creatable).
      if (arg === "-" || arg === "--") {
        const next = args[i + 1];
        if (next !== undefined && next !== "-") script = next;
        break;
      }
      if (!arg.startsWith("-") && !arg.startsWith("+")) { script = arg; break; }
      // An rcfile value is the file an INTERACTIVE shell sources — the ask
      // falls back to it only when no always-executed script operand follows
      // (`bash -i --rcfile x.sh` asks x.sh; `bash --rcfile x.sh deploy.sh`
      // asks deploy.sh, the script the host actually runs).
      const rcfile = /^--(?:rcfile|init-file)=(.+)$/.exec(arg);
      if (rcfile) rcfileCandidate ??= rcfile[1];
      if (shInvokingOptionConsumesFollower(arg)) {
        const unconditional = arg === "--rcfile" || arg === "--init-file";
        if (args[i + 1] !== undefined && (unconditional || !args[i + 1].startsWith("-"))) {
          if (unconditional) rcfileCandidate ??= args[++i];
          else i++;
        }
        continue;
      }
    }
    if (script !== undefined) return ask(script);
    if (rcfileCandidate !== undefined) return ask(rcfileCandidate);
    return null;
  }
  // Windows registry and persisted configuration.
  if (exe === "reg") {
    const verb = args[0]?.toLowerCase();
    if (verb === "add" || verb === "delete" || verb === "restore" || verb === "load" || verb === "unload") {
      const keyName = args[1] ?? "";
      const root = keyName.split(/[\\/]/)[0] ?? "";
      if (!keyName || dynamicArg || argv[1]?.dynamic) return requireApproval("unresolved_target", "registry mutation with an unresolved root key; resolve the literal hive name first");
      if (/^\\\\/.test(keyName)) return requireApproval("windows_config_registry", "remote-registry mutation targets a machine outside this one; verify the intended host and hive before approving", displayWords(keyName));
      // reg restore and reg load apply the contents of a hive file to the key —
      // the same import semantics that make `reg import` ask — so they ask for
      // every hive instead of riding the value-change warning (release review
      // F7, 2026-12-28).
      if ((verb === "restore" || verb === "load") && /^(?:hkcu|hkey_current_user)$/i.test(root)) {
        return requireApproval("windows_config_registry", `registry ${verb} applies the contents of a hive file to an HKCU key; review the file's contents and export the affected key before approving`, displayWords(keyName));
      }
      if (/^(?:hkcu|hkey_current_user)$/i.test(root)) {
        return warn("windows_config_registry", "HKCU registry change; export the key first (reg export) so it can be reverted by re-importing the exported file", displayWords(keyName));
      }
      if (REGISTRY_ROOT.test(root)) {
        return requireApproval("windows_config_registry", "machine-wide registry hive mutation affects every user of this machine; export the key first and confirm the exact key path before approving", displayWords(keyName));
      }
      return requireApproval("unresolved_target", "unresolved registry root key; resolve the literal hive name first");
    }
    // reg copy mutates BOTH keys; the tier follows the more severe side, so a
    // machine-wide or remote destination never rides on an HKCU source.
    if (verb === "copy") {
      const source = args[1] ?? "";
      const destination = args[2] ?? "";
      if (!source || !destination || dynamicArg || argv[1]?.dynamic || argv[2]?.dynamic) {
        return requireApproval("unresolved_target", "registry copy with an unresolved key path; name the exact literal source and destination keys");
      }
      const keys = [source, destination];
      if (keys.some(key => /^\\\\/.test(key))) {
        return requireApproval("windows_config_registry", "remote-registry copy targets a machine outside this one; verify the intended host and hives before approving", displayWords(...keys));
      }
      if (keys.some(key => {
        const root = key.split(/[\\/]/)[0] ?? "";
        return REGISTRY_ROOT.test(root) && !/^(?:hkcu|hkey_current_user)$/i.test(root);
      })) {
        return requireApproval("windows_config_registry", "machine-wide registry copy affects every user of this machine; export both keys first and confirm the exact key paths before approving", displayWords(...keys));
      }
      // Only keys that resolve to HKCU on BOTH sides may ride the nonblocking
      // warning. Anything unresolvable (e.g. a shell-escape-stripped token
      // like `HKCUSoftwareaudit_demo`) must ask — executing an unknown-shape
      // registry copy on a warning is the dangerous direction.
      if (keys.every(key => /^(?:hkcu|hkey_current_user)$/i.test(key.split(/[\\/]/)[0] ?? ""))) {
        return warn("windows_config_registry", "HKCU registry copy; export both keys first (reg export) so the copy can be reverted by re-importing", displayWords(...keys));
      }
      return requireApproval("unresolved_target", "registry copy with unresolved key paths; name the exact literal source and destination keys (quote backslashes in shell commands so the hive names survive)");
    }
    // reg import applies every change recorded in a .reg file at once; the
    // affected keys are only enumerable inside the file.
    if (verb === "import") {
      const file = args[1] ?? "";
      if (!file || dynamicArg || argv[1]?.dynamic) return requireApproval("unresolved_target", "registry import with an unresolved .reg file; name the exact literal file first");
      return requireApproval("windows_config_registry", "registry import applies every change recorded in the .reg file; review the file's contents and export the affected keys before approving", displayWords(file));
    }
  }
  if (exe === "setx") {
    if (args.length === 0) return null;
    if (dynamicArg) return requireApproval("unresolved_target", "setx with a dynamic value cannot be classified; submit the exact literal name and value");
    if (args.some(arg => /^\/m$/i.test(arg))) {
      return requireApproval("windows_config_registry", "machine-wide environment mutation (setx /M) persists a variable for every user; record the previous value first so it can be restored");
    }
    return warn("windows_config_registry", "setx persists a user environment variable in the registry; record the previous value first so it can be restored by re-running setx with it", displayWords(args[0]));
  }
  // PowerShell provider cmdlets classify spelling-invariantly: the bare
  // cmdlet text under the native-bash sh dialect cannot execute (exit 127),
  // but the same text is fully executable when the runtime dialect is
  // PowerShell or when the payload rides `powershell -Command`, so the
  // classification never depends on the arrival dialect (2026-12-27 audit
  // round 3: bare `Stop-Service -Name WinDefend` classified allow under sh).
  // Registry-provider writes and deletions tier exactly like their reg.exe
  // counterparts: HKCU warns, machine-wide or unknown hives ask. Filesystem
  // paths return null and stay on the unchanged allow path.
  if (["set-itemproperty", "sp", "new-itemproperty", "np", "remove-itemproperty", "rp", "clear-itemproperty", "clp", "set-item", "si", "new-item", "ni", "remove-item", "ri", "rename-item", "rni", "move-item", "mi"].includes(exe)) {
    const direct = args.find(arg => REGISTRY_PATH.test(arg));
    const attached = args.map(arg => /^-[^:]*:(.+)$/.exec(arg)).find(match => match !== null && REGISTRY_PATH.test(match[1]));
    const targetText = direct ?? attached?.[1];
    if (!targetText) return null;
    if (/^(?:(?:hkcu|hkey_current_user):|(?:microsoft\.powershell\.core\\)?registry::hkey_current_user)/i.test(targetText)) {
      return warn("windows_config_registry", `registry change via ${exe} writes or removes HKCU state; export the key first (reg export) so it can be reverted by re-importing`, displayWords(targetText));
    }
    return requireApproval("windows_config_registry", `machine-wide or unknown-hive registry mutation via ${exe} affects every user; export the key first and confirm the exact hive path before approving`, displayWords(targetText));
  }
  // Ordinary services and processes execute with a warning; security-state
  // mutations and unenumerable targets ask (2026-12-23 tier decision).
  if (exe === "taskkill") {
    const targets: string[] = [];
    for (let i = 0; i < args.length; i++) {
      const attached = /^\/{1,2}(?:pid|im)(?::\s*(.+))?$/i.exec(args[i]);
      if (attached) {
        if (attached[1] !== undefined) targets.push(attached[1]);
        else if (args[i + 1] !== undefined) targets.push(args[++i]);
      }
      if (/^\/{1,2}fi(?:\s|:|$)/i.test(args[i])) return requireApproval("unresolved_target", "taskkill filters select an unenumerable process set; enumerate the exact process ids or image names first");
    }
    if (dynamicArg) return requireApproval("unresolved_target", "taskkill with a dynamic target cannot be classified; submit the exact literal image name or pid");
    if (targets.length === 0) return null;
    if (targets.some(target => /[*?]/.test(target))) {
      return requireApproval("unresolved_target", "wildcard image names select an unenumerable process set; enumerate the exact image names or pids first");
    }
    if (targets.some(target => WINDOWS_SYSTEM_IMAGES.test(target.replace(/^\*$/, "")))) {
      return requireApproval("security_state", `terminates a system-critical process (${targets.join(", ")}); termination can crash or destabilize Windows and lose session state, so verify the image name before approving`, displayWords(...targets));
    }
    return warn("system_administration", `terminates ${targets.join(", ")}; unsaved state in the terminated process is lost — relaunch the process afterwards if it is needed`, displayWords(...targets));
  }
  if (exe === "sc") {
    // `sc \\server create …` names a remote host before the verb; remote
    // service creation is the same persistence surface (a worse one), so
    // shift the verb window when the first token is a server spec. A single
    // leading backslash arrives when bash unquoted-escape collapses the UNC.
    const offset = /^\/{1,2}[a-z0-9.]/i.test(args[0] ?? "") || /^\\{1,2}[a-z0-9.]/i.test(args[0] ?? "") ? 1 : 0;
    const verb = args[offset]?.toLowerCase();
    const remoteService = (index: number) => args[offset + index] ?? "";
    const remoteServiceDynamic = (index: number) => argv[offset + index]?.dynamic;
    if (verb === "config") {
      const service = remoteService(1);
      // sc config parameters are `key= value` shapes (start=, type=, binpath=),
      // so a parameter token in the service position means the service name is
      // missing — it can never contain `=`.
      if (dynamicArg || !service || /^[a-z]+=/i.test(service) || remoteServiceDynamic(1)) return requireApproval("unresolved_target", "service configuration with an unresolved service name; submit the exact literal service name");
      // Name the requested persistence change in the reason: the documented
      // `start= disabled` spelling (key= and value as separate tokens) or the
      // attached `start=disabled` form (audit round 5 Low).
      let startValue: string | undefined;
      for (let i = offset + 2; i < args.length; i++) {
        const pair = /^start=(.*)$/i.exec(args[i]);
        if (!pair) continue;
        if (pair[1] !== "" && !pair[1].startsWith("=")) startValue = pair[1];
        // A key-shaped follower is another option's name (or a degenerate
        // spelling that errors out at sc), never start's value — the reason
        // then stays generic instead of quoting garbage.
        else if (args[i + 1] !== undefined && !args[i + 1].startsWith("-") && !/^[a-z]+=/i.test(args[i + 1])) startValue = args[++i];
      }
      if (WINDOWS_SECURITY_SERVICES.test(service)) {
        return requireApproval("security_state", `reconfigures a security service (${service}); disabling protection persists until reverted, so verify the service name before approving`, displayWords(service));
      }
      if (UPDATE_DELIVERY_SERVICES.test(service)) {
        return requireApproval("system_administration", `sets the start= configuration of the update-delivery service ${service}${startValue ? ` to ${startValue}` : ""}; a disabled service stops receiving OS patches and Defender signature updates until re-enabled, so record the previous value first so it can be restored`, displayWords(service));
      }
      return warn("system_administration", `changes the configuration of service ${service}${startValue ? ` (start= to ${startValue})` : ""}; re-run sc config with the previous value to revert`, displayWords(service));
    }
    if (verb === "stop") {
      const service = remoteService(1);
      if (dynamicArg || !service || remoteServiceDynamic(1)) return requireApproval("unresolved_target", "service stop with an unresolved service name; submit the exact literal service name");
      if (WINDOWS_SECURITY_SERVICES.test(service)) {
        return requireApproval("security_state", `stops a security service (${service}); protection stays off until the service starts again, so verify the service name before approving`, displayWords(service));
      }
      return warn("system_administration", `stops service ${service}; start it again to restore`, displayWords(service));
    }
    if (verb === "delete") {
      const service = remoteService(1);
      if (dynamicArg || !service || remoteServiceDynamic(1)) return requireApproval("unresolved_target", "service deletion with an unresolved service name; submit the exact literal service name");
      if (WINDOWS_SECURITY_SERVICES.test(service)) {
        return requireApproval("security_state", `deletes a security service registration (${service}); removing protection persists until the service is recreated, so verify the service name before approving`, displayWords(service));
      }
      return requireApproval("system_administration", `deletes the service registration for ${service}; the service must be recreated (reinstall or sc create) before it can run again`, displayWords(service));
    }
    if (verb === "sdset") {
      const service = remoteService(1);
      if (dynamicArg || !service || remoteServiceDynamic(1)) return requireApproval("unresolved_target", "service security-descriptor mutation with an unresolved service name; submit the exact literal service name and SDDL string");
      if (WINDOWS_SECURITY_SERVICES.test(service)) {
        return requireApproval("security_state", `changes the security descriptor of a security service (${service}); access control persists until reverted, so verify the service name and SDDL before approving`, displayWords(service));
      }
      return requireApproval("system_administration", `changes the security descriptor of service ${service}; record the current SDDL first (sc sdshow) so it can be restored`, displayWords(service));
    }
    if (verb === "create") {
      const service = remoteService(1);
      // sc's `key= value` parameter shapes can never be the service name.
      if (dynamicArg || !service || remoteServiceDynamic(1) || /^[a-z]+=/i.test(service)) return requireApproval("unresolved_target", "service creation with an unresolved service name; submit the exact literal service name");
      return requireApproval("system_administration", `creates the persistent service registration ${service}; the definition persists and can auto-start at boot (binpath= chooses what runs), so verify the service and its binary before approving`, displayWords(service));
    }
  }
  if (exe === "net") {
    const verb = args[0]?.toLowerCase();
    if (verb === "stop") {
      const service = args[1] ?? "";
      if (dynamicArg || !service || argv[1]?.dynamic) return requireApproval("unresolved_target", "service stop with an unresolved service name; submit the exact literal service name");
      if (WINDOWS_SECURITY_SERVICES.test(service)) {
        return requireApproval("security_state", `stops a security service (${service}); protection stays off until the service starts again, so verify the service name before approving`, displayWords(service));
      }
      return warn("system_administration", `stops service ${service}; start it again to restore`, displayWords(service));
    }
    if (verb === "pause" || verb === "continue") {
      const service = args[1] ?? "";
      if (dynamicArg || !service || argv[1]?.dynamic) return requireApproval("unresolved_target", "service pause/resume with an unresolved service name; submit the exact literal service name");
      if (WINDOWS_SECURITY_SERVICES.test(service)) {
        return requireApproval("security_state", `pauses or suspends a security service (${service}); protection is degraded while paused, so verify the service name before approving`, displayWords(service));
      }
      return warn("system_administration", `pauses or resumes service ${service}; verify the service handles pause/resume before relying on the result`, displayWords(service));
    }
  }
  if (exe === "systemctl") {
    const verb = args[0]?.toLowerCase();
    if (verb === "restart") {
      const unit = args[1] ?? "";
      if (dynamicArg || !unit || argv[1]?.dynamic) return requireApproval("unresolved_target", "systemctl with an unresolved unit name; submit the exact literal unit name");
      if (LINUX_SECURITY_UNITS.test(unit)) {
        return requireApproval("security_state", `restarting a security unit (${unit}) can leave the system unprotected while it is down; verify the unit name before approving`, displayWords(unit));
      }
      return warn("system_administration", `restart of systemd unit ${unit}; brief service interruption until the unit returns`, displayWords(unit));
    }
    if (verb === "stop") {
      const unit = args[1] ?? "";
      if (dynamicArg || !unit || argv[1]?.dynamic) return requireApproval("unresolved_target", "systemctl stop with an unresolved unit name; submit the exact literal unit name");
      if (LINUX_SECURITY_UNITS.test(unit)) {
        return requireApproval("security_state", `stopping a security unit (${unit}) leaves the system unprotected until it starts again; verify the unit name before approving`, displayWords(unit));
      }
      return warn("system_administration", `stops systemd unit ${unit}; start it again to restore`, displayWords(unit));
    }
  }
  // wsl.exe runs for real under native bash: unregistering deletes a
  // distribution's entire filesystem, terminating ends its processes, and a
  // platform shutdown ends every distribution plus the lightweight VM.
  if (exe === "wsl") {
    if (dynamicArg && args.some(arg => /^--(?:unregister|terminate)$/i.test(arg))) {
      return requireApproval("unresolved_target", "WSL management command with a dynamic distribution name; submit the exact literal name");
    }
    if (args.some(arg => /^--shutdown$/i.test(arg))) {
      return requireApproval("system_administration", "shuts down the entire WSL platform, terminating every distribution and the lightweight VM; confirm no work is running inside any distribution before approving");
    }
    const wslVerb = args.findIndex(arg => /^--(?:unregister|terminate)$/i.test(arg));
    if (wslVerb !== -1) {
      const distro = args[wslVerb + 1];
      const named = distro !== undefined && !distro.startsWith("-");
      return /^--unregister$/i.test(args[wslVerb])
        ? requireApproval("system_administration", `unregisters the WSL distribution${named ? ` ${distro}` : ""} and deletes its entire filesystem; verify the distribution name before approving`, displayWords(...(named ? [distro] : ["WSL distribution"])))
        : warn("system_administration", `terminates the running WSL distribution${named ? ` ${distro}` : ""}; every process inside it ends`, displayWords(...(named ? [distro] : ["WSL distribution"])));
    }
  }
  if (/^(?:add|set|remove)-mppreference$/.test(exe)) {
    return requireApproval("security_state", `${exe === "remove-mppreference" ? "removing configured Defender policy state (exclusions, rules, preferences) weakens malware protection" : "Defender policy mutation (exclusions/preferences) weakens malware protection"} until reverted; verify the exclusion scope before approving`, displayWords("Windows Defender policy"));
  }
  // An elevated process start runs outside this inspection entirely, so the
  // UAC-elevating spelling asks; ordinary Start-Process launches stay allowed.
  // Prefix abbreviations are covered conservatively: the exact prefix-binding
  // rules differ between hosts, and the only cost of asking on a spelling that
  // errors out is one unnecessary confirmation (release review F3).
  if (exe === "start-process") {
    for (let i = 0; i < args.length; i++) {
      const attached = /^-(?:v|ve|ver|verb)(?::(.+))?$/i.exec(args[i]);
      if (attached) {
        const value = attached[1] ?? (args[i + 1] ?? "");
        if (/^runas$/i.test(value.trim())) {
          return requireApproval("system_administration", "Start-Process -Verb RunAs requests an elevated (UAC) process; the elevated command line runs outside this inspection, so verify the exact payload before approving");
        }
        continue;
      }
      if (/^-(?:v|ve|ver|verb)$/i.test(args[i]) && /^runas$/i.test((args[i + 1] ?? "").trim())) {
        return requireApproval("system_administration", "Start-Process -Verb RunAs requests an elevated (UAC) process; the elevated command line runs outside this inspection, so verify the exact payload before approving");
      }
    }
  }
  if (exe === "set-executionpolicy") {
    if (dynamicArg) return requireApproval("unresolved_target", "Set-ExecutionPolicy with a dynamic policy or scope; submit the exact literal policy name and scope");
    return requireApproval("security_state", "changes the PowerShell script execution trust policy; a weaker policy such as Bypass or Unrestricted lets unsigned scripts run on this machine; record the current policy and scope (Get-ExecutionPolicy -List) first so it can be restored", displayWords(...args.filter(arg => !arg.startsWith("-"))));
  }
  // Security-evidence destruction: clearing event logs is irreversible
  // anti-forensics, so it asks like the other security-state mutations.
  if (exe === "wevtutil" && /^(?:cl|clear-log)$/i.test(args[0] ?? "")) {
    const log = args[1] ?? "";
    if (dynamicArg || !log || argv[1]?.dynamic) return requireApproval("unresolved_target", "event-log clear with an unresolved log name; submit the exact literal log name");
    return requireApproval("security_state", `clears the Windows event log ${log}; the recorded history is not recoverable, so export it first if it is needed`, displayWords(log));
  }
  if (exe === "clear-eventlog") {
    const logs = psParameterTargets(args, ["-logname"]);
    if (dynamicArg || logs.length === 0) return requireApproval("unresolved_target", "event-log clear with an unresolved log name; submit the exact literal -LogName values");
    return requireApproval("security_state", `clears the Windows event log(s) (${logs.join(", ")}); the recorded history is not recoverable, so export it first if it is needed`, displayWords(...logs));
  }
  // A created service registration persists and can auto-start at boot — the
  // same persistence surface that makes schtasks /create ask.
  if (exe === "new-service") {
    const candidates = psParameterTargets(args, ["-name"]);
    if (dynamicArg || candidates.length === 0) return requireApproval("unresolved_target", "service creation with an unresolved service name; submit the exact literal -Name value");
    return requireApproval("system_administration", `creates the persistent service registration (${candidates.join(", ")}); the definition persists and can auto-start at boot, so verify the service and its binary before approving`, displayWords(...candidates));
  }
  // Scheduled tasks persist beyond the session and can auto-run at logon or
  // boot without a further confirmation, so registration changes ask like the
  // other persistent-state mutations (reg import, setx /M); running or
  // stopping an already-registered task executes with a warning, like taskkill.
  if (exe === "schtasks") {
    // schtasks verbs are slash-switches (/create); Git Bash also passes the
    // documented doubled-slash spelling through as a single slash at spawn, so
    // both shapes are recognized.
    const verb = args[0]?.toLowerCase().replace(/^\/{1,2}/, "");
    if (verb === "create" || verb === "delete" || verb === "change") {
      const task = schtasksTaskName(args);
      if (dynamicArg || !task) return requireApproval("unresolved_target", `scheduled task ${verb} with an unresolved task name; submit the exact literal /tn task name`);
      return requireApproval("system_administration", `${verb === "create" ? "creates" : verb === "delete" ? "deletes" : "modifies"} the scheduled task ${task}; the definition persists and can run automatically at logon or boot, so verify the task and its trigger before approving`, displayWords(task));
    }
    if (verb === "run" || verb === "end") {
      const task = schtasksTaskName(args);
      if (dynamicArg || !task) return requireApproval("unresolved_target", `scheduled task ${verb} with an unresolved task name; submit the exact literal /tn task name`);
      return warn("system_administration", `${verb === "run" ? "runs" : "stops"} the scheduled task ${task} now; the task's own definition determines what executes`, displayWords(task));
    }
  }
  if (exe === "register-scheduledtask" || exe === "unregister-scheduledtask") {
    const candidates = psParameterTargets(args, ["-taskname", "-taskpath"]);
    if (dynamicArg || candidates.length === 0) return requireApproval("unresolved_target", `${exe === "register-scheduledtask" ? "task registration" : "task deletion"} with an unresolved task name; submit the exact literal task name`);
    return requireApproval("system_administration", `${exe === "register-scheduledtask" ? "registers a scheduled task" : "deletes the scheduled task registration"} (${candidates.join(", ")}); the definition persists and can run automatically at logon or boot, so verify the task and its trigger before approving`, displayWords(...candidates));
  }
  // Editing or re-arming a registered task is the same persistence surface as
  // registering it; disabling one softens persistence and warns.
  if (exe === "set-scheduledtask" || exe === "enable-scheduledtask") {
    const candidates = psParameterTargets(args, ["-taskname", "-taskpath"]);
    if (dynamicArg || candidates.length === 0) return requireApproval("unresolved_target", `${exe === "set-scheduledtask" ? "task modification" : "task re-enablement"} with an unresolved task name; submit the exact literal task name`);
    return requireApproval("system_administration", `${exe === "set-scheduledtask" ? "modifies the definition of" : "re-enables"} the scheduled task (${candidates.join(", ")}); the definition persists and can run automatically at logon or boot, so verify the task and its trigger before approving`, displayWords(...candidates));
  }
  if (exe === "disable-scheduledtask") {
    const candidates = psParameterTargets(args, ["-taskname", "-taskpath"]);
    if (dynamicArg || candidates.length === 0) return requireApproval("unresolved_target", "task disablement with an unresolved task name; submit the exact literal task name");
    return warn("system_administration", `disables the scheduled task ${candidates.join(", ")}; already-registered triggers stop firing and the task can be re-enabled`, displayWords(...candidates));
  }
  if (exe === "start-scheduledtask" || exe === "stop-scheduledtask") {
    const candidates = psParameterTargets(args, ["-taskname", "-taskpath"]);
    if (dynamicArg || candidates.length === 0) return requireApproval("unresolved_target", `${exe === "start-scheduledtask" ? "task start" : "task stop"} with an unresolved task name; submit the exact literal task name`);
    return warn("system_administration", `${exe === "start-scheduledtask" ? "runs" : "stops"} the scheduled task ${candidates.join(", ")} now; the task's own definition determines what executes`, displayWords(...candidates));
  }
  // PowerShell-native service/process equivalents of the sc/net/taskkill
  // rules above; the same security-state check applies to the same targets.
  // Named parameters may precede positionals (`Set-Service -StartupType
  // Disabled WinDefend`), so collect -Name/-DisplayName values AND every bare
  // positional and test each candidate against the security list.
  if (/^(?:stop|set|restart|suspend|resume)-service$/.test(exe)) {
    const candidates = psParameterTargets(args, ["-name", "-displayname", "-servicename"]);
    if (dynamicArg || candidates.length === 0) return requireApproval("unresolved_target", `${exe} with an unresolved service name; submit the exact literal service name`);
    if (candidates.some(candidate => /[*?]/.test(candidate))) {
      return requireApproval("unresolved_target", "wildcard service names select an unenumerable service set; name the exact literal service name");
    }
    // -DisplayName values are long-form names ("Windows Defender Antivirus
    // Service"), so the short-name list cannot match them; the recognizable
    // substrings route the documented display spellings of security services
    // to the security tier (release review F2a).
    const displayNameTargets = psParameterTargets(args, ["-displayname"]);
    const securityHit = candidates.some(service => WINDOWS_SECURITY_SERVICES.test(service)) ||
      displayNameTargets.some(name => /defender|security\s*(?:health|center)/i.test(name));
    // Tier matching stays over-inclusive, but the affected preview subtracts
    // values of non-target parameters (e.g. the -StartupType value) so the
    // bound target set names services only; a matched security or
    // update-delivery name is always kept (audit round 5 Low).
    const parameterValues = psServiceParameterValues(args);
    const previewTargets = candidates.filter(candidate =>
      !parameterValues.has(candidate) || WINDOWS_SECURITY_SERVICES.test(candidate) || UPDATE_DELIVERY_SERVICES.test(candidate));
    const preview = previewTargets.length > 0 ? previewTargets : candidates;
    const startupType = psServiceStartupType(args);
    // The reason parenthetical quotes the same filtered service list as the
    // affected preview, never a parameter value (round-4 review polish).
    if (securityHit) {
      return requireApproval("security_state", `${serviceVerbLabel(exe)} a security service (${preview.join(", ")}); the change persists until reverted, so verify the service name before approving`, displayWords(...preview));
    }
    // Set-Service exists to persist configuration: a startup-type change on an
    // update-delivery service asks (operator decision 1) — the full
    // `-StartupType` spelling or any unambiguous abbreviation of it (the same
    // spellings the reason helper resolves, e.g. `-Sta:Disabled`), while
    // stop-family verbs and metadata-only changes stay at the warn tier.
    if (exe === "set-service" && candidates.some(service => UPDATE_DELIVERY_SERVICES.test(service)) &&
        (args.some(arg => /^-startuptype/i.test(arg)) || startupType !== undefined)) {
      return requireApproval("system_administration", `sets the startup type of the update-delivery service (${preview.join(", ")})${startupType ? ` to ${startupType}` : ""}; a disabled service stops receiving OS patches and Defender signature updates until re-enabled, so record the previous value first so it can be restored`, displayWords(...preview));
    }
    return warn("system_administration", `${serviceVerbLabel(exe)} service ${preview.join(", ")}${exe === "set-service" && startupType ? ` (startup type to ${startupType})` : ""}; ${exe === "set-service" ? "re-run Set-Service with the previous value to revert" : "start it again to restore"}`, displayWords(...preview));
  }
  if (exe === "stop-process") {
    const targets = psParameterTargets(args, ["-name", "-id"]).map(target => target.replace(/\.exe$/i, ""));
    if (dynamicArg) return requireApproval("unresolved_target", "process stop with a dynamic target cannot be classified; submit the exact literal process name or id");
    if (targets.length === 0) return null;
    if (targets.some(target => /[*?]/.test(target) || target === "")) {
      return requireApproval("unresolved_target", "wildcard process names select an unenumerable set; enumerate the exact process ids or image names first");
    }
    if (targets.some(target => WINDOWS_SYSTEM_IMAGES.test(target.replace(/^\*$/, "")))) {
      return requireApproval("security_state", `terminates a system-critical process (${targets.join(", ")}); termination can crash or destabilize Windows and lose session state, so verify the process name before approving`, displayWords(...targets));
    }
    return warn("system_administration", `terminates ${targets.join(", ")}; unsaved state in the terminated process is lost — relaunch the process afterwards if it is needed`, displayWords(...targets));
  }
  // Machine power state: restarting or shutting down the host ends every
  // session on it, including this server's.
  if (exe === "shutdown" || /^(?:stop|restart)-computer$/.test(exe)) {
    return requireApproval("system_administration", "shuts down or restarts this machine; every running session ends, including this server — confirm no unsaved work is pending before approving");
  }
  return null;
}

// Preview downgrade (2026-12-23 tier decision): engine-enforced dry-run flags
// make a destructive command a no-op, so a command whose every invocation is
// Preview recognition lives per-site in the safety inspector (robocopy /L,
// rsync --dry-run/-n, PowerShell -WhatIf record a preview_dry_run finding
// instead of a denial); nothing per-tool beyond those flags is recognized.
// Nonblocking risk advisories for warn/allow outcomes ride the existing
// advisory stream (one entry per outcome, classifier category preserved).
function outcomeAdvisory(outcome: Outcome): SafetyAdvisory {
  return { category: outcome.category, severity: "advisory", reason: redact(outcome.reason), requiresAdditionalAuthorization: false };
}

/**
 * Classify a command in the dialect of the configured runtime. Consulted only
 * under the verdict path (bashMode "full" with an expanded access profile);
 * callers gate activation via bashVerdictPathActive or classifyBashCommandForCaller.
 * `workspacePath` is the invocation cwd the caller already resolved; an empty
 * string means no cwd was available (literal words are then not canonicalized).
 */
export function classifyCommand(command: string, dialect: SafetyDialect, workspacePath: string, config: CodexProConfig): CommandClassification {
  // The opt-in script-file gate is the first config input to classification
  // (2026-12-28 operator decision); mode gating still happens in the callers.
  const scriptApproval = config.scriptExecutionApprovalEnabled === true;
  // Plain output discard is not a reserved-variable mutation. Recognize only
  // the ordinary, standalone directory-creation form; the original command
  // is executed unchanged and its RHS still passes the complete inspector.
  // Do not generalize to scoped variables, arbitrary expressions or previews.
  const discard = dialect === "ps" && command.length <= MAX_BASH_COMMAND_UTF16
    ? /^[ \t]*\$null[ \t]+=[ \t]+(New-Item[ \t]+-ItemType[ \t]+Directory[ \t]+-Path[ \t]+(?:([A-Za-z0-9][A-Za-z0-9_-]*)|"([A-Za-z0-9][A-Za-z0-9_-]*)"|'([A-Za-z0-9][A-Za-z0-9_-]*)'))[ \t]*$/i.exec(command)
    : null;
  const discardTarget = discard?.[2] ?? discard?.[3] ?? discard?.[4];
  const inspectedCommand = discard && discardTarget && !unsafeWindowsPathComponent(discardTarget) && !protectedTarget(workspacePath, discardTarget)
    ? discard[1] : command;
  const inspection = inspectFullAccessSafetyForClassification(inspectedCommand, dialect);
  if (inspection.blockedReason !== null) {
    // Unremappable denial (opaque nesting, parse failure, kept deny site).
    return { verdict: "hard_deny", category: blockedCategory(inspection.blockedReason), reason: inspection.blockedReason, affected: [], advisories: [] };
  }
  // Preview recognition is per-site in the inspector (robocopy /L, rsync
  // --dry-run, PowerShell -WhatIf): a destructive invocation that carries a
  // recognized dry-run flag records a preview advisory instead of a denial,
  // so compound commands are judged by their destructive parts alone — a
  // harmless sibling like mkdir never blocks the downgrade.
  const outcomes: Outcome[] = [];
  // Git documents the exact standalone built-in -h form as usage-only.
  // Keep the full inspection and every other denial; do not generalize
  // help to mixed flags, wrappers, global options or compound commands.
  const standaloneGitHelp = inspection.invocations.length === 1 &&
    /^git[ \t]+(?:clean|reset|restore|rebase|rm|mv|prune)[ \t]+-h$/.test(command.trim());
  for (const denial of inspection.denials) {
    if (standaloneGitHelp && denial.context?.kind === "git") continue;
    // Registry-provider removals stand down here: the registry invocation rule
    // below owns the verdict with hive-tiered display binding, and the
    // filesystem-removal analysis would only add a misleading file_removal
    // advisory that reads a registry drive as a workspace-relative path
    // (2026-12-27 audit round 4, R4-02).
    if (denial.context?.kind === "removal" &&
        (denial.context.exe === "remove-item" || denial.context.exe === "ri") &&
        denial.context.argv.some(word => REGISTRY_PATH.test(word.text))) continue;
    outcomes.push(analyzeDenial(denial, workspacePath));
  }
  for (const invocation of inspection.invocations) {
    const detected = detectInvocation(invocation, workspacePath, scriptApproval);
    if (!detected) continue;
    // xargs appends unenumerable stdin items to the command operands, so any
    // detected outcome under xargs asks instead of executing or warning.
    outcomes.push(
      invocation.wrappers.includes("xargs")
        ? requireApproval(detected.category, `${detected.reason}; xargs appends unenumerable stdin items to the command operands, so verify every appended item before approving`, detected.affected)
        : detected
    );
  }
  const hard = outcomes.find(outcome => outcome.verdict === "hard_deny");
  if (hard) {
    return { verdict: "hard_deny", category: hard.category, reason: hard.reason, affected: [], advisories: [] };
  }
  if (outcomes.length > 0) {
    // Compound commands aggregate the consequences of EVERY detected part;
    // deduplication is per binding kind and word, and the set is
    // bounded — exceeding the bound is a hard denial, never a silent
    // truncation that would approve an incomplete target set. The bound is an
    // integrity bound (2026-12-23 tier decision): it stays hard regardless of
    // the winning verdict class.
    const aggregated: CommandAffectedEntry[] = [];
    const seen = new Set<string>();
    for (const outcome of outcomes) {
      for (const entry of outcome.affected ?? pathWords(".")) {
        // Preserve case-distinct operands: actual filesystem case semantics
        // can differ even between directories on the same operating system.
        const key = `${entry.binding}:${entry.word}`;
        if (seen.has(key)) continue;
        seen.add(key);
        aggregated.push(entry);
      }
    }
    if (aggregated.length > 16) {
      return {
        verdict: "hard_deny",
        category: "unresolved_target",
        reason: "approval target set exceeds the 16-target bound; split the command into separately approvable steps",
        affected: [],
        advisories: []
      };
    }
    // Aggregation precedence: any approval wins over any warning, which wins
    // over advisory-only outcomes — exactly today's hard > approval order,
    // extended with the two execute-class verdicts.
    const approvals = outcomes.filter(outcome => outcome.verdict === "require_approval");
    if (approvals.length > 0) {
      return {
        verdict: "require_approval",
        category: approvals[0].category,
        categories: [...new Set(approvals.map(outcome => outcome.category))],
        reason: redact(approvals.map(outcome => outcome.reason).join("; ")),
        affected: aggregated,
        advisories: [...inspection.advisories, ...outcomes.filter(outcome => outcome.verdict !== "require_approval").map(outcomeAdvisory)]
      };
    }
    const warnOutcome = outcomes.find(outcome => outcome.verdict === "warn");
    if (warnOutcome) {
      const warns = outcomes.filter(outcome => outcome.verdict === "warn");
      return {
        verdict: "warn",
        category: warns[0].category,
        reason: redact(warns.map(outcome => outcome.reason).join("; ")),
        affected: aggregated,
        advisories: [...inspection.advisories, ...outcomes.map(outcomeAdvisory)]
      };
    }
    const allowOutcomes = outcomes.filter(outcome => outcome.verdict === "allow");
    if (allowOutcomes.length > 0) {
      // An advisory-allow outcome states what was allowed and names the bound
      // target: the reason must reach the caller, not collapse to the generic
      // no-risk text.
      return {
        verdict: "allow",
        category: allowOutcomes[0].category,
        reason: redact(allowOutcomes.map(outcome => outcome.reason).join("; ")),
        affected: aggregated,
        advisories: [...inspection.advisories, ...outcomes.map(outcomeAdvisory)]
      };
    }
    return {
      verdict: "allow",
      category: "none",
      reason: "Static inspection found no denial-level or approval-level risk.",
      affected: aggregated,
      advisories: [...inspection.advisories, ...outcomes.map(outcomeAdvisory)]
    };
  }
  return { verdict: "allow", category: "none", reason: "Static inspection found no denial-level or approval-level risk.", affected: [], advisories: inspection.advisories };
}

/** True only where verdicts replace hard denies: Full/Unrestricted Bash. */
export function bashVerdictPathActive(config: CodexProConfig): boolean {
  return config.bashMode === "full" && hasExpandedNativeAccess(config.accessProfile);
}

function dialectOf(config: CodexProConfig): SafetyDialect {
  return config.bashRuntime === "powershell" ? "ps" : config.bashRuntime === "cmd" ? "cmd" : "sh";
}

/**
 * Non-throwing classification wrapper for callers that branch on the verdict
 * without try/catch. Returns null whenever the verdict path is inactive
 * (bashMode off/safe or a legacy-full profile) so callers fall back to
 * assertBashCommandAllowed unchanged.
 */
export function classifyBashCommandForCaller(config: CodexProConfig, command: string, workspacePath: string): CommandClassification | null {
  if (!bashVerdictPathActive(config)) return null;
  return classifyCommand(command, dialectOf(config), workspacePath, config);
}
