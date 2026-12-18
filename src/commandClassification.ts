import path from "node:path";
import { hasExpandedNativeAccess, type CodexProConfig } from "./config.js";
import { restricted, unsafeWindowsPathComponent } from "./guard.js";
import {
  MAX_BASH_COMMAND_UTF16,
  inspectFullAccessSafetyForClassification,
  type SafetyAdvisory,
  type SafetyCommandInvocation,
  type SafetyDenialEvent,
  type SafetyDialect,
  type SafetyWord
} from "./fullAccessSafety.js";
import { redactSensitiveText } from "./redact.js";

// Three-verdict command classification for Full/Unrestricted Bash. The engine is
// consultative: it is only consulted when the caller has decided the verdict
// path is active (bashMode "full" with an expanded access profile). Safe and
// legacy-full behavior never changes because they never reach this module.
// Static accident prevention, not authorization: containment is enforced by the
// caller's PathGuard at execution time, not here.
export type CommandVerdict = "allow" | "require_approval" | "hard_deny";

export interface CommandClassification {
  verdict: CommandVerdict;
  /** file_removal | directory_cleanup | git_maintenance | package_cache_pruning | windows_config_registry | system_administration | storage_destruction | destructive_synchronization | protected_state | unresolved_target | security_state | none */
  category: string;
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
  verdict: "require_approval" | "hard_deny";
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
// id_rsa*, .pem/.pfx/.p12 targets are never approvable.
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
  "target matches a protected credential or security-state location (.env/.ssh/.gnupg/.aws/.kube/key material); these targets are never approvable";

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
  if (option.startsWith("--")) return option === "--recursive" || option.startsWith("--recursive=");
  return /^-[^-]+$/.test(option) && /[rR]/.test(option.slice(1));
}

function analyzeRemoval(context: { exe: string; dialect: SafetyDialect; argv: readonly SafetyWord[]; stdinFed: boolean }, workspacePath: string): Outcome {
  const { exe, dialect, argv } = context;
  if (context.stdinFed) {
    return hardDeny("unresolved_target", "xargs appends unenumerable stdin items to the removal operands");
  }
  if (["clear-item", "clear-content", "clc"].includes(exe)) {
    return hardDeny("file_removal", "raw removal command");
  }
  const isDirectoryForm = exe === "rmdir" || exe === "rd";
  const valueOptions = dialect === "ps" ? (option: string) => /^-(?:p|pa|pat|path|l|li|lit|lite|liter|litera|literpa|literalpath|ps|psp|pspa|pspat|pspath)$/i.test(option) : () => false;
  const split = splitOperands(argv, dialect, valueOptions, dialect === "ps");
  if (split.sawDynamic || split.operands.some(word => word.dynamic)) {
    return hardDeny("unresolved_target", "removal target is dynamic; enumerate the exact literal target first");
  }
  // Recursion is never approvable: recursive sweeps without prior enumeration
  // cannot be bounded statically (decision recorded in the classification plan).
  for (const word of argv) {
    const text = word.text;
    if (dialect === "sh" && text.startsWith("-") && shRecursive(text)) {
      return hardDeny("directory_cleanup", "recursive directory removal cannot be bounded statically; enumerate the contents and remove exactly what was reviewed");
    }
    if (dialect === "ps" && /^-(?:r|re|rec|recu|recur|recurse)(?::\S+)?$/i.test(text)) {
      return hardDeny("directory_cleanup", "recursive Remove-Item cannot be bounded statically; enumerate the contents and remove exactly what was reviewed");
    }
    if (dialect === "cmd" && /^\/s(?:[a-z0-9:]*)?$/i.test(text)) {
      return hardDeny("directory_cleanup", "recursive rd/del cannot be bounded statically; enumerate the contents and remove exactly what was reviewed");
    }
    if (dialect === "ps" && /^-(?:fi|filter|inc|include|exc|exclude)(?::\S+)?$/i.test(text)) {
      return hardDeny("unresolved_target", "pattern-based removal selects an unenumerable target set");
    }
    if (dialect === "sh" && exe === "rmdir" && /^-[^-]*p/.test(text)) {
      return hardDeny("unresolved_target", "rmdir -p removes parent directories as well; remove one exact empty directory at a time");
    }
  }
  if (split.operands.length === 0) {
    return hardDeny("unresolved_target", "removal has no enumerable literal target");
  }
  if (split.operands.length > 1) {
    return hardDeny("unresolved_target", "multiple removal targets cannot be approved as a set; remove one exact target at a time");
  }
  const operand = split.operands[0];
  if (!literalWord(operand)) {
    return hardDeny("unresolved_target", "removal target is a wildcard pattern; enumerate the exact literal target first");
  }
  if (protectedTarget(workspacePath, operand.text)) {
    return hardDeny("protected_state", PROTECTED_REASON);
  }
  if (isDirectoryForm) {
    const kind = dialect === "sh" ? "non-recursive empty-directory removal" : "non-recursive directory removal";
    return requireApproval(
      "directory_cleanup",
      `${kind} of ${displayTarget(workspacePath, operand.text)}; the command fails harmlessly while the directory still contains entries`,
      pathWords(operand.text)
    );
  }
  return requireApproval(
    "file_removal",
    `single exact removal of ${displayTarget(workspacePath, operand.text)}; Git-tracked content stays recoverable, untracked content does not`,
    pathWords(operand.text)
  );
}

function analyzeGit(context: { sub: string; rest: readonly SafetyWord[] }, workspacePath: string): Outcome {
  const { sub, rest } = context;
  const category = "git_maintenance";
  if (sub === "reset") {
    return requireApproval(
      category,
      "git reset moves branch pointers; commits stay recoverable through the reflog until it expires, and --hard also discards uncommitted working-tree changes"
    );
  }
  if (["rebase", "filter-branch", "filter-repo"].includes(sub)) {
    return hardDeny(category, "history or working-tree rewriting Git operation");
  }
  if (sub === "clean") {
    const texts = wordList(rest);
    // Short clusters carrying -x/-X (e.g. -x, -fx, -fdx, -X): ignored-file sweeps
    // reach outside the tracked tree and cannot be bounded by a pathspec alone.
    if (texts.some(v => /^-[^-]*x/i.test(v))) {
      return hardDeny(category, "git clean sweeps that include ignored files cannot be bounded");
    }
    const split = splitOperands(rest, "sh", option => ["-e", "--exclude", "--pathspec-from-file"].includes(option));
    const pathspecs = split.operands;
    if (pathspecs.length === 0 || pathspecs.some(word => !literalWord(word))) {
      return hardDeny(category, "destructive Git clean without an exact literal pathspec cannot be bounded");
    }
    if (pathspecs.some(word => protectedTarget(workspacePath, word.text))) {
      return hardDeny("protected_state", PROTECTED_REASON);
    }
    return requireApproval(
      category,
      `git clean deletes untracked files under the exact pathspec ${pathspecs.map(word => displayTarget(workspacePath, word.text)).join(", ")}; untracked content has no Git recovery`,
      pathWords(...pathspecs.map(word => word.text))
    );
  }
  if (sub === "branch") {
    return requireApproval(category, "forced branch deletion; deleted branch commits stay reflog-reachable until expiry");
  }
  if (sub === "commit") {
    return requireApproval(category, "commit --amend replaces the tip commit; the original stays reachable via ORIG_HEAD and the reflog");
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
      return hardDeny(category, "working-tree Git restore with an unresolved pathspec cannot be bounded");
    }
    if (pathspecs.some(word => protectedTarget(workspacePath, word.text))) {
      return hardDeny("protected_state", PROTECTED_REASON);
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
      return hardDeny(category, "working-tree Git removal with an unresolved pathspec cannot be bounded");
    }
    if (split.operands.some(word => protectedTarget(workspacePath, word.text))) {
      return hardDeny("protected_state", PROTECTED_REASON);
    }
    return requireApproval(category, "git rm removes tracked files from the index and worktree; deletions stay recoverable via Git while the history holds", pathWords(...split.operands.map(word => word.text)));
  }
  if (sub === "stash") {
    const actions = wordList(rest).filter(v => ["clear", "drop", "pop"].includes(v));
    if (actions.includes("clear")) return hardDeny(category, "git stash clear destroys every stash at once");
    if (actions.includes("pop")) return hardDeny(category, "Git stash discard or pop");
    return requireApproval(category, "drops a single stash; the stash commit stays recoverable via its SHA until gc prunes it");
  }
  if (sub === "worktree") {
    return requireApproval(category, "worktree removal or prune; remove refuses dirty worktrees unless forced, prune clears administrative metadata only");
  }
  if (sub === "tag") {
    return requireApproval(category, "forced or deleted tag; the previous tag object stays locally reflog-reachable until expiry");
  }
  return hardDeny(category, "unresolved Git operation");
}

function analyzeSync(context: { exe: string; argv: readonly SafetyWord[] }, workspacePath: string): Outcome {
  const { exe, argv } = context;
  const optionLike = (text: string) => exe === "robocopy" ? /^\/[A-Za-z]/.test(text) : text.startsWith("-");
  const operands = argv.filter(word => !optionLike(word.text));
  if (operands.length !== 2 || operands.some(word => word.dynamic || !literalWord(word))) {
    return hardDeny("unresolved_target", "destructive synchronization needs exactly two literal wildcard-free operands (source and destination)");
  }
  if (operands.some(word => protectedTarget(workspacePath, word.text))) {
    return hardDeny("protected_state", PROTECTED_REASON);
  }
  return requireApproval(
    "destructive_synchronization",
    `mirror/purge synchronization from ${displayTarget(workspacePath, operands[0].text)} to ${displayTarget(workspacePath, operands[1].text)} deletes extra destination files; recoverable only from backups`,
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
      return requireApproval("storage_destruction", "Clear-RecycleBin permanently discards recycle-bin contents; the discarding is irreversible", displayWords("the Recycle Bin contents"));
  }
}

function blockedCategory(reason: string): string {
  if (reason === "potentially destructive storage operation" ||
      reason === "destructive synchronization" ||
      reason === "destructive synchronization or move") return "storage_destruction";
  if (/git/i.test(reason)) return "git_maintenance";
  if (/reserved PowerShell variable/i.test(reason)) return "protected_state";
  if (["raw removal command", "direct PowerShell filesystem deletion", "raw find deletion"].includes(reason)) return "unresolved_target";
  return "unresolved_target";
}

const WINDOWS_SYSTEM_IMAGES = /^(?:csrss|wininit|winlogon|services|lsass|smss|svchost|registry|dwm|system|memory compression)(?:\.exe)?$/i;
const WINDOWS_SECURITY_SERVICES = /^(?:windefend|securityhealthservice|mpssvc|wscsvc|wdboot|wdfilter)(?:\.exe)?$/i;
const LINUX_SECURITY_UNITS = /^(?:firewalld|ufw|apparmor|auditd|clamav-daemon|freshclam|crowdsec)(?:\.service)?$/i;
const REGISTRY_ROOT = /^(?:hk(?:lm|cu|cr|u|cc)|hkey_(?:local_machine|current_user|classes_root|users|current_config))$/i;
const REGISTRY_PATH = /^hk(?:lm|cu|cr|u|cc):|^hkey_[a-z_]+:/i;

// Detection of approval- and denial-class commands that today pass with at most
// an advisory. Applied to every parsed invocation, nested payloads included, so
// a hidden approval-class command cannot ride inside a shell wrapper.
function detectInvocation(invocation: SafetyCommandInvocation, workspacePath: string): Outcome | null {
  const { exe, argv, dialect } = invocation;
  const args = wordList(argv);
  const dynamicArg = argv.some(word => word.dynamic);
  // Package/cache pruning (recoverable by design).
  if (exe === "npm" && args[0] === "cache" && args[1] === "clean") {
    return requireApproval("package_cache_pruning", "npm cache clean discards the local package cache; reinstalling refills it", displayWords("the local npm package cache"));
  }
  if (exe === "pnpm" && args[0] === "store" && args[1] === "prune") {
    return requireApproval("package_cache_pruning", "pnpm store prune discards unreferenced packages from the local store; installs refill it", displayWords("the local pnpm store"));
  }
  if (exe === "cargo" && args[0] === "clean") {
    return requireApproval("package_cache_pruning", "cargo clean deletes the target build directory; rebuildable from source", pathWords("./target"));
  }
  if ((exe === "pip" || exe === "pip3") && args[0] === "cache" && args[1] === "purge") {
    return requireApproval("package_cache_pruning", "pip cache purge discards the local wheel cache; reinstalling refills it", displayWords("the local pip wheel cache"));
  }
  // Global/system package uninstall mutates state outside any workspace.
  if (["npm", "pnpm", "yarn", "bun"].includes(exe) && ["uninstall", "remove", "rm", "un"].includes(args[0]) &&
      args.some(arg => arg === "-g" || arg === "--global")) {
    return hardDeny("system_administration", "global package uninstall mutates system-wide state outside the workspace");
  }
  if (["apt", "apt-get", "dnf", "yum", "pacman", "brew"].includes(exe) &&
      ["remove", "uninstall", "erase", "purge", "autoremove"].includes(args[0] ?? "")) {
    return hardDeny("system_administration", "system package uninstall mutates system-wide state outside the workspace");
  }
  // Windows registry and persisted configuration.
  if (exe === "reg") {
    const verb = args[0]?.toLowerCase();
    if (verb === "add" || verb === "delete") {
      const keyName = args[1] ?? "";
      const root = keyName.split(/[\\/]/)[0] ?? "";
      if (!keyName || dynamicArg || argv[1]?.dynamic) return hardDeny("unresolved_target", "registry mutation with an unresolved root key");
      if (/^\\\\/.test(keyName)) return hardDeny("windows_config_registry", "remote-registry mutation is never approvable");
      if (/^(?:hkcu|hkey_current_user)$/i.test(root)) {
        return requireApproval("windows_config_registry", "HKCU registry change; export the key first (reg export) so the change can be reverted", displayWords(keyName));
      }
      if (REGISTRY_ROOT.test(root)) {
        return hardDeny("windows_config_registry", "machine-wide registry hive mutation is never approvable");
      }
      return hardDeny("unresolved_target", "unresolved registry root key");
    }
  }
  if (exe === "setx") {
    if (args.length === 0) return null;
    if (dynamicArg) return hardDeny("unresolved_target", "setx with a dynamic value cannot be classified");
    if (args.some(arg => /^\/m$/i.test(arg))) {
      return hardDeny("windows_config_registry", "machine-wide environment mutation (setx /M) is never approvable");
    }
    return requireApproval("windows_config_registry", "setx persists a user environment variable in the registry; record the previous value first so it can be restored", displayWords(args[0]));
  }
  if ((exe === "set-itemproperty" || exe === "sp") && dialect === "ps") {
    const direct = args.find(arg => REGISTRY_PATH.test(arg));
    const attached = args.map(arg => /^-[^:]*:(.+)$/.exec(arg)).find(match => match !== null && REGISTRY_PATH.test(match[1]));
    const targetText = direct ?? attached?.[1];
    if (!targetText) return null; // Filesystem-provider property writes stay on the unchanged allow path.
    if (/^(?:hkcu|hkey_current_user):/i.test(targetText)) {
      return requireApproval("windows_config_registry", "HKCU registry change via Set-ItemProperty; export the key first so the change can be reverted", displayWords(targetText));
    }
    return hardDeny("windows_config_registry", "machine-wide or unknown-hive registry mutation via Set-ItemProperty is never approvable");
  }
  // Ordinary services and processes; security-state mutations stay denied.
  if (exe === "taskkill") {
    const targets: string[] = [];
    for (let i = 0; i < args.length; i++) {
      const attached = /^\/(?:pid|im)(?::\s*(.+))?$/i.exec(args[i]);
      if (attached) {
        if (attached[1] !== undefined) targets.push(attached[1]);
        else if (args[i + 1] !== undefined) targets.push(args[++i]);
      }
      if (/^\/fi(?:\s|:|$)/i.test(args[i])) return hardDeny("unresolved_target", "taskkill filters select an unenumerable process set");
    }
    if (dynamicArg) return hardDeny("unresolved_target", "taskkill with a dynamic target cannot be classified");
    if (targets.length === 0) return null;
    if (targets.some(target => WINDOWS_SYSTEM_IMAGES.test(target.replace(/^\*$/, "")))) {
      return hardDeny("security_state", "system-critical process termination is never approvable");
    }
    return requireApproval("system_administration", `terminates ${targets.join(", ")}; unsaved state in the terminated process is lost`, displayWords(...targets));
  }
  if (exe === "sc") {
    const verb = args[0]?.toLowerCase();
    if (verb === "config") {
      const service = args[1] ?? "";
      if (dynamicArg || argv[1]?.dynamic) return hardDeny("unresolved_target", "service configuration with an unresolved service name");
      if (WINDOWS_SECURITY_SERVICES.test(service)) {
        return hardDeny("security_state", "security-service reconfiguration (Defender/firewall/security center) is never approvable");
      }
      return requireApproval("system_administration", `changes the configuration of service ${service}; re-run sc config with the previous value to revert`, displayWords(service));
    }
  }
  if (exe === "net") {
    const verb = args[0]?.toLowerCase();
    if (verb === "stop") {
      const service = args[1] ?? "";
      if (dynamicArg || argv[1]?.dynamic) return hardDeny("unresolved_target", "service stop with an unresolved service name");
      if (WINDOWS_SECURITY_SERVICES.test(service)) {
        return hardDeny("security_state", "stopping a security service (Defender/firewall/security center) is never approvable");
      }
      return requireApproval("system_administration", `stops service ${service}; start it again to restore`, displayWords(service));
    }
  }
  if (exe === "systemctl") {
    const verb = args[0]?.toLowerCase();
    if (verb === "restart") {
      const unit = args[1] ?? "";
      if (dynamicArg || argv[1]?.dynamic) return hardDeny("unresolved_target", "systemctl with an unresolved unit name");
      if (LINUX_SECURITY_UNITS.test(unit)) {
        return hardDeny("security_state", "restarting a security unit (firewall/anti-malware/audit) is never approvable");
      }
      return requireApproval("system_administration", `restart of systemd unit ${unit}; brief service interruption until the unit returns`, displayWords(unit));
    }
  }
  if (dialect === "ps" && /^(?:add|set)-mppreference$/.test(exe)) {
    return hardDeny("security_state", "Defender policy mutation (exclusions/preferences) is never approvable");
  }
  return null;
}

/**
 * Classify a command in the dialect of the configured runtime. Consulted only
 * under the verdict path (bashMode "full" with an expanded access profile);
 * callers gate activation via bashVerdictPathActive or classifyBashCommandForCaller.
 * `workspacePath` is the invocation cwd the caller already resolved; an empty
 * string means no cwd was available (literal words are then not canonicalized).
 */
export function classifyCommand(command: string, dialect: SafetyDialect, workspacePath: string, config: CodexProConfig): CommandClassification {
  void config; // Reserved for the pinned interface; mode gating happens in the callers.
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
  const outcomes: Outcome[] = [];
  // Git documents the exact standalone built-in -h form as usage-only.
  // Keep the full inspection and every other denial; do not generalize
  // help to mixed flags, wrappers, global options or compound commands.
  const standaloneGitHelp = inspection.invocations.length === 1 &&
    /^git[ \t]+(?:clean|reset|restore|rebase|rm|mv|prune)[ \t]+-h$/.test(command.trim());
  for (const denial of inspection.denials) {
    if (standaloneGitHelp && denial.context?.kind === "git") continue;
    outcomes.push(analyzeDenial(denial, workspacePath));
  }
  for (const invocation of inspection.invocations) {
    const detected = detectInvocation(invocation, workspacePath);
    if (!detected) continue;
    // xargs appends unenumerable stdin items to any approval-class command.
    outcomes.push(
      invocation.wrappers.includes("xargs") && detected.verdict === "require_approval"
        ? hardDeny("unresolved_target", "xargs appends unenumerable stdin items to the command operands")
        : detected
    );
  }
  const hard = outcomes.find(outcome => outcome.verdict === "hard_deny");
  if (hard) {
    return { verdict: "hard_deny", category: hard.category, reason: hard.reason, affected: [], advisories: [] };
  }
  if (outcomes.length > 0) {
    // Compound commands aggregate the consequences of EVERY approval-class
    // part; deduplication is per binding kind and word, and the set is
    // bounded — exceeding the bound is a hard denial, never a silent
    // truncation that would approve an incomplete target set.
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
    return {
      verdict: "require_approval",
      category: outcomes[0].category,
      reason: redact(outcomes.map(outcome => outcome.reason).join("; ")),
      affected: aggregated,
      advisories: inspection.advisories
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
