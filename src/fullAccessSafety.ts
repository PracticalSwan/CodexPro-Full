import { CodexProError } from "./guard.js";

// Bounded static accident prevention, not an interpreter or OS sandbox.
export const MAX_BASH_COMMAND_UTF16 = 100_000;
export type SafetyDialect = "sh" | "ps" | "cmd";
type Dialect = SafetyDialect;
export type SafetyWord = Readonly<{ text: string; dynamic: boolean; quoted: boolean }>;
type Word = { text: string; dynamic: boolean; quoted: boolean };
type HereDoc = { delimiter: string; quoted: boolean; stripTabs: boolean; shell: boolean };

// Structured facts carried by remappable deny sites so the command classifier
// (src/commandClassification.ts) can judge targets without a second parse.
// Sites without a context deny unconditionally and are never remappable; events
// observed inside nested payload/substitution inspection are likewise refused
// continuation by denyOrRecord so opaque nesting always stays a hard denial.
export type SafetyDenialContext =
  | { readonly kind: "removal"; readonly exe: string; readonly dialect: SafetyDialect; readonly argv: readonly SafetyWord[]; readonly stdinFed: boolean }
  | { readonly kind: "git"; readonly sub: string; readonly rest: readonly SafetyWord[] }
  | { readonly kind: "sync"; readonly exe: string; readonly argv: readonly SafetyWord[] }
  | { readonly kind: "recycle_bin" }
  | { readonly kind: "storage_destruction"; readonly exe: string }
  | { readonly kind: "variable_mutation"; readonly scope: "reserved" | "unresolved" }
  | { readonly kind: "opaque_file_delete" }
  | { readonly kind: "find_deletion" }
  | { readonly kind: "dynamic_evaluation" }
  | { readonly kind: "encoded_command" }
  | { readonly kind: "stdin_command" }
  | { readonly kind: "env_split" }
  | { readonly kind: "elevated_quoted_payload" }
  | { readonly kind: "dynamic_invocation" };
export interface SafetyDenialEvent {
  readonly reason: string;
  readonly context?: SafetyDenialContext;
}
export interface SafetyCommandInvocation {
  readonly exe: string;
  readonly head: string;
  readonly dialect: SafetyDialect;
  readonly argv: readonly SafetyWord[];
  readonly nested: boolean;
  /** Wrapper executables consumed before the head (e.g. sudo, env, xargs). */
  readonly wrappers: readonly string[];
}
export interface SafetyClassifiedInspection {
  readonly advisories: SafetyAdvisory[];
  readonly denials: readonly SafetyDenialEvent[];
  readonly invocations: readonly SafetyCommandInvocation[];
  readonly blockedReason: string | null;
}

const advisoryReasons = {
  compound_command: "Compound shell structure was inspected. Static checks cannot establish every subprocess effect.",
  shell_wrapper: "A shell or command wrapper was inspected. Its runtime behavior remains subject to the existing authorization boundary.",
  dynamic_arguments: "Runtime argument expansion was detected. Static inspection does not prove the expanded values.",
  custom_script: "Script or interpreter execution can have effects not represented by the command text.",
  system_utility: "A system utility was detected. Existing OS permissions and operation authorization still apply.",
  git_index_restore: "Git index restoration can replace staged-only content. Confirm the intended paths, preserve staged changes and verify that working-tree files are unchanged.",
  preview_dry_run: "A recognized dry-run/preview flag was present. The destructive operation performs no effect; use the listing to verify the affected set."
} as const;
type AdvisoryCategory = keyof typeof advisoryReasons;
export interface SafetyAdvisory {
  // Inspector findings use the AdvisoryCategory keys; the command classifier
  // additionally emits warning/preview advisories keyed by its own risk
  // categories (e.g. git_maintenance, preview_dry_run).
  category: AdvisoryCategory | (string & {});
  severity: "advisory";
  reason: string;
  requiresAdditionalAuthorization: false;
}
const removal = new Set(["rm", "rmdir", "unlink", "del", "erase", "rd", "ri", "remove-item", "clear-item", "clear-content", "clc"]);
const shells = new Set(["bash", "sh", "zsh", "dash", "ksh", "powershell", "pwsh", "cmd"]);
const prefixes = new Set(["then", "do", "else", "elif", "if", "while", "until", "!"]);
const reservedVariables = /^(?:(?:global|script|local|private):)?(?:home|pid|pshome|psversiontable|pwd|host|error|args|input|matches|psitem|_|executioncontext|myinvocation|lastexitcode|pscommandpath|psscriptroot|null|true|false)$/i;
const variableMutators = new Set(["set-variable", "new-variable", "clear-variable", "remove-variable", "sv", "nv", "clv", "rv"]);
function inspectVariableMutation(argv: Word[]): void {
  let target: Word | undefined;
  for (let i = 0; i < argv.length; i++) {
    const match = /^-na(?:m(?:e)?)?(?::(.*))?$/i.exec(argv[i].text);
    if (match) {
      target = match[1] === undefined ? argv[i + 1] : { ...argv[i], text: match[1] };
      break;
    }
  }
  target ??= argv[0]?.text.startsWith("-") ? undefined : argv[0];
  if (!target || target.dynamic || !target.text || /[*?\[\]]/.test(target.text)) denyOrRecord("unresolved PowerShell variable mutation target", { kind: "variable_mutation", scope: "unresolved" });
  if (target && target.text && target.text.split(",").some(name => reservedVariables.test(name.trim()))) denyOrRecord("reserved PowerShell variable mutation", { kind: "variable_mutation", scope: "reserved" });
}
// rsync's getopt gives value-taking options the rest of their short cluster or
// the next token as the value, so an `n` inside or after such a value is a
// remote-shell/filter string — not dry-run. `inspectDestructiveUtility` walks
// options with that binding, skipping value tokens (`-en` = `-e n`: not
// dry-run; `-ne` = `-n` then `-e`: inert) (2026-12-28 release review rounds
// 3-4). Exported for the command classifier's operand walk
// (src/commandClassification.ts), so the preview scan and the operand count
// share one getopt binding model.
//
// The long-option sets are transcribed from the rsync 3.4.1 option table
// (byte-identical name set in 3.2.7): bundled popt matches long names
// exactly, has no optional-value or `--no-`-toggle entries, and binds a
// non-optional value from the next token even when it starts with '-'.
// Attached `=value` forms bind inline and no-value options reject `=`
// (parse error, tier moot). A long option outside both sets is a spelling
// this table cannot resolve (prefix build's abbreviation, future option):
// both the dry-run scan and the classifier's operand walk bind its follower
// conservatively — the scan can only under-detect a real preview (keeping
// the destructive warn tier), never manufacture a false one, and on rsync
// versions that reject the spelling outright nothing executes at all
// (2026-12-28 audit follow-up, verified against the bundled popt source).
export const RSYNC_VALUE_SHORT = new Set(["B", "e", "f", "T", "M", "@"]);
export const RSYNC_VALUE_LONG = new Set([
  "address", "backup-dir", "block-size", "bwlimit", "cc", "checksum-choice",
  "checksum-seed", "chmod", "chown", "compare-dest", "compress-choice", "compress-level",
  "config", "contimeout", "copy-as", "copy-dest", "debug", "dparam",
  "early-input", "exclude", "exclude-from", "files-from", "filter", "groupmap",
  "iconv", "include", "include-from", "info", "link-dest", "log-file",
  "log-file-format", "log-format", "max-alloc", "max-delete", "max-size", "min-size",
  "modify-window", "only-write-batch", "out-format", "outbuf", "partial-dir", "password-file",
  "port", "protocol", "read-batch", "remote-option", "rsh", "rsync-path",
  "skip-compress", "sockopts", "stderr", "stop-after", "stop-at", "suffix",
  "temp-dir", "time-limit", "timeout", "usermap", "write-batch", "zc",
  "zl"
]);
export const RSYNC_FLAG_LONG = new Set([
  "8-bit-output", "acls", "append", "append-verify", "archive", "atimes",
  "backup", "blocking-io", "checksum", "compress", "copy-devices", "copy-dirlinks",
  "copy-links", "copy-unsafe-links", "crtimes", "cvs-exclude", "daemon", "del",
  "delay-updates", "delete", "delete-after", "delete-before", "delete-delay", "delete-during",
  "delete-excluded", "delete-missing-args", "detach", "devices", "dirs", "dry-run",
  "executability", "existing", "fake-super", "force", "from0", "fsync",
  "fuzzy", "group", "hard-links", "help", "human-readable", "i-d",
  "i-r", "ignore-errors", "ignore-existing", "ignore-missing-args", "ignore-non-existing", "ignore-times",
  "implied-dirs", "inc-recursive", "inplace", "ipv4", "ipv6", "itemize-changes",
  "keep-dirlinks", "links", "list-only", "mkpath", "motd", "msgs2stderr",
  "munge-links", "new-compress", "no-8", "no-8-bit-output", "no-A", "no-D",
  "no-H", "no-J", "no-N", "no-O", "no-R", "no-S",
  "no-U", "no-W", "no-X", "no-acls", "no-append", "no-atimes",
  "no-backup", "no-blocking-io", "no-bwlimit", "no-c", "no-checksum", "no-compress",
  "no-contimeout", "no-crtimes", "no-d", "no-delay-updates", "no-detach", "no-devices",
  "no-dirs", "no-force", "no-from0", "no-fuzzy", "no-g", "no-group",
  "no-h", "no-hard-links", "no-human-readable", "no-i", "no-i-d", "no-i-r",
  "no-iconv", "no-ignore-errors", "no-implied-dirs", "no-inc-recursive", "no-inplace", "no-itemize-changes",
  "no-l", "no-links", "no-m", "no-mkpath", "no-motd", "no-msgs2stderr",
  "no-munge-links", "no-numeric-ids", "no-o", "no-old-args", "no-omit-dir-times", "no-omit-link-times",
  "no-one-file-system", "no-open-noatime", "no-owner", "no-p", "no-partial", "no-perms",
  "no-progress", "no-protect-args", "no-prune-empty-dirs", "no-r", "no-recursive", "no-relative",
  "no-s", "no-secluded-args", "no-sparse", "no-specials", "no-super", "no-t",
  "no-timeout", "no-times", "no-v", "no-verbose", "no-whole-file", "no-write-devices",
  "no-x", "no-xattrs", "no-y", "no-z", "numeric-ids", "old-args",
  "old-compress", "old-d", "old-dirs", "omit-dir-times", "omit-link-times", "one-file-system",
  "open-noatime", "owner", "partial", "perms", "preallocate", "progress",
  "protect-args", "prune-empty-dirs", "qsort", "quiet", "recursive", "relative",
  "remove-sent-files", "remove-source-files", "safe-links", "secluded-args", "sender", "server",
  "size-only", "sparse", "specials", "stats", "super", "times",
  "trust-sender", "update", "verbose", "version", "whole-file", "write-devices",
  "xattrs"
]);
export function isRsyncValueLong(token: string): boolean {
  return token.startsWith("--") && !token.includes("=") && RSYNC_VALUE_LONG.has(token.slice(2));
}
const RSYNC_FLAG_LONG_DRY_RUN = /^--dry-run(?:=|$)/;

// The sh invoking options that consume the next argv element: bundled short
// options ending at o/O (`bash -vo posix` — host-confirmed to run the
// payload), the +o off-form (zsh/bash: turns options off by name), and the
// interactive rcfile forms — which bind their follower UNCONDITIONALLY,
// dash-leading or not (`bash --rcfile -c deploy.sh` sets rcfile="-c" and
// runs deploy.sh; host-confirmed). A bundle containing c is a -c payload
// carrier, never an option. Exported for the classifier's script gate
// (src/commandClassification.ts), which must bind identically.
export function shInvokingOptionConsumesFollower(token: string): boolean {
  return /^-[a-z]*[oO]$/i.test(token) && !token.toLowerCase().includes("c")
    || token === "+o" || token === "+O" || token === "-O"
    || token === "--rcfile" || token === "--init-file";
}

function inspectDestructiveUtility(exe: string, argv: Word[], findings: Set<AdvisoryCategory>): void {
  const args = argv.map(word => word.text);
  const options = args.slice(0, args.indexOf("--") === -1 ? args.length : args.indexOf("--"));
  // The dry-run scan mirrors getopt value binding:
  // value-taking short and long options consume their value tokens, so `n` in
  // a consumed position is never the dry-run flag. A long option outside both
  // exact sets (a prefix build's abbreviation, a future option) binds its
  // follower conservatively: the scan can only under-detect a real preview
  // (the command keeps its destructive warn tier), never manufacture a false
  // one — and on rsync versions that reject the spelling outright nothing
  // executes at all.
  let rsyncDryRun = false;
  for (let i = 0; i < options.length; i++) {
    const token = options[i];
    if (!token.startsWith("-") || token === "-") continue;
    if (token.startsWith("--")) {
      if (RSYNC_FLAG_LONG_DRY_RUN.test(token)) { rsyncDryRun = true; break; }
      if (token.includes("=")) continue;
      if (RSYNC_VALUE_LONG.has(token.slice(2))) i++;
      else if (!RSYNC_FLAG_LONG.has(token.slice(2))) i++;
      continue;
    }
    const body = token.slice(1);
    for (let c = 0; c < body.length; c++) {
      if (RSYNC_VALUE_SHORT.has(body[c])) {
        if (c + 1 >= body.length) i++; // the value is the next token
        break;
      }
      if (body[c] === "n") rsyncDryRun = true;
    }
  }
  if (exe === "rsync" && rsyncDryRun) {
    // A recognized dry-run performs no synchronization: advisory, not denial.
    findings.add("preview_dry_run");
  } else if (exe === "rsync" && args.some(arg => /^--(?:del(?:=|$)|delete(?:-|=|$)|remove-source-files(?:=|$)|remove-sent-files(?:=|$))/.test(arg))) {
    // The deletion aliases (`--del` = --delete-during, `--remove-sent-files` =
    // the deprecated remove-source-files spelling) ride the same destructive
    // tier. popt binds an option value from the next token without checking
    // for `--`, so a value option can consume the terminator
    // (`--exclude -- --delete`) and the real command still deletes — the
    // alias match therefore runs over the full argv, not the sliced options
    // (a post-terminator operand spelling over-warns, the safe direction).
    denyOrRecord("destructive synchronization", { kind: "sync", exe, argv });
  }
  if (exe === "robocopy" && args.some(arg => /^\/{1,2}l$/i.test(arg))) {
    // /L lists the mirror plan without touching the destination. The doubled
    // //L spelling is what Git Bash passes through for literal switches —
    // recognize it too, or the doubling would bypass the sync inspection.
    findings.add("preview_dry_run");
  } else if (exe === "robocopy" && args.some(arg => /^\/{1,2}(?:mir|purge|mov|move)$/i.test(arg))) denyOrRecord("destructive synchronization or move", { kind: "sync", exe, argv });
  // PowerShell -WhatIf (exact spelling only: -WhatIf:$false stays a real
  // operation) is a no-op preview — but only for the PowerShell cmdlets here,
  // which implement it. The native tools (diskpart, format, vssadmin, ...)
  // do not, so an unrecognized -WhatIf token must never downgrade them
  // (2026-12-28 release review F4).
  const whatIfPreview = args.some(arg => /^-whatif$/i.test(arg)) &&
    (exe === "clear-recyclebin" || ["format-volume", "clear-disk", "remove-partition", "initialize-disk"].includes(exe));
  if (exe === "clear-recyclebin") {
    if (whatIfPreview) findings.add("preview_dry_run");
    else denyOrRecord("potentially destructive storage operation", { kind: "recycle_bin" });
  }
  if (["format", "format-volume", "diskpart", "clear-disk", "remove-partition", "initialize-disk", "wipefs", "blkdiscard"].includes(exe) ||
      /^mkfs(?:\.[\w-]+)?$/.test(exe) ||
      (["vssadmin", "wbadmin", "cipher"].includes(exe) && args.some(arg => /^(?:delete|clean|wipe)$|^\/w:/i.test(arg)))) {
    if (whatIfPreview) findings.add("preview_dry_run");
    else denyOrRecord("potentially destructive storage operation", { kind: "storage_destruction", exe });
  }
  // dd writing to a device/volume is raw primary-storage destruction in the
  // same class as wipefs/mkfs; dd to a regular file stays an ordinary copy.
  // The LAST of= wins (dd processes operands left-to-right, so a second of=
  // overrides the first), and device paths survive slash-normalized
  // spellings (`//dev/sda`, `//./PhysicalDrive0`) that Win32 and POSIX both
  // fold back to the device namespace.
  if (exe === "dd") {
    const output = [...args].reverse().find(arg => /^of=/.test(arg))?.slice(3).replace(/^"(.*)"$/, "$1") ?? "";
    const variants = [output, output.replace(/^\/+/, "/"), output.replace(/\//g, "\\")];
    if (variants.some(value => /^\/dev\/|^\\\\\.\\|^\\\\\?\\|^[a-z]:\\?$/i.test(value))) {
      denyOrRecord("raw write to a device or volume via dd of=", { kind: "storage_destruction", exe });
    }
  }
}
// Tier decision (2026-12-23 operator directive): hard deny() is reserved for
// STRUCTURAL/transport refusals the command classifier cannot map — parse and
// quoting failures, dynamic command/Git-subcommand positions, missing shell or
// WSL payloads, and (via denyOrRecord at nesting depth > 0) opaque nesting.
// Every CONTENT-POLICY risk records a structured denial event through
// denyOrRecord instead, so the command classifier routes it to an operator
// approval (irreversible, broad or high-impact) or a nonblocking warning
// (routine-destructive). assertFullAccessSafety still throws at the recorded
// sites because no deny recorder is installed on the Safe/legacy-full paths.
function deny(reason: string): never {
  if (denyRecorder) blockedDenial ??= reason;
  throw new CodexProError("Full Access safety: " + reason + ". Use a guarded exact-file mutation or an ownership-validated cleanup/reviewed maintenance procedure.");
}
// Classification mode hooks. denyRecorder is installed only by
// inspectFullAccessSafetyForClassification; while it is active, contextual
// (remappable) deny sites at nesting depth zero record their event and let the
// parser continue so every later deny site is still evaluated. Everything else
// denies exactly as before, and the resulting throw names the first blocking
// reason via blockedDenial.
let denyRecorder: ((event: SafetyDenialEvent) => boolean) | null = null;
let invocationRecorder: ((invocation: SafetyCommandInvocation) => void) | null = null;
let blockedDenial: string | null = null;
let nestedInspection = 0;
function denyOrRecord(reason: string, context: SafetyDenialContext): void {
  if (denyRecorder && nestedInspection === 0 && denyRecorder({ reason, context })) return;
  deny(reason);
}
function executable(value: string): string {
  return value.split(/[\\/]/).at(-1)!.toLowerCase().replace(/\.(?:exe|cmd|bat)$/, "");
}
function ansiEscape(input: string, i: number): [string, number] {
  const c = input[i] ?? "";
  const simple: Record<string, string> = { a: "\x07", b: "\b", e: "\x1b", E: "\x1b", f: "\f", n: "\n", r: "\r", t: "\t", v: "\v", "\\": "\\", "'": "'", '"': '"', "?": "?" };
  if (Object.hasOwn(simple, c)) return [simple[c], i];
  const octal = /^[0-7]$/.test(c);
  const digits = c === "x" ? /^[0-9a-fA-F]{1,2}/ : c === "u" ? /^[0-9a-fA-F]{1,4}/ : c === "U" ? /^[0-9a-fA-F]{1,8}/ : octal ? /^[0-7]{1,3}/ : null;
  if (digits) {
    const start = octal ? i : i + 1;
    const match = input.slice(start, start + 8).match(digits);
    if (match) {
      let code = Number.parseInt(match[0], octal ? 8 : 16);
      if (octal || c === "x") code &= 255;
      if (!code || code > 0x10ffff || (code >= 0xd800 && code <= 0xdfff)) deny("ambiguous ANSI-C escape");
      return [String.fromCodePoint(code), start + match[0].length - 1];
    }
  }
  if (c === "c") {
    const next = input[i + 1];
    if (!next || !(next.charCodeAt(0) & 31)) deny("ambiguous ANSI-C control escape");
    return [String.fromCharCode(next.charCodeAt(0) & 31), i + 1];
  }
  return ["\\" + c, i];
}

function inspectGit(findings: Set<AdvisoryCategory>, words: Word[]): void {
  const args = words.map(word => word.text);
  let i = 0;
  while (i < args.length && args[i].startsWith("-")) {
    if (["-C", "-c", "--git-dir", "--work-tree", "--namespace", "--config-env", "--super-prefix"].includes(args[i])) i++;
    i++;
  }
  if (words[i]?.dynamic) deny("dynamic Git subcommand");
  const sub = args[i], rest = args.slice(i + 1);
  const restWords = words.slice(i + 1);
  const gitContext = (): SafetyDenialContext => ({ kind: "git", sub: sub ?? "", rest: restWords });
  const optionEnd = rest.indexOf("--");
  const options: string[] = [];
  const operands = new Set(["-e", "--exclude", "--source", "-s", "--pathspec-from-file", "--expire", "--expire-unreachable"]);
  for (let j = 0; j < (optionEnd === -1 ? rest.length : optionEnd); j++) {
    const value = rest[j];
    options.push(value);
    if (operands.has(value)) j++;
  }
  const has = (...values: string[]) => options.some(v => values.includes(v));
  const short = (letter: string) => options.some(v => /^-[^-]+$/.test(v) && v.slice(1).includes(letter));
  const force = () => options.some(v => /^--force(?:-|=|$)/.test(v)) || short("f");
  if (["reset", "rebase", "filter-branch", "filter-repo"].includes(sub ?? "")) denyOrRecord("history or working-tree rewriting Git operation", gitContext());
  if (sub === "clean" && !has("--dry-run", "-n") && !short("n")) denyOrRecord("destructive Git clean", gitContext());
  if (sub === "push" && (force() || rest.some(v => /^[+:]/.test(v)) || has("--delete", "--mirror", "-d"))) denyOrRecord("force or deletion Git push", gitContext());
  if (sub === "branch" && (short("D") || force())) denyOrRecord("forced Git branch mutation", gitContext());
  if (sub === "commit" && has("--amend")) denyOrRecord("Git commit history rewrite", gitContext());
  if ((sub === "checkout" || sub === "switch") && (force() || (optionEnd !== -1 || has("--discard-changes", "-B", "-C", ".")))) denyOrRecord("destructive Git checkout or switch", gitContext());
  if (sub === "restore") {
    // A short option's attached source/context value is not a location flag.
    // Retain the existing worktree check, including conservative short clusters.
    // Negating staged or abbreviating worktree cannot establish index-only scope.
    const stagedShort = options.some(v => /^-[^-]+$/.test(v) && v.slice(1).split(/[sU]/, 1)[0].includes("S"));
    const possibleWorktree = short("W") || options.some(v =>
      v.startsWith("--") && v.length > 2 && ["--worktree", "--no-staged"].some(option => option.startsWith(v)));
    if ((!has("--staged") && !stagedShort) || possibleWorktree) denyOrRecord("working-tree Git restore", gitContext());
    else findings.add("git_index_restore");
  }
  if (sub === "rm" && !has("--cached", "--dry-run", "-n") && !short("n")) denyOrRecord("working-tree Git removal", gitContext());
  if (sub === "stash" && rest.some(v => ["clear", "drop", "pop"].includes(v))) denyOrRecord("Git stash discard or pop", gitContext());
  if (sub === "worktree" && rest.some(v => ["remove", "prune"].includes(v)) && !has("--dry-run", "-n") && !short("n")) denyOrRecord("Git worktree removal", gitContext());
  if (sub === "reflog" && rest.some(v => ["expire", "delete", "drop"].includes(v)) && !has("--dry-run", "-n") && !short("n")) denyOrRecord("Git reflog removal", gitContext());
  if (sub === "tag" && (force() || short("d") || has("--delete"))) denyOrRecord("forced or deletion Git tag mutation", gitContext());
}

function inspectWords(findings: Set<AdvisoryCategory>, words: Word[], depth: number, dialect: Dialect, heredocs: HereDoc[], invoked = false): void {
  if (!words.length) return;
  if (depth > 12) deny("nested command limit exceeded");
  let i = 0;
  const wrapperChain: string[] = [];
  const skipOptions = (operands: Set<string>, slashStems = false) => {
    while (i < words.length && (words[i].text.startsWith("-") || (slashStems && /^\/{1,2}[a-z]/i.test(words[i].text)))) {
      const option = words[i++].text;
      if (option === "--") break;
      // runas options are cmd-style attached forms (/user:admin, //user via
      // Git Bash path mangling): the value never rides in a separate token,
      // so each slash token is consumed whole and the next word is the
      // payload head — skipping a follower here would eat the payload's own
      // flags instead.
      if (slashStems) continue;
      if (operands.has(option)) i++;
    }
  };
  while (i < words.length) {
    const token = words[i];
    const exe = executable(token.text);
    if (dialect === "sh" && /^[A-Za-z_][A-Za-z0-9_]*=/.test(token.text)) { i++; continue; }
    if (dialect === "ps" && /^\$[\w:]+(?:\[[^\]]*\])?$/.test(token.text) && /^(?:[+*/%-]?=|\+\+|--)$/.test(words[i + 1]?.text ?? "")) {
      if (reservedVariables.test(token.text.slice(1))) denyOrRecord("reserved PowerShell variable assignment", { kind: "variable_mutation", scope: "reserved" });
      return;
    }
    if (prefixes.has(exe) || (dialect === "cmd" && exe === "call")) { i++; continue; }
    if (exe === "command" && ["-v", "-V"].includes(words[i + 1]?.text)) return;
    if (exe === "env" && words.slice(i + 1).some(w => /^(?:-S|--split-string)(?:$|=|[^-])/.test(w.text))) denyOrRecord("opaque env split-string wrapper", { kind: "env_split" });
    if (["command", "exec", "builtin", "nohup", "time", "env", "sudo", "runas", "doas", "pkexec", "timeout", "nice", "xargs", "busybox"].includes(exe)) {
      findings.add("shell_wrapper");
      if (["sudo", "runas", "doas", "pkexec"].includes(exe)) findings.add("system_utility");
      wrapperChain.push(exe);
      i++;
      skipOptions(new Set(exe === "env" ? ["-u", "--unset", "-C", "--chdir"] :
        exe === "sudo" ? ["-u", "-g", "-h", "-p", "-C", "-D", "-R", "-r", "-t", "--user", "--group", "--chdir"] :
        exe === "runas" ? ["/user", "/profile", "/noprofile", "/env", "/savecred", "/showtrustlevels", "/trustlevel"] :
        exe === "doas" ? ["-u", "--user"] :
        exe === "pkexec" ? ["-u", "--user", "--disable-internal-agent"] :
        exe === "xargs" ? ["-I", "-i", "-L", "-l", "-n", "-P", "-s", "-d", "-E", "-e", "-a", "--replace", "--max-lines", "--max-args", "--max-procs", "--max-chars", "--delimiter", "--eof", "--arg-file"] :
        exe === "timeout" ? ["-s", "--signal", "-k", "--kill-after"] : exe === "nice" ? ["-n", "--adjustment"] : exe === "exec" ? ["-a"] : []),
        exe === "runas");
      if (exe === "timeout") i++;
      continue;
    }
    break;
  }
  if (i >= words.length) return;
  const head = words[i], exe = executable(head.text), argv = words.slice(i + 1), args = argv.map(w => w.text);
  if (head.dynamic && dialect === "ps" && !invoked && head.text.startsWith("$")) {
    const assignment = /^\$([\w:]+)(?:[+*/%-]?=|\+\+|--)/.exec(head.text);
    if (assignment && reservedVariables.test(assignment[1])) denyOrRecord("reserved PowerShell variable assignment", { kind: "variable_mutation", scope: "reserved" });
    return; // PowerShell variable expressions do not invoke a command without a call operator.
  }
  if (invocationRecorder) invocationRecorder({ exe, head: head.text, dialect, argv, nested: nestedInspection > 0, wrappers: [...wrapperChain] });
  // An elevation wrapper whose payload is a single quoted string puts the
  // whole command line outside static inspection — the canonical runas form
  // (`runas /user:admin "rd /s /q dir"`) is exactly this shape, and quoting
  // defeats every family rule behind the wrapper. Ask instead of losing the
  // payload; this covers the shared sudo mechanism too.
  if (head.quoted && wrapperChain.some(word => ["sudo", "runas", "doas", "pkexec"].includes(word))) {
    denyOrRecord("elevated wrapper payload is a quoted command string the inspection cannot see inside", { kind: "elevated_quoted_payload" });
  }
  if (head.dynamic) deny("dynamic command position");
  if (argv.some(word => word.dynamic)) findings.add("dynamic_arguments");
  if (/^(?:node|nodejs|python(?:[23](?:\.\d+)?)?|py|ruby|perl|deno|bun|tsx)$/.test(exe) ||
      (["npm", "pnpm", "yarn", "bun"].includes(exe) && ["run", "run-script", "test", "exec", "dlx"].includes(args[0]))) findings.add("custom_script");
  if (["systemctl", "service", "sc", "net", "reg", "schtasks", "get-service", "set-service", "restart-service", "suspend-service", "resume-service", "start-service", "stop-service", "get-process", "stop-process", "tasklist", "taskkill", "stop-computer", "restart-computer", "set-executionpolicy", "start-process", "register-scheduledtask", "unregister-scheduledtask", "start-scheduledtask", "stop-scheduledtask", "set-scheduledtask", "enable-scheduledtask", "disable-scheduledtask", "set-itemproperty", "new-itemproperty", "remove-itemproperty", "clear-itemproperty", "set-item", "new-item", "add-mppreference", "set-mppreference", "remove-mppreference", "wsl"].includes(exe)) findings.add("system_utility");
  // xargs appends unenumerable stdin items to the removal operands, so the
  // target set is never statically bounded when xargs wraps a removal.
  if (removal.has(exe)) {
    if (dialect === "ps" && argv.some(word => /^-whatif$/i.test(word.text))) {
      // -WhatIf performs no removal: advisory, not denial. The explicit
      // -WhatIf:$false form is NOT matched and still records the event.
      findings.add("preview_dry_run");
    } else {
      denyOrRecord("raw removal command", { kind: "removal", exe, dialect, argv, stdinFed: wrapperChain.includes("xargs") });
    }
  }
  if (dialect === "ps" && !head.quoted && /^\[(?:system\.)?io\.(?:file|directory)\]::delete$/i.test(head.text)) denyOrRecord("direct PowerShell filesystem deletion", { kind: "opaque_file_delete" });
  if (exe === "wsl" && ["-e", "--exec"].includes(args[0])) {
    if (argv.length < 2) deny("missing WSL command payload");
    nestedInspection++;
    try { inspectWords(findings, argv.slice(1), depth + 1, "sh", []); } finally { nestedInspection--; }
  } else if (exe === "wsl") {
    // The default form hands everything after WSL's own global options to the
    // WSL default shell, and wsl.exe runs for real under native bash — the
    // same live-execution shape as -e/--exec, so the payload gets the same
    // nested inspection (2026-12-27 audit round 3). `--` ends WSL's options;
    // value-taking options consume their next token; a `~` operand is a
    // start-in-directory directive, not a command; --system enters the
    // system distro (a switch, not a value consumer). When no payload
    // remains, the form launches an interactive WSL shell — an opaque
    // execution surface that hard-denies like every other opaque nesting.
    const wslValueOptions = new Set(["--cd", "-d", "--distribution", "-u", "--user", "--shell-type"]);
    const wslManagementSwitches = new Set(["--list", "--list-online", "--running", "--status", "--version", "--help"]);
    let index = 0;
    let interactiveOnly = args.length === 0;
    while (index < args.length) {
      const arg = args[index].toLowerCase();
      if (arg === "--") { index++; break; }
      if (wslValueOptions.has(arg)) { index += 2; interactiveOnly = true; continue; }
      if (arg === "~" || arg.startsWith("~/")) { index++; interactiveOnly = true; continue; }
      if (wslManagementSwitches.has(arg)) { index++; continue; }
      if (arg.startsWith("-")) { index++; interactiveOnly = arg === "--system"; continue; }
      break;
    }
    if (index >= args.length) {
      if (interactiveOnly) deny("opaque interactive WSL shell");
    } else {
      nestedInspection++;
      try { inspectWords(findings, argv.slice(index), depth + 1, "sh", []); } finally { nestedInspection--; }
    }
  }
  inspectDestructiveUtility(exe, argv, findings);
  if (dialect === "ps" && variableMutators.has(exe)) inspectVariableMutation(argv);
  if (exe === "git") inspectGit(findings, argv);
  if (exe === "find") {
    for (let j = 0; j < args.length; j++) {
      if (args[j] === "-delete") denyOrRecord("raw find deletion", { kind: "find_deletion" });
      if (["-exec", "-execdir", "-ok", "-okdir"].includes(args[j])) {
        let end = j + 1;
        while (end < args.length && ![";", "+"].includes(args[end])) end++;
        nestedInspection++;
        try { inspectWords(findings, argv.slice(j + 1, end), depth + 1, dialect, []); } finally { nestedInspection--; }
        j = end;
      }
    }
  }
  if (exe === "eval" || (dialect === "ps" && ["invoke-expression", "iex"].includes(exe))) {
    if (argv.some(w => w.dynamic)) denyOrRecord("dynamic shell evaluation", { kind: "dynamic_evaluation" });
    nestedInspection++;
    try { inspect(findings, args.join(" "), depth + 1, dialect); } finally { nestedInspection--; }
  }
  if (shells.has(exe)) {
    findings.add("shell_wrapper");
    const ps = exe === "powershell" || exe === "pwsh", cmd = exe === "cmd";
    if (ps && args.some(a => {
      const option = a.toLowerCase().split(":")[0];
      return option === "-ec" || (option.length >= 2 && "-encodedcommand".startsWith(option));
    })) denyOrRecord("opaque encoded PowerShell command", { kind: "encoded_command" });
    // PowerShell binds every prefix of "command" (length >= 1) to -Command and
    // accepts -cwa (CommandWithArgs, pwsh 7.2+); both spellings carry an
    // executable payload and are verified against the installed host. A
    // colon-attached value (-Command:x) is refused by the host itself, so it
    // needs no payload handling here. `-File` must be the LAST parameter: the
    // host reads everything after it as the script path plus script arguments,
    // so a payload spelling following a `-File` token is a script argument —
    // not a payload — and the head runs the script (round-2 review).
    // Value-consuming options are resolved BEFORE the payload search so a
    // consumed position can never be mistaken for a payload carrier
    // (`bash --rcfile -c deploy.sh`: the host binds "-c" as the rcfile value
    // and runs deploy.sh — round-10 review).
    const psValueParam = (stem: string): boolean => {
      const classes: Record<string, "value" | "switch"> = {
        executionpolicy: "value", ep: "value", psconsolefile: "value", inputformat: "value", outputformat: "value", windowstyle: "value",
        version: "value", workingdirectory: "value", configurationname: "value", settingsfile: "value",
        file: "value", command: "value", encodedcommand: "value",
        noprofile: "switch", nologo: "switch", noninteractive: "switch", sta: "switch",
        mta: "switch", noexit: "switch", login: "switch", help: "switch"
      };
      const bare = stem.replace(/^-{1,2}/, "").toLowerCase();
      if (classes[bare] !== undefined) return classes[bare] === "value";
      const expansions = Object.keys(classes).filter(name => name.startsWith(bare));
      // An unresolved stem may still bind its follower at the host (the
      // documented `-ep` abbreviation of -ExecutionPolicy resolves even
      // though "ep" is not a prefix of the long name): consuming here only
      // over-inspects, never stands the payload down (round-5 review).
      if (expansions.length === 0) return true;
      return expansions.every(name => classes[name] === "value");
    };
    const consumesNext: boolean[] = args.map((a, idx) => {
      // args is head-exclusive: the first argv token is a real parameter.
      // A bare token never consumes a follower. The sh family: only the
      // invoking options that take a value consume one (round-7/8/9
      // reviews). cmd switches are slash-form and never dash-consuming.
      if (!a.startsWith("-") && !a.startsWith("+")) return false;
      if (!ps) return !cmd && shInvokingOptionConsumesFollower(a);
      if (a.includes("=") || (a.indexOf(":") > 1)) return false;
      return psValueParam(a);
    });
    const consumedPosition = (idx: number): boolean => idx > 0 && consumesNext[idx - 1];
    let payload = args.findIndex((a, idx) => ps ? /^-(?:c|co|com|comm|comma|comman|command|commandwithargs|cwa)$/i.test(a) && !consumedPosition(idx)
      : cmd ? /^\/\/?(?:[a-z0-9]+\/)*[ck](?:\S.*)?$/i.test(a) && args.slice(0, idx).every(t => t.startsWith("/"))
      : /^-[a-zA-Z]*c/.test(a) && !consumedPosition(idx));
    // A payload spelling that follows a script entry — a bare positional
    // operand, or `-File` for the PowerShell heads — is a script argument
    // (the host runs the script), so the payload rules stand down and the
    // entry itself is nested as an invocation so the same per-word rules
    // apply (round-3 review; round-10 review closed the advisory-only
    // downgrade for destructive entries). The dialects disagree on what
    // counts as a script entry: cmd slash switches (`/d`) are options, and a
    // PowerShell value-class parameter's follower (`-ExecutionPolicy
    // Bypass`) is a parameter value — neither is an entry, and in both cases
    // the host still honors the payload (round-4 review; both shapes
    // reproduced live as false allows before the fix).
    let scriptEntry = -1;
    let fileEntry = false;
    if (payload > 0) {
      for (let idx = 0; idx < payload; idx++) {
        const a = args[idx];
        if (ps && /^-(?:f|fi|fil|file)(?::|$)/i.test(a.split(":")[0])) { fileEntry = true; break; }
        if (!cmd && !a.startsWith("-") && !a.startsWith("+") && !consumedPosition(idx)) { scriptEntry = idx; break; }
      }
      if (scriptEntry !== -1 || fileEntry) {
        payload = -1;
        if (scriptEntry !== -1) {
          // The entry executes as a command with the remaining words as its
          // arguments: nest the real command line so the same per-word rules
          // apply (round-10 review — the naive payload model denied `rm`
          // here only by coincidence, and the corrected model must not
          // downgrade destructive entries to the advisory tier).
          nestedInspection++;
          try { inspect(findings, args.slice(scriptEntry).join(" "), depth + 1, dialect); } finally { nestedInspection--; }
        }
      }
    }
    if (payload >= 0) {
      // cmd's `/c` and `/k` take the remainder of the line: an ATTACHED
      // spelling (`cmd /cdel /q fixture` — host-confirmed) or a MERGED
      // leading-switch form (`cmd /d/cecho hi` — host-confirmed: cmd keeps
      // switch-scanning across slashes within a token) carries the first
      // payload word inside the switch token, so the nested payload
      // reconstructs it in front of the following arguments (round-5/7
      // reviews). The sh family merges quoting the same way:
      // `bash -c'rm -rf x'` folds the whole payload into one token, so the
      // remainder after the c is the command and the following words are its
      // arguments $0, $1, ... — only the remainder is the command
      // (round-10 review). Attached carriers carry their own payload, so the
      // missing-payload deny exempts them.
      const cmdAttached = cmd ? /^\/\/?(?:[a-z0-9]+\/)*[ck](\S.*)$/i.exec(args[payload]) : null;
      const shAttached = !ps && !cmd ? /^-[a-zA-Z]*?c(\S.*)$/.exec(args[payload]) : null;
      if (payload + 1 >= args.length && !cmdAttached && !shAttached) deny("missing shell command payload");
      const selected = ps
        ? argv.slice(payload + 1)
        : cmdAttached
          ? [{ text: cmdAttached[1], dynamic: false, quoted: false } as Word, ...argv.slice(payload + 1)]
          : shAttached
            ? [{ text: shAttached[1], dynamic: false, quoted: false } as Word]
            : cmd
              ? argv.slice(payload + 1)
              : argv.slice(payload + 1, payload + 2);
      if (selected.some(w => w.dynamic)) deny("dynamic shell payload");
      if (ps && selected.length === 1 && selected[0].text === "-") {
        // The host reads the command from standard input when the -Command
        // value is exactly "-"; the payload never appears in argv, so it asks
        // like an opaque encoded command.
        denyOrRecord("opaque stdin shell command", { kind: "stdin_command" });
      }
      nestedInspection++;
      try { inspect(findings, selected.map(w => w.text).join(" "), depth + 1, ps ? "ps" : cmd ? "cmd" : "sh"); } finally { nestedInspection--; }
    } else {
      // A shell head without a payload runs a script file or an interactive
      // session (powershell -File x.ps1, bash script.sh): the execution can
      // have unrepresented effects, so record the same custom_script advisory
      // for every shell family. A `-File` token whose value is exactly `-`
      // reads the commands from standard input — that payload never appears
      // in argv, so it asks exactly like the `-Command -` form (round-3
      // review closes the advisory-only gap).
      if (ps && args.some((a, idx) => /^-(?:f|fi|fil|file):-$/i.test(a) ||
          (/^-(?:f|fi|fil|file)$/i.test(a) && args[idx + 1] === "-"))) {
        denyOrRecord("opaque stdin shell command", { kind: "stdin_command" });
      }
      findings.add("custom_script");
      if (!ps && !cmd) for (const h of heredocs) h.shell = true;
    }
  }
}

function inspect(findings: Set<AdvisoryCategory>, input: string, depth = 0, dialect: Dialect = "sh", expansionOnly = false): void {
  if (depth > 12 || input.length > MAX_BASH_COMMAND_UTF16 || input.includes("\0")) deny("uninspectable nested shell command");
  let words: Word[] = [], text = "", dynamic = false, quoted = false, started = false;
  let quote = expansionOnly ? '"' : "", redirection = "", segmentDocs: HereDoc[] = [], pendingDocs: HereDoc[] = [], invoked = false;
  const flush = () => {
    if (!started) return;
    if (redirection === "<<" || redirection === "<<-") {
      const doc = { delimiter: text, quoted, stripTabs: redirection === "<<-", shell: false };
      segmentDocs.push(doc); pendingDocs.push(doc);
    } else if (!redirection && !expansionOnly) words.push({ text, dynamic, quoted });
    redirection = ""; text = ""; dynamic = false; quoted = false; started = false;
  };
  const end = () => {
    flush();
    if (redirection) deny("missing redirection target");
    if (!expansionOnly) inspectWords(findings, words, depth, dialect, segmentDocs, invoked);
    invoked = false;
    words = []; segmentDocs = [];
  };
  function substitution(start: number): number {
    let level = 1, q = "";
    const stack: string[] = [];
    for (let j = start; j < input.length; j++) {
      const c = input[j];
      if (c === "\\" && q !== "'") { j++; continue; }
      if (q === "'") { if (c === "'") q = ""; continue; }
      if (c === "$" && input[j + 1] === "(") { stack.push(q); q = ""; level++; j++; continue; }
      if (q) { if (c === q) q = ""; continue; }
      if (c === "'" || c === '"') { q = c; continue; }
      if (c === "(") { stack.push(""); level++; }
      if (c === ")") {
        if (--level === 0) return j;
        q = stack.pop() ?? "";
      }
      if (level > 12) deny("nested command limit exceeded");
    }
    return deny("unterminated command substitution");
  }
  for (let i = 0; i < input.length; i++) {
    const c = input[i], next = input[i + 1] ?? "";
    if (quote === "'" && dialect !== "cmd") {
      if (dialect === "ps" && c === "'" && next === "'") { text += "'"; i++; }
      else if (c === "'") quote = ""; else text += c;
      continue;
    }
    if (dialect === "sh" && c === "\\" && (!quote || /[\\$\x60\n]/.test(next) || (!expansionOnly && next === '"'))) {
      if (next === "\n") { i++; continue; }
      if (!next) deny("unterminated shell escape");
      text += next; started = true; quoted ||= !quote; i++; continue;
    }
    if ((dialect === "ps" && c.charCodeAt(0) === 96) || (dialect === "cmd" && c === "^" && !quote)) {
      if (!next) deny("unterminated shell escape");
      if (next !== "\n") { text += next; started = true; } i++; continue;
    }
    if (dialect === "sh" && !quote && c === "$" && next === "'") {
      started = true; quoted = true; i += 2;
      for (; i < input.length && input[i] !== "'"; i++) {
        if (input[i] === "\\") { const decoded = ansiEscape(input, i + 1); text += decoded[0]; i = decoded[1]; }
        else text += input[i];
      }
      if (i === input.length) deny("unterminated ANSI-C quotation");
      continue;
    }
    if ((dialect === "sh" || dialect === "ps") && c === "$" && next === "(") {
      const close = substitution(i + 2);
      nestedInspection++;
      try { inspect(findings, input.slice(i + 2, close), depth + 1, dialect); } finally { nestedInspection--; }
      dynamic = true; started = true; i = close; continue;
    }
    if (dialect === "sh" && c.charCodeAt(0) === 96) {
      let close = i + 1;
      for (; close < input.length && input[close].charCodeAt(0) !== 96; close++) if (input[close] === "\\") close++;
      if (close >= input.length) deny("unterminated command substitution");
      nestedInspection++;
      try { inspect(findings, input.slice(i + 1, close), depth + 1, "sh"); } finally { nestedInspection--; }
      dynamic = true; started = true; i = close; continue;
    }
    if ((c === "$" && dialect !== "cmd") || ((c === "%" || c === "!") && dialect === "cmd")) dynamic = true;
    if (quote) {
      if (c === quote && !expansionOnly) quote = ""; else text += c;
      continue;
    }
    if (c === '"' || (c === "'" && dialect !== "cmd")) { quote = c; quoted = true; started = true; continue; }
    if (dialect === "sh" && c === "#" && !started) { while (i + 1 < input.length && input[i + 1] !== "\n") i++; continue; }
    if ((c === "<" || c === ">") && dialect === "sh") {
      if (next === "(") {
        const close = substitution(i + 2);
        nestedInspection++;
        try { inspect(findings, input.slice(i + 2, close), depth + 1, dialect); } finally { nestedInspection--; }
        dynamic = true; started = true; i = close; continue;
      }
      if (started && /^\d+$/.test(text) && !quoted) { text = ""; started = false; } else flush();
      redirection = c;
      if (next === c) { redirection += next; i++; }
      if (redirection === "<<" && input[i + 1] === "-") { redirection += "-"; i++; }
      else if (redirection === "<<" && input[i + 1] === "<") { redirection += "<"; i++; }
      else if (input[i + 1] === "&" || input[i + 1] === "|" || (c === "<" && input[i + 1] === ">")) redirection += input[++i];
      continue;
    }
    const brace = (c === "{" || c === "}") && !started && (!next || /[\s;]/.test(next));
    if (";&|()\n\r".includes(c) || brace) {
      if (dialect === "ps" && invoked && c === "(" && !started && words.length === 0) denyOrRecord("dynamic PowerShell invocation", { kind: "dynamic_invocation" });
      if (";&|()".includes(c) || brace) findings.add("compound_command");
      end();
      if (dialect === "ps" && c === "&") invoked = true;
      if (c === "\n" && pendingDocs.length) {
        for (const doc of pendingDocs) {
          const start = i + 1;
          let cursor = start, found = false;
          while (cursor <= input.length) {
            const newline = input.indexOf("\n", cursor);
            const last = newline < 0 ? input.length : newline;
            const line = input.slice(cursor, last).replace(/\r$/, "");
            if ((doc.stripTabs ? line.replace(/^\t+/, "") : line) === doc.delimiter) {
              const body = input.slice(start, cursor);
              if (doc.shell) { nestedInspection++; try { inspect(findings, body, depth + 1, "sh"); } finally { nestedInspection--; } }
              else if (!doc.quoted && /[$\x60]/.test(body)) inspect(findings, body, depth + 1, "sh", true);
              i = last; found = true; break;
            }
            if (newline < 0) break;
            cursor = newline + 1;
          }
          if (!found) deny("unterminated here-document");
        }
        pendingDocs = [];
      }
      continue;
    }
    if (/\s/.test(c)) { flush(); continue; }
    text += c; started = true;
  }
  if (quote && !expansionOnly) deny("unterminated shell quotation");
  end();
  if (pendingDocs.length) deny("unterminated here-document");
}

function advisoriesFrom(findings: Set<AdvisoryCategory>): SafetyAdvisory[] {
  return [...findings].map(category => ({category, severity: "advisory", reason: advisoryReasons[category], requiresAdditionalAuthorization: false}));
}

export function assertFullAccessSafety(command: string, dialect: Dialect = "sh"): SafetyAdvisory[] {
  const findings = new Set<AdvisoryCategory>();
  // Any hard denial still throws before advisory results can be returned.
  inspect(findings, command, 0, dialect);
  return advisoriesFrom(findings);
}

// Non-throwing inspection for the command classifier: remappable deny sites
// record structured denial events and continue so the complete set of
// approval candidates is enumerated; every other deny site throws exactly as
// in assertFullAccessSafety and the reason is surfaced as blockedReason.
// Module state is restored even when an unexpected error propagates.
export function inspectFullAccessSafetyForClassification(command: string, dialect: Dialect = "sh"): SafetyClassifiedInspection {
  const findings = new Set<AdvisoryCategory>();
  const denials: SafetyDenialEvent[] = [];
  const invocations: SafetyCommandInvocation[] = [];
  const savedDenyRecorder = denyRecorder, savedInvocationRecorder = invocationRecorder;
  const savedNestedInspection = nestedInspection, savedBlockedDenial = blockedDenial;
  let blockedReason: string | null = null;
  denyRecorder = (event) => { denials.push(event); return true; };
  invocationRecorder = (invocation) => { invocations.push(invocation); };
  nestedInspection = 0;
  blockedDenial = null;
  try {
    inspect(findings, command, 0, dialect);
  } catch (error) {
    if (error instanceof CodexProError) blockedReason = blockedDenial ?? "uninspectable nested shell command";
    else throw error;
  } finally {
    denyRecorder = savedDenyRecorder;
    invocationRecorder = savedInvocationRecorder;
    nestedInspection = savedNestedInspection;
    blockedDenial = savedBlockedDenial;
  }
  return { advisories: advisoriesFrom(findings), denials, invocations, blockedReason };
}
