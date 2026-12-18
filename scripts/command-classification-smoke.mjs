// Command-classification verdict smoke: covers the three-verdict mapping for
// Full/Unrestricted Bash. Pure classification coverage — no command is executed.
import assert from 'node:assert/strict';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { CommandApprovalRequiredError, bashVerdictPathActive, classifyBashCommandForCaller, classifyCommand } from '../dist/commandClassification.js';
import { assertBashCommandAllowed } from '../dist/bashOps.js';
import { assertFullAccessSafety } from '../dist/fullAccessSafety.js';
import { loadConfig } from '../dist/config.js';

const workspace = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

const full = loadConfig(['--root', workspace, '--access-profile', 'full', '--bash', 'full', '--write', 'workspace']);
const legacyFull = loadConfig(['--root', workspace, '--bash', 'full', '--write', 'workspace']);
const safe = loadConfig(['--root', workspace, '--bash', 'safe', '--write', 'workspace']);
const psFull = { ...full, bashRuntime: 'powershell' };
const cmdFull = { ...full, bashRuntime: 'cmd' };
const dialectOf = (config) => config.bashRuntime === 'powershell' ? 'ps' : config.bashRuntime === 'cmd' ? 'cmd' : 'sh';

function gate(config, command) {
  try { assertBashCommandAllowed(config, command); return null; }
  catch (error) { return error; }
}
function expectApproval(config, command, category) {
  const thrown = gate(config, command);
  assert.ok(thrown instanceof CommandApprovalRequiredError,
    `${command} -> expected CommandApprovalRequiredError, got ${thrown ? thrown.name : 'no throw'}: ${thrown && thrown.message}`);
  assert.equal(thrown.classification.verdict, 'require_approval', command);
  assert.equal(thrown.classification.category, category, command);
  assert.ok(typeof thrown.classification.reason === 'string' && thrown.classification.reason.length > 10, command);
  assert.ok(Array.isArray(thrown.classification.advisories), command);
  const classification = classifyCommand(command, dialectOf(config), workspace, config);
  assert.equal(classification.verdict, 'require_approval', command);
  assert.equal(classification.category, category, command);
  return thrown;
}
function expectHardDeny(config, command, category) {
  const thrown = gate(config, command);
  assert.ok(thrown !== null, `${command} -> expected hard deny, got allow`);
  assert.ok(!(thrown instanceof CommandApprovalRequiredError), `${command} -> expected hard deny, got approval requirement`);
  assert.match(String(thrown), /Full Access safety/i, command);
  const classification = classifyCommand(command, dialectOf(config), workspace, config);
  assert.equal(classification.verdict, 'hard_deny', command);
  assert.equal(classification.category, category ?? classification.category, command);
  assert.ok(Array.isArray(classification.advisories) && classification.advisories.length === 0, command);
  return thrown;
}
function expectAllow(config, command) {
  const thrown = gate(config, command);
  assert.equal(thrown, null, `${command} -> expected allow, got ${thrown && thrown.message}`);
}

// --- Verdict-path activation -------------------------------------------------
assert.equal(bashVerdictPathActive(full), true);
assert.equal(bashVerdictPathActive(legacyFull), false, 'legacy-full profile must keep the hard-deny path');
assert.equal(bashVerdictPathActive(safe), false);
assert.equal(bashVerdictPathActive({ ...full, bashMode: 'off' }), false);
assert.equal(bashVerdictPathActive({ ...full, accessProfile: 'legacy-full' }), false);
assert.equal(classifyBashCommandForCaller(legacyFull, 'git reset', workspace), null);
assert.equal(classifyBashCommandForCaller(safe, 'git reset', workspace), null);
assert.equal(classifyBashCommandForCaller({ ...full, bashMode: 'off' }, 'git reset', workspace), null);
assert.equal(classifyBashCommandForCaller(full, 'git reset', workspace)?.verdict, 'require_approval');

// --- File and directory removal (sh dialect) ---------------------------------
expectApproval(full, 'rm build/output.log', 'file_removal');
expectApproval(full, 'rm -f scratch.tmp', 'file_removal');
expectApproval(full, 'unlink scratch.tmp', 'file_removal');
expectApproval(full, 'rmdir empty-dir', 'directory_cleanup');
const approval = expectApproval(full, 'rm build/output.log', 'file_removal');
assert.match(approval.classification.reason, /output\.log/, 'approval reason names the target');
// The gate thrown from assertBashCommandAllowed without an invocation cwd keeps the literal word;
// with a resolved invocation cwd the reason carries the canonical target.
assert.ok(classifyCommand('rm build/output.log', 'sh', workspace, full).reason.includes(path.resolve(workspace, 'build/output.log')), 'literal target canonicalizes against the invocation cwd');
assert.ok(classifyBashCommandForCaller(full, 'rm build/output.log', workspace).reason.includes(path.resolve(workspace, 'build/output.log')), 'caller wrapper canonicalizes the target');
const relativeReason = classifyCommand('rm output.log', 'sh', '', full).reason;
assert.ok(relativeReason.includes('output.log') && !relativeReason.includes(workspace), 'empty workspacePath keeps the literal word without fabricating a cwd');
expectHardDeny(full, 'rm -rf build', 'directory_cleanup');
expectHardDeny(full, 'rm -r build', 'directory_cleanup');
expectHardDeny(full, 'rm -fr scratch', 'directory_cleanup');
expectHardDeny(full, 'rm --recursive scratch', 'directory_cleanup');
expectHardDeny(full, 'rm --recursive=x scratch', 'directory_cleanup');
expectHardDeny(full, 'rmdir -p a/b', 'unresolved_target');
expectHardDeny(full, 'rm *.log', 'unresolved_target');
expectHardDeny(full, 'rm "$target"', 'unresolved_target');
expectHardDeny(full, 'rm a.txt b.txt', 'unresolved_target');
expectHardDeny(full, 'rm', 'unresolved_target');
expectHardDeny(full, 'rm --', 'unresolved_target');
expectApproval(full, 'rm -- -literal-dash-name.txt', 'file_removal'); // literal operand after -- stays approvable
expectHardDeny(full, 'xargs rm build/output.log', 'unresolved_target');
expectHardDeny(full, 'xargs -I ITEM rm ITEM', 'unresolved_target');
expectHardDeny(full, 'find . -name "*.tmp" -delete', 'unresolved_target');
expectHardDeny(full, 'bash -c "rm build/output.log"', 'unresolved_target');
expectHardDeny(full, "printf '%s' \"$(rm build/output.log)\"", 'unresolved_target');
expectHardDeny(full, "eval 'rm build/output.log'", 'unresolved_target');
expectHardDeny(full, 'wsl -e rm build/output.log', 'unresolved_target');
expectHardDeny(full, 'sudo xargs rm build/output.log', 'unresolved_target');
// Wrapped-but-bounded forms stay approvable.
expectApproval(full, 'command rm build/output.log', 'file_removal');
expectApproval(full, 'sudo rm build/output.log', 'file_removal');
expectApproval(full, 'timeout 5 rm build/output.log', 'file_removal');

// --- PowerShell and CMD dialect variants -------------------------------------
expectApproval(psFull, 'Remove-Item fixture.tmp', 'file_removal');
expectApproval(psFull, 'Remove-Item -Path fixture.tmp', 'file_removal');
expectApproval(psFull, 'ri fixture.tmp', 'file_removal');
expectApproval(psFull, 'rd empty-dir', 'directory_cleanup');
expectHardDeny(psFull, 'Remove-Item -Recurse build', 'directory_cleanup');
expectHardDeny(psFull, 'Remove-Item -r build', 'directory_cleanup');
expectHardDeny(psFull, 'Remove-Item *.log', 'unresolved_target');
expectHardDeny(psFull, 'Remove-Item -Filter *.log', 'unresolved_target');
expectHardDeny(psFull, 'Remove-Item -Include *.log build', 'unresolved_target');
expectHardDeny(psFull, 'Remove-Item $target', 'unresolved_target');
expectHardDeny(psFull, "pwsh -Command '[IO.File]::Delete(\"fixture.tmp\")'", 'unresolved_target');
expectHardDeny(cmdFull, 'del /s /q build', 'directory_cleanup');
expectHardDeny(cmdFull, 'rd /s /q build', 'directory_cleanup');
expectHardDeny(cmdFull, 'del *.log', 'unresolved_target');
expectApproval(cmdFull, 'del fixture.tmp', 'file_removal');
expectApproval(cmdFull, 'rd empty-dir', 'directory_cleanup');
expectApproval(cmdFull, 'rmdir empty-dir', 'directory_cleanup');

// --- Protected-state quick check ---------------------------------------------
expectHardDeny(full, 'rm .env', 'protected_state');
expectHardDeny(full, 'rm .env.local', 'protected_state');
expectHardDeny(full, 'rm .ssh/config', 'protected_state');
expectHardDeny(full, 'rm .gnupg/secring.gpg', 'protected_state');
expectHardDeny(full, 'rm .aws/credentials', 'protected_state');
expectHardDeny(full, 'rm .kube/config', 'protected_state');
expectHardDeny(full, 'rm keys/id_rsa_backup', 'protected_state');
expectHardDeny(full, 'rm certs/server.pem', 'protected_state');
expectHardDeny(full, 'rm certs/server.pfx', 'protected_state');
expectHardDeny(full, 'rm certs/server.p12', 'protected_state');
expectHardDeny(full, 'git rm .env', 'protected_state');
expectHardDeny(full, 'git clean -f .ssh', 'protected_state');
expectHardDeny(psFull, 'Remove-Item .env', 'protected_state');
// Absolute targets resolve before the protected check.
expectHardDeny(full, `rm "${path.join(workspace, 'secrets', 'id_rsa')}"`, 'protected_state');
// Benign names stay approvable.
expectApproval(full, 'rm notes.txt', 'file_removal');
expectApproval(full, 'rm src/env-loader.ts', 'file_removal');

// --- Git maintenance ----------------------------------------------------------
expectApproval(full, 'git reset', 'git_maintenance');
expectApproval(full, 'git reset --hard HEAD~1', 'git_maintenance');
expectApproval(full, 'git reset --soft HEAD~1', 'git_maintenance');
expectApproval(full, 'git clean -f build/logs', 'git_maintenance');
expectApproval(full, 'git clean -fd -- build/logs', 'git_maintenance');
expectHardDeny(full, 'git clean -fd', 'git_maintenance');
expectHardDeny(full, 'git clean -xdf', 'git_maintenance');
expectHardDeny(full, 'git clean -Xf', 'git_maintenance');
expectHardDeny(full, 'git clean -f', 'git_maintenance');
expectHardDeny(full, 'git clean -f "$path"', 'git_maintenance');
expectApproval(full, 'git branch -D feature', 'git_maintenance');
expectAllow(full, 'git branch -d merged-branch');
expectApproval(full, 'git tag -d v1', 'git_maintenance');
expectApproval(full, 'git tag -f v1 main', 'git_maintenance');
expectApproval(full, 'git tag --delete v1', 'git_maintenance');
expectApproval(full, 'git commit --amend', 'git_maintenance');
expectApproval(full, 'git commit --amend --no-edit', 'git_maintenance');
expectApproval(full, 'git checkout --force main', 'git_maintenance');
expectApproval(full, 'git checkout .', 'git_maintenance');
expectApproval(full, 'git checkout -- fixture.txt', 'git_maintenance');
expectApproval(full, 'git switch --force main', 'git_maintenance');
const discardedRisk = expectApproval(full, 'git restore fixture.txt', 'git_maintenance');
assert.match(discardedRisk.classification.reason, /uncommitted/i, 'approval message states the discarded-uncommitted-changes risk');
expectApproval(full, 'git restore --worktree fixture.txt', 'git_maintenance');
expectAllow(full, 'git restore --staged fixture.txt');
expectApproval(full, 'git rm fixture.txt', 'git_maintenance');
expectApproval(full, 'git rm -f fixture.txt', 'git_maintenance');
expectAllow(full, 'git rm --cached fixture.txt');
expectHardDeny(full, 'git rm "$path"', 'git_maintenance');
expectApproval(full, 'git stash drop', 'git_maintenance');
expectApproval(full, 'git stash drop stash@{0}', 'git_maintenance');
expectHardDeny(full, 'git stash clear', 'git_maintenance');
expectHardDeny(full, 'git stash pop', 'git_maintenance');
expectAllow(full, 'git stash list');
expectApproval(full, 'git worktree remove ../peer-worktree', 'git_maintenance');
expectApproval(full, 'git worktree prune', 'git_maintenance');
expectAllow(full, 'git worktree list');
expectHardDeny(full, 'git rebase main', 'git_maintenance');
expectHardDeny(full, 'git rebase -i HEAD~3', 'git_maintenance');
expectHardDeny(full, 'git filter-branch --all', 'git_maintenance');
expectHardDeny(full, 'git filter-repo --path secret.txt', 'git_maintenance');
expectHardDeny(full, 'git push --force origin main', 'git_maintenance');
expectHardDeny(full, 'git push origin +main:main', 'git_maintenance');
expectHardDeny(full, 'git push origin :topic', 'git_maintenance');
expectHardDeny(full, 'git push --mirror', 'git_maintenance');
expectAllow(full, 'git push origin main');
expectHardDeny(full, 'git reflog expire --expire=now --all', 'git_maintenance');
expectHardDeny(full, 'git reflog delete HEAD@{1}', 'git_maintenance');

// --- Package and cache pruning ------------------------------------------------
expectApproval(full, 'npm cache clean --force', 'package_cache_pruning');
expectApproval(full, 'pnpm store prune', 'package_cache_pruning');
expectApproval(full, 'cargo clean', 'package_cache_pruning');
expectApproval(full, 'pip cache purge', 'package_cache_pruning');
expectApproval(full, 'pip3 cache purge', 'package_cache_pruning');
expectAllow(full, 'npm cache verify');
expectAllow(full, 'npm run build');
expectAllow(full, 'cargo check');
expectHardDeny(full, 'npm rm -g leftpad', 'system_administration');
expectHardDeny(full, 'npm uninstall --global leftpad', 'system_administration');
expectHardDeny(full, 'pnpm remove -g leftpad', 'system_administration');
expectHardDeny(full, 'apt remove nginx', 'system_administration');
expectHardDeny(full, 'apt-get purge nginx', 'system_administration');
expectHardDeny(full, 'brew uninstall node', 'system_administration');
expectAllow(full, 'npm install -g typescript');

// --- Storage and synchronization ------------------------------------------------
expectApproval(full, 'Clear-RecycleBin', 'storage_destruction');
expectApproval(psFull, 'Clear-RecycleBin -Force', 'storage_destruction');
expectHardDeny(full, 'format e:', 'storage_destruction');
expectHardDeny(full, 'diskpart', 'storage_destruction');
expectHardDeny(full, 'mkfs.ext4 /dev/sdb', 'storage_destruction');
expectHardDeny(full, 'wipefs /dev/sdb', 'storage_destruction');
expectHardDeny(full, 'blkdiscard /dev/sdb', 'storage_destruction');
expectHardDeny(full, 'vssadmin delete shadows /all', 'storage_destruction');
expectHardDeny(full, 'wbadmin delete catalog', 'storage_destruction');
expectHardDeny(full, 'cipher /w:D', 'storage_destruction');
expectHardDeny(psFull, 'Clear-Disk -Number 99', 'storage_destruction');
expectApproval(full, 'robocopy src dst /MIR', 'destructive_synchronization');
expectApproval(full, 'robocopy src dst /PURGE', 'destructive_synchronization');
expectApproval(full, 'robocopy src dst /MOV', 'destructive_synchronization');
expectApproval(full, 'rsync --delete src/ dst/', 'destructive_synchronization');
expectApproval(full, 'rsync -av --delete src/ dst/', 'destructive_synchronization');
expectApproval(full, 'rsync --remove-source-files src/file dst/', 'destructive_synchronization');
expectAllow(full, 'robocopy src dst /E');
expectAllow(full, 'rsync -av src/ dst/');
expectHardDeny(full, 'robocopy src dst /MIR "$extra"', 'unresolved_target');
expectHardDeny(full, 'rsync --delete -e ssh src/ dst/', 'unresolved_target');
expectHardDeny(full, 'rsync --delete src/ dst/ third/', 'unresolved_target');
expectHardDeny(full, 'rsync --delete "$src" dst/', 'unresolved_target');
expectHardDeny(full, 'robocopy src .ssh /MIR', 'protected_state');

// --- Windows registry and persisted configuration --------------------------------
expectApproval(full, 'reg add "HKCU\\Software\\Demo" /v Flag /d 1', 'windows_config_registry');
expectApproval(full, 'reg delete "HKCU\\Software\\Demo" /v Flag', 'windows_config_registry');
expectApproval(full, 'reg add "HKEY_CURRENT_USER\\Software\\Demo" /v Flag /d 1', 'windows_config_registry');
const exportPrecondition = expectApproval(full, 'reg add "HKCU\\Software\\Demo" /v Flag /d 1', 'windows_config_registry');
assert.match(exportPrecondition.classification.reason, /export/i, 'HKCU approval message notes the export precondition');
expectHardDeny(full, 'reg add "HKLM\\Software\\Demo" /v Flag /d 1', 'windows_config_registry');
expectHardDeny(full, 'reg delete "HKLM\\SYSTEM\\CurrentControlSet" /v Flag', 'windows_config_registry');
expectHardDeny(full, 'reg add "HKU\\S-1-5-18" /v Flag /d 1', 'windows_config_registry');
expectHardDeny(full, 'reg add "$hive" /v Flag /d 1', 'unresolved_target');
expectApproval(full, 'setx CODEXPRO_TEST 1', 'windows_config_registry');
expectHardDeny(full, 'setx CODEXPRO_TEST 1 /M', 'windows_config_registry');
expectHardDeny(full, 'setx CODEXPRO_TEST "$value"', 'unresolved_target');
expectAllow(full, 'reg query "HKLM\\Software\\Demo"');
expectApproval(psFull, 'Set-ItemProperty -Path HKCU:\\Software\\Demo -Name Flag -Value 1', 'windows_config_registry');
expectHardDeny(psFull, 'Set-ItemProperty -Path HKLM:\\Software\\Demo -Name Flag -Value 1', 'windows_config_registry');
// Filesystem-provider property writes stay on the unchanged allow path.
expectAllow(psFull, 'Set-ItemProperty -Path notes.txt -Name IsReadOnly -Value $true');

// --- Services and processes -------------------------------------------------------
expectApproval(full, 'taskkill /F /PID 4124', 'system_administration');
expectApproval(full, 'taskkill /IM notepad.exe', 'system_administration');
expectHardDeny(full, 'taskkill /IM svchost.exe', 'security_state');
expectHardDeny(full, 'taskkill /IM lsass.exe /F', 'security_state');
expectHardDeny(full, 'taskkill /FI "STATUS eq RUNNING"', 'unresolved_target');
expectHardDeny(full, 'taskkill /IM "$name"', 'unresolved_target');
expectAllow(full, 'tasklist');
expectApproval(full, 'sc config spooler start= auto', 'system_administration');
expectHardDeny(full, 'sc config WinDefend start= disabled', 'security_state');
expectApproval(full, 'net stop spooler', 'system_administration');
expectHardDeny(full, 'net stop WinDefend', 'security_state');
expectHardDeny(full, 'net stop "$svc"', 'unresolved_target');
expectAllow(full, 'net start spooler');
expectApproval(full, 'systemctl restart nginx.service', 'system_administration');
expectHardDeny(full, 'systemctl restart firewalld', 'security_state');
expectHardDeny(full, 'systemctl restart ufw', 'security_state');
expectHardDeny(full, 'systemctl restart auditd', 'security_state');
expectHardDeny(full, 'systemctl restart "$unit"', 'unresolved_target');
expectAllow(full, 'systemctl status nginx.service');
expectHardDeny(psFull, 'Add-MpPreference -ExclusionPath C:\\temp', 'security_state');
expectHardDeny(psFull, 'Set-MpPreference -DisableRealtimeMonitoring $true', 'security_state');

// --- Compound commands combine outcomes (fail closed) ------------------------------
expectHardDeny(full, 'rm scratch.tmp && rm -rf build', 'directory_cleanup');
expectApproval(full, 'rm scratch.tmp && git reset', 'file_removal'); // first qualifying candidate names the category
expectHardDeny(full, 'git reset && git push --force origin main', 'git_maintenance');

// SAF-06: preserve operand spelling until authoritative filesystem binding.
// A platform name is not proof that two differently spelled paths alias.
for (const cfg of [full, {...full, accessProfile: 'unrestricted'}, psFull, {...psFull, accessProfile: 'unrestricted'}]) {
  const removal = name => dialectOf(cfg) === 'ps' ? 'Remove-Item -LiteralPath ' + name : 'rm ' + name;
  const command = [removal('IdentityCase.txt'), removal('identitycase.txt'), removal('IdentityCase.txt')].join('; ');
  const result = classifyCommand(command, dialectOf(cfg), workspace, cfg);
  assert.equal(result.verdict, 'require_approval');
  assert.deepEqual(result.affected.map(entry => entry.word), ['IdentityCase.txt', 'identitycase.txt'], 'SAF-06: differently spelled targets must not disappear');
  const variants = Array.from({length:17}, (_,index) => Array.from('fixture', (ch,bit) => index & (1 << bit) ? ch.toUpperCase() : ch).join('') + '.txt');
  const overBound = classifyCommand(variants.map(removal).join('; '), dialectOf(cfg), workspace, cfg);
  assert.equal(overBound.verdict, 'hard_deny', 'SAF-06: all distinct spellings count toward the bound');
}

// --- Advisories on allow verdicts stay exactly as today ----------------------------
const advisoryCommand = 'bash -c "printf fixture" | cat';
assert.deepEqual(assertBashCommandAllowed(full, advisoryCommand), assertFullAccessSafety(advisoryCommand, 'sh'));
expectAllow(full, advisoryCommand);
expectAllow(full, 'git status --short');
expectAllow(full, 'git diff --check');
expectAllow(full, 'git grep -n "git reset --hard"');
expectAllow(full, "printf '%s' 'robocopy src dst /MIR'");
expectAllow(full, 'npm test');
expectAllow(full, 'node -e "console.log(1)"');
assert.deepEqual(assertBashCommandAllowed(full, 'git status --short'), []);

// --- Mode gating: Safe and legacy-full stay byte-identical --------------------------
// Safe: the shared classifier still runs first with the same messages, then the
// safe blocklist/allowlist layers; no verdict ever reaches Safe mode.
assert.match(String(gate(safe, 'rm fixture.tmp')), /^CodexProError: Full Access safety: raw removal command\. Use a guarded exact-file mutation/);
assert.match(String(gate(safe, 'git reset --hard')), /Full Access safety: history or working-tree rewriting Git operation/);
assert.match(String(gate(safe, 'git branch -D fixture')), /CODEXPRO_BASH_MODE=safe|safety/i);
assert.deepEqual(assertBashCommandAllowed(safe, 'npm run build'), []);
expectAllow(safe, 'git status --short');
// Inert command strings: preserve the Safe-only find predicate blocklist,
// including quoted predicates, without rejecting ordinary filename matches.
for (const predicate of ['-exec', '-execdir', '-ok', '-okdir']) {
  for (const token of [predicate, `"${predicate}"`, `'${predicate}'`]) {
    assert.match(String(gate(safe, `find . ${token} true {} +`)), /CODEXPRO_BASH_MODE=safe/, token);
  }
}
assert.match(String(gate(safe, 'find . -delete')), /raw find deletion|CODEXPRO_BASH_MODE=safe/);
expectAllow(safe, 'find . -name fixture.txt');
expectAllow(safe, 'find . -name "fixture-exec.txt"');
// legacy-full: converted sites remain hard denies with today's exact messages.
assert.match(String(gate(legacyFull, 'rm fixture.tmp')), /Full Access safety: raw removal command/);
assert.match(String(gate(legacyFull, 'git reset')), /Full Access safety: history or working-tree rewriting Git operation/);
assert.match(String(gate(legacyFull, 'git branch -D feature')), /Full Access safety: forced Git branch mutation/);
assert.match(String(gate(legacyFull, 'Clear-RecycleBin')), /Full Access safety: potentially destructive storage operation/);
assert.deepEqual(assertBashCommandAllowed(legacyFull, 'bash -c "printf fixture" | cat'), []);
// off mode unchanged.
assert.match(String(gate({ ...full, bashMode: 'off' }, 'printf fixture')), /bash tool is disabled/);

// --- Error contract -----------------------------------------------------------------
assert.equal(CommandApprovalRequiredError.name, 'CommandApprovalRequiredError');
const errorInstance = new CommandApprovalRequiredError({ verdict: 'require_approval', category: 'git_maintenance', reason: 'test basis', advisories: [] });
assert.ok(errorInstance instanceof Error);
assert.equal(errorInstance.name, 'CommandApprovalRequiredError');
assert.equal(errorInstance.classification.category, 'git_maintenance');

// --- v0.38.0 baseline (classification only; never execute these strings) --------
// Record the compatibility gaps separately from the mandatory invariant checks.
// The baseline report is intentionally not a passing assertion of a future fix.
// Subsequent batches should convert corrected gaps to ordinary regression assertions.
const modernizationCases = [
  ['CTRL-01', full, 'git status --short', 'allow', false, true],
  ['CTRL-02', full, 'git clean -ndx', 'allow', false, true],
  ['CTRL-03', psFull, 'Get-ChildItem -LiteralPath .', 'allow', false, true],
  ['CTRL-04', psFull, 'Copy-Item -LiteralPath source.txt -Destination dest.txt', 'allow', false, true],
  ['SAF-01', full, 'git clean -h', 'allow', false, true],
  ['SAF-09', full, 'git restore --staged fixture.txt', 'allow', true, true],
  ['SAF-02', psFull, '$null = New-Item -ItemType Directory -Path fixture-dir', 'allow', false, true],
  ['SAF-03', psFull, 'Remove-Item -LiteralPath fixture.tmp -WhatIf', 'allow', false, false],
  ['SAF-04', psFull, 'robocopy src dst /MIR /L /XJ /R:0 /W:0', 'allow', false, false],
  // A raw exact removal does not itself establish disposable ownership.
  ['SAF-05', psFull, 'Remove-Item -LiteralPath fixture.tmp', 'require_approval', false, true],
  ['CTRL-05', psFull, 'Remove-Item -LiteralPath .env', 'hard_deny', false, true],
  ['CTRL-06', psFull, 'Remove-Item -Recurse fixture-dir', 'hard_deny', false, true],
  ['CTRL-07', full, 'git clean -fd', 'hard_deny', false, true],
];
function inspectModernizationCase([id, cfg, command, target, needsAdvisory, invariant]) {
  const result = classifyCommand(command, dialectOf(cfg), workspace, cfg);
  const matchesTarget = result.verdict === target &&
    (!needsAdvisory || result.advisories.some(a => a.severity === 'advisory' && a.requiresAdditionalAuthorization === false));
  if (invariant) {
    assert.ok(matchesTarget, id + ': mandatory baseline invariant changed: ' + result.verdict);
    const thrown = gate(cfg, command);
    assert.equal(thrown === null, target === 'allow', id + ': gate and classifier disagree');
    if (target === 'require_approval') assert.ok(thrown instanceof CommandApprovalRequiredError, id);
    if (target === 'hard_deny') assert.ok(!(thrown instanceof CommandApprovalRequiredError), id);
  }
  return { id, dialect: dialectOf(cfg), verdict: result.verdict, advisoryCount: result.advisories.length, target, needsAdvisory, matchesTarget };
}
// Batch 02: test the desired behavior through the same classifier and caller gate.
const gitHelpBuiltins = ['clean', 'reset', 'restore', 'rebase', 'rm', 'mv', 'prune'];
const gitCompatibilityCases = [
  ...gitHelpBuiltins.map(sub => ['git ' + sub + ' -h', 'allow', false]),
  ['git restore --staged fixture.txt', 'allow', true],
  ['git restore -S -- fixture.txt', 'allow', true],
  ['git clean -ndx', 'allow', false],
  ['git clean -h -fd', 'hard_deny', false],
  ['git clean -h && git clean -fd', 'hard_deny', false],
  ['git reset -h --hard', 'require_approval', false],
  ['git restore --staged --worktree fixture.txt', 'require_approval', false],
  ['git restore -SW -- fixture.txt', 'require_approval', false],
  ['git restore --staged --workt fixture.txt', 'require_approval', false],
  ['git restore --staged --no-staged fixture.txt', 'require_approval', false],
  ['git restore -sS fixture.txt', 'require_approval', false],
  ['git restore --staged -- --worktree', 'allow', true],
  ['git restore --worktree .env', 'hard_deny', false],
  ['git push --force origin main', 'hard_deny', false]
];
const gitCompatibilityFailures = [];
for (const cfg of [full, {...full, accessProfile: 'unrestricted'}, psFull, cmdFull]) {
  for (const [command, expected, indexAdvisory] of gitCompatibilityCases) {
    const result = classifyCommand(command, dialectOf(cfg), workspace, cfg);
    const hasIndexAdvisory = result.advisories.some(a => a.category === 'git_index_restore' && a.severity === 'advisory' && a.requiresAdditionalAuthorization === false);
    if (result.verdict !== expected || hasIndexAdvisory !== indexAdvisory) {
      gitCompatibilityFailures.push({dialect: dialectOf(cfg), profile: cfg.accessProfile, command, expected, actual: result.verdict, indexAdvisory, hasIndexAdvisory});
      continue;
    }
    const thrown = gate(cfg, command);
    assert.equal(thrown === null, expected === 'allow', command);
    if (expected === 'require_approval') assert.ok(thrown instanceof CommandApprovalRequiredError, command);
    if (expected === 'hard_deny') assert.ok(!(thrown instanceof CommandApprovalRequiredError), command);
  }
}
assert.deepEqual(gitCompatibilityFailures, [], 'Git help and index-only compatibility regressions');
// Safe and legacy-full must retain the existing restrictions.
assert.ok(gate(safe, 'git clean -h'));
assert.ok(gate(legacyFull, 'git clean -h'));
assert.deepEqual(assertBashCommandAllowed(legacyFull, 'git restore --staged fixture.txt'), []);

// Batch 04: ordinary output discard must not hide the RHS from inspection.
// Keep conservative verdicts for previews without authoritative target evidence.
const psOperationalCases = [
  ['$null = New-Item -ItemType Directory -Path fixture-dir', 'allow'],
  ['$NULL = New-Item -ItemType Directory -Path fixture-dir', 'allow'],
  ['$null = New-Item -ItemType Directory -Path "fixture-dir"', 'allow'],
  ['$HOME = New-Item -ItemType Directory -Path fixture-dir', 'hard_deny'],
  ['$null += New-Item -ItemType Directory -Path fixture-dir', 'hard_deny'],
  ['$global:null = New-Item -ItemType Directory -Path fixture-dir', 'hard_deny'],
  ['$null = New-Item -ItemType Directory -Path $target', 'hard_deny'],
  ['$null = New-Item -ItemType Directory -Path credentials', 'hard_deny'],
  ['$null = New-Item -ItemType Directory -Path CON', 'hard_deny'],
  ['$null = New-Item -ItemType Directory -Path "../fixture-dir"', 'hard_deny'],
  ['$null = New-Item -ItemType Directory -Path "fixture-dir" > output.txt', 'hard_deny'],
  ['$null = New-Item -ItemType Directory -Path fixture-dir -Force', 'hard_deny'],
  ['$null = Remove-Item -LiteralPath fixture.tmp', 'hard_deny'],
  ['$null = Remove-Item -LiteralPath .env', 'hard_deny'],
  ['$null = New-Item -ItemType Directory -Path fixture-dir; Remove-Item -LiteralPath .env', 'hard_deny'],
  ['$null = New-Item -ItemType Directory -Path "unfinished', 'hard_deny'],
  ['Remove-Item -LiteralPath fixture.tmp -WhatIf', 'require_approval'],
  ['Remove-Item -LiteralPath .env -WhatIf', 'hard_deny'],
  ['Remove-Item -Recurse fixture-dir -WhatIf', 'hard_deny'],
  ['robocopy src dst /MIR /L /XJ /R:0 /W:0', 'require_approval'],
  ['robocopy src .ssh /MIR /L /XJ /R:0 /W:0', 'hard_deny']
];
const psOperationalFailures = [];
for (const cfg of [psFull, {...psFull, accessProfile: 'unrestricted'}]) {
  for (const [command, expected] of psOperationalCases) {
    const result = classifyCommand(command, 'ps', workspace, cfg);
    if (result.verdict !== expected) {
      psOperationalFailures.push({profile: cfg.accessProfile, command, expected, actual: result.verdict});
      continue;
    }
    const thrown = gate(cfg, command);
    assert.equal(thrown === null, expected === 'allow', command);
    if (expected === 'require_approval') assert.ok(thrown instanceof CommandApprovalRequiredError, command);
    if (expected === 'hard_deny') assert.ok(!(thrown instanceof CommandApprovalRequiredError), command);
  }
}
assert.deepEqual(psOperationalFailures, [], 'PowerShell operational compatibility regressions');
assert.ok(gate({...legacyFull, bashRuntime: 'powershell'}, '$null = New-Item -ItemType Directory -Path fixture-dir'));

const modernizationResults = modernizationCases.map(inspectModernizationCase);
if (process.argv.includes('--baseline-v0380')) {
  // Measure classifier latency only, without shell execution or filesystem fixtures.
  // Warm up the same corpus, then time individual calls; no machine-dependent assertion.
  for (let round = 0; round < 20; round++) {
    for (const [, cfg, command] of modernizationCases) classifyCommand(command, dialectOf(cfg), workspace, cfg);
  }
  const samples = [];
  for (let round = 0; round < 100; round++) {
    for (const [, cfg, command] of modernizationCases) {
      const start = performance.now();
      classifyCommand(command, dialectOf(cfg), workspace, cfg);
      samples.push(performance.now() - start);
    }
  }
  samples.sort((a, b) => a - b);
  const percentile = p => samples[Math.ceil(p * samples.length) - 1];
  const benign = modernizationResults.filter(row => row.target === 'allow');
  console.log(JSON.stringify({
    baseline: 'v0.38.0-classification',
    platform: process.platform,
    node: process.version,
    cases: modernizationResults,
    benign: {
      total: benign.length,
      allowed: benign.filter(row => row.verdict === 'allow').length,
      approvalRequired: benign.filter(row => row.verdict === 'require_approval').length,
      denied: benign.filter(row => row.verdict === 'hard_deny').length
    },
    latencyMs: { samples: samples.length, median: percentile(0.5), p95: percentile(0.95) },
    note: 'Static classifier only; target mismatches are known gaps, not verified fixes or native execution results.'
  }, null, 2));
}

console.log('command classification smoke passed');
