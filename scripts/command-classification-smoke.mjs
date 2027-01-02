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
// WARN tier: the command executes (no gate) and carries a nonblocking
// double-check advisory keyed by the classifier category.
function expectWarn(config, command, category) {
  const thrown = gate(config, command);
  assert.equal(thrown, null, `${command} -> warn verdict must execute without gating, got ${thrown && thrown.message}`);
  const classification = classifyCommand(command, dialectOf(config), workspace, config);
  assert.equal(classification.verdict, 'warn', command);
  assert.equal(classification.category, category, command);
  assert.ok(typeof classification.reason === 'string' && classification.reason.length > 10, command);
  assert.ok(classification.advisories.some(a => a.category === category), `${command} -> warn advisory must carry ${category}`);
  return classification;
}
// ALLOW + advisory tier: the command executes and the stated advisory names the
// recoverable consequence.
function expectAllowAdvisory(config, command, category) {
  const thrown = gate(config, command);
  assert.equal(thrown, null, `${command} -> expected allow, got ${thrown && thrown.message}`);
  const classification = classifyCommand(command, dialectOf(config), workspace, config);
  assert.equal(classification.verdict, 'allow', command);
  assert.ok(classification.advisories.some(a => a.category === category), `${command} -> allow advisory must carry ${category}`);
  return classification;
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
assert.equal(classifyBashCommandForCaller(full, 'git reset', workspace)?.verdict, 'warn');

// --- File and directory removal (sh dialect) ---------------------------------
expectAllowAdvisory(full, 'rm build/output.log', 'file_removal');
expectAllowAdvisory(full, 'rm -f scratch.tmp', 'file_removal');
expectAllowAdvisory(full, 'unlink scratch.tmp', 'file_removal');
expectAllowAdvisory(full, 'rmdir empty-dir', 'directory_cleanup');
const removalAdvisory = classifyCommand('rm build/output.log', 'sh', workspace, full);
assert.equal(removalAdvisory.verdict, 'allow');
assert.match(removalAdvisory.reason, /output\.log/, 'allow advisory reason names the target');
// The classification without an invocation cwd keeps the literal word;
// with a resolved invocation cwd the reason carries the canonical target.
assert.ok(classifyCommand('rm build/output.log', 'sh', workspace, full).reason.includes(path.resolve(workspace, 'build/output.log')), 'literal target canonicalizes against the invocation cwd');
assert.ok(classifyBashCommandForCaller(full, 'rm build/output.log', workspace).reason.includes(path.resolve(workspace, 'build/output.log')), 'caller wrapper canonicalizes the target');
const relativeReason = classifyCommand('rm output.log', 'sh', '', full).reason;
assert.ok(relativeReason.includes('output.log') && !relativeReason.includes(workspace), 'empty workspacePath keeps the literal word without fabricating a cwd');
expectApproval(full, 'rm -rf build', 'directory_cleanup');
expectApproval(full, 'rm -r build', 'directory_cleanup');
expectApproval(full, 'rm -fr scratch', 'directory_cleanup');
expectApproval(full, 'rm --recursive scratch', 'directory_cleanup');
expectApproval(full, 'rm --recursive=x scratch', 'directory_cleanup');
// GNU getopt_long resolves any unambiguous long-option prefix, so short
// spellings are --recursive in the rm that runs them (audit 2027-01-02 P1).
expectApproval(full, 'rm --rec build', 'directory_cleanup');
expectApproval(full, 'rm --r build', 'directory_cleanup');
expectApproval(full, 'rm --recurs=x build', 'directory_cleanup');
expectApproval(full, 'rmdir -p a/b', 'unresolved_target');
expectApproval(full, 'rm *.log', 'unresolved_target');
expectApproval(full, 'rm "$target"', 'unresolved_target');
expectApproval(full, 'rm a.txt b.txt', 'unresolved_target');
expectApproval(full, 'rm', 'unresolved_target');
expectApproval(full, 'rm --', 'unresolved_target');
expectAllowAdvisory(full, 'rm -- -literal-dash-name.txt', 'file_removal'); // literal operand after -- stays allowed with its advisory
expectApproval(full, 'xargs rm build/output.log', 'unresolved_target');
expectApproval(full, 'xargs -I ITEM rm ITEM', 'unresolved_target');
// find -exec rm is a nested removal: the depth>0 deny site hard-denies it as
// an unenumerable target (the {} placeholder is never a literal target).
// The analyzeRemoval {} check below the safety inspector stays as defense in
// depth for any non-nested reach (audit 2027-01-02 P1 premise correction:
// the gate already denies; the claimed allow is not reachable).
expectHardDeny(full, 'find . -name "*.tmp" -exec rm {} \\;', 'unresolved_target');
expectHardDeny(full, 'find . -name "*.tmp" -execdir rm {} +', 'unresolved_target');
// Package managers without a rule previously slipped to the generic allow.
expectApproval(full, 'winget uninstall Some.App', 'system_administration');
expectApproval(full, 'choco uninstall nodejs', 'system_administration');
expectApproval(full, 'scoop uninstall nodejs', 'system_administration');
expectApproval(full, 'snap remove app', 'system_administration');
expectApproval(full, 'zypper remove package', 'system_administration');
expectApproval(full, 'dpkg -r package', 'system_administration');
expectApproval(full, 'rpm -e package', 'system_administration');
expectApproval(full, 'apk del package', 'system_administration');
expectApproval(full, 'msiexec /x {11111111-2222-3333-4444-555555555555}', 'system_administration');
expectApproval(full, 'dd if=/dev/zero of=/dev/sda', 'storage_destruction');
expectApproval(full, 'dd if=zero.img of=D:', 'storage_destruction');
expectAllow(full, 'dd if=a.img of=b.img');
// Round-2 adversarial closures: verb anchoring and case, combined short
// flags, dd's last-of= override and slash-normalized device paths, remote
// sc verbs, and quoted elevation payloads that hide the whole command line.
expectApproval(full, 'dpkg --remove package', 'system_administration');
expectApproval(full, 'dpkg -P package', 'system_administration');
expectApproval(full, 'zypper --non-interactive remove vim', 'system_administration');
expectApproval(full, 'winget UNINSTALL Some.App', 'system_administration');
expectApproval(full, 'rpm -evh package', 'system_administration');
expectApproval(full, 'dd if=a of=b of=/dev/sda', 'storage_destruction');
expectApproval(full, 'dd if=a of=//dev/sda', 'storage_destruction');
expectApproval(full, 'msiexec -x fixture.msi', 'system_administration');
expectApproval(full, 'sc \\\\remote create MySvc binpath= C:\\x.exe', 'system_administration');
expectApproval(full, 'runas /user:admin "rm -rf build"', 'system_administration');
expectAllow(full, 'zypper search vim');
expectAllow(full, 'rpm -ivh fixture.rpm');
expectApproval(full, 'find . -name "*.tmp" -delete', 'unresolved_target');
expectHardDeny(full, 'bash -c "rm build/output.log"', 'unresolved_target');
expectHardDeny(full, "printf '%s' \"$(rm build/output.log)\"", 'unresolved_target');
expectHardDeny(full, "eval 'rm build/output.log'", 'unresolved_target');
expectHardDeny(full, 'wsl -e rm build/output.log', 'unresolved_target');
// Nested PowerShell payload spellings (2026-12-27 audit): the host binds every
// prefix of -Command plus -cwa, and reads stdin for -Command -. The nested
// executable form sits one tier ABOVE the bare form (hard deny), -co/-cwa were
// an allow-tier bypass before the prefix fix, and the stdin payload asks.
expectHardDeny(full, 'powershell -Command "Clear-RecycleBin -Force"', 'storage_destruction');
expectHardDeny(full, 'powershell -NoProfile -Command "Clear-RecycleBin -Force"', 'storage_destruction');
expectHardDeny(full, 'pwsh -Command "Clear-RecycleBin -Force"', 'storage_destruction');
expectHardDeny(full, 'powershell -c "Clear-RecycleBin -Force"', 'storage_destruction');
expectHardDeny(full, 'powershell -co "Clear-RecycleBin -Force"', 'storage_destruction');
expectHardDeny(full, 'pwsh -cwa "Clear-RecycleBin -Force"', 'storage_destruction');
expectApproval(full, 'powershell -Command -', 'unresolved_target');
expectApproval(full, 'powershell -c -', 'unresolved_target');
expectApproval(full, 'powershell -Command "shutdown /r /t 0"', 'system_administration');
expectApproval(full, 'bash -c "shutdown /r /t 0"', 'system_administration');
// Colon-attached payload values are refused by the PowerShell host itself
// (verified on the installed build), so the allow tier here is the safe
// direction: the command errors before anything executes.
expectAllowAdvisory(full, 'powershell -Command:Clear-RecycleBin', 'shell_wrapper');
expectApproval(full, 'sudo xargs rm build/output.log', 'unresolved_target');
// Elevation wrappers must not hide the destructive head from inspection
// (audit 2027-01-02: runas/doas/pkexec previously bypassed the chain).
expectApproval(full, 'doas rm -rf build', 'directory_cleanup');
expectApproval(full, 'pkexec rm -rf build', 'directory_cleanup');
expectApproval(full, 'runas /user:admin rm -rf build', 'directory_cleanup');
// Wrapped-but-bounded forms stay allowed with their stated advisory.
expectAllowAdvisory(full, 'command rm build/output.log', 'file_removal');
expectAllowAdvisory(full, 'sudo rm build/output.log', 'file_removal');
expectAllowAdvisory(full, 'timeout 5 rm build/output.log', 'file_removal');

// --- PowerShell and CMD dialect variants -------------------------------------
expectAllowAdvisory(psFull, 'Remove-Item fixture.tmp', 'file_removal');
expectAllowAdvisory(psFull, 'Remove-Item -Path fixture.tmp', 'file_removal');
expectAllowAdvisory(psFull, 'ri fixture.tmp', 'file_removal');
expectAllowAdvisory(psFull, 'rd empty-dir', 'directory_cleanup');
expectApproval(psFull, 'Remove-Item -Recurse build', 'directory_cleanup');
expectApproval(psFull, 'Remove-Item -r build', 'directory_cleanup');
expectApproval(psFull, 'Remove-Item *.log', 'unresolved_target');
expectApproval(psFull, 'Remove-Item -Filter *.log', 'unresolved_target');
expectApproval(psFull, 'Remove-Item -Include *.log build', 'unresolved_target');
expectApproval(psFull, 'Remove-Item $target', 'unresolved_target');
expectHardDeny(psFull, "pwsh -Command '[IO.File]::Delete(\"fixture.tmp\")'", 'unresolved_target');
expectApproval(cmdFull, 'del /s /q build', 'directory_cleanup');
expectApproval(cmdFull, 'rd /s /q build', 'directory_cleanup');
expectApproval(cmdFull, 'del *.log', 'unresolved_target');
expectAllowAdvisory(cmdFull, 'del fixture.tmp', 'file_removal');
expectAllowAdvisory(cmdFull, 'rd empty-dir', 'directory_cleanup');
expectAllowAdvisory(cmdFull, 'rmdir empty-dir', 'directory_cleanup');

// --- Protected-state quick check (asks; never silent) -------------------------
expectApproval(full, 'rm .env', 'protected_state');
expectApproval(full, 'rm .env.local', 'protected_state');
expectApproval(full, 'rm .ssh/config', 'protected_state');
expectApproval(full, 'rm .gnupg/secring.gpg', 'protected_state');
expectApproval(full, 'rm .aws/credentials', 'protected_state');
expectApproval(full, 'rm .kube/config', 'protected_state');
expectApproval(full, 'rm keys/id_rsa_backup', 'protected_state');
expectApproval(full, 'rm certs/server.pem', 'protected_state');
expectApproval(full, 'rm certs/server.pfx', 'protected_state');
expectApproval(full, 'rm certs/server.p12', 'protected_state');
expectApproval(full, 'git rm .env', 'protected_state');
expectApproval(full, 'git clean -f .ssh', 'protected_state');
expectApproval(psFull, 'Remove-Item .env', 'protected_state');
// Absolute targets resolve before the protected check.
expectApproval(full, `rm "${path.join(workspace, 'secrets', 'id_rsa')}"`, 'protected_state');
// Benign names stay allowed with their stated advisory.
expectAllowAdvisory(full, 'rm notes.txt', 'file_removal');
expectAllowAdvisory(full, 'rm src/env-loader.ts', 'file_removal');

// --- Git maintenance ----------------------------------------------------------
expectWarn(full, 'git reset', 'git_maintenance');
expectWarn(full, 'git reset --hard HEAD~1', 'git_maintenance');
expectWarn(full, 'git reset --soft HEAD~1', 'git_maintenance');
const resetWarn = expectWarn(full, 'git reset --hard HEAD~1', 'git_maintenance');
assert.match(resetWarn.reason, /uncommitted/i, 'reset warning states the lost uncommitted changes');
assert.match(resetWarn.reason, /reflog/i, 'reset warning states reflog recoverability');
expectApproval(full, 'git clean -f build/logs', 'git_maintenance');
expectApproval(full, 'git clean -fd -- build/logs', 'git_maintenance');
expectApproval(full, 'git clean -fd', 'git_maintenance');
expectApproval(full, 'git clean -xdf', 'git_maintenance');
expectApproval(full, 'git clean -Xf', 'git_maintenance');
expectApproval(full, 'git clean -f', 'git_maintenance');
expectApproval(full, 'git clean -f "$path"', 'git_maintenance');
expectWarn(full, 'git branch -D feature', 'git_maintenance');
expectAllow(full, 'git branch -d merged-branch');
expectWarn(full, 'git tag -d v1', 'git_maintenance');
expectWarn(full, 'git tag -f v1 main', 'git_maintenance');
expectWarn(full, 'git tag --delete v1', 'git_maintenance');
expectWarn(full, 'git commit --amend', 'git_maintenance');
expectWarn(full, 'git commit --amend --no-edit', 'git_maintenance');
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
expectApproval(full, 'git rm "$path"', 'git_maintenance');
expectWarn(full, 'git stash drop', 'git_maintenance');
expectWarn(full, 'git stash drop stash@{0}', 'git_maintenance');
expectApproval(full, 'git stash clear', 'git_maintenance');
expectApproval(full, 'git stash pop', 'git_maintenance');
expectAllow(full, 'git stash list');
expectWarn(full, 'git worktree remove ../peer-worktree', 'git_maintenance');
expectWarn(full, 'git worktree prune', 'git_maintenance');
expectAllow(full, 'git worktree list');
expectApproval(full, 'git rebase main', 'git_maintenance');
expectApproval(full, 'git rebase -i HEAD~3', 'git_maintenance');
expectApproval(full, 'git filter-branch --all', 'git_maintenance');
expectApproval(full, 'git filter-repo --path secret.txt', 'git_maintenance');
expectApproval(full, 'git push --force origin main', 'git_maintenance');
expectApproval(full, 'git push origin +main:main', 'git_maintenance');
expectApproval(full, 'git push origin :topic', 'git_maintenance');
expectApproval(full, 'git push --mirror', 'git_maintenance');
expectAllow(full, 'git push origin main');
expectApproval(full, 'git reflog expire --expire=now --all', 'git_maintenance');
expectApproval(full, 'git reflog delete HEAD@{1}', 'git_maintenance');

// --- Package and cache pruning ------------------------------------------------
expectAllowAdvisory(full, 'npm cache clean --force', 'package_cache_pruning');
expectAllowAdvisory(full, 'pnpm store prune', 'package_cache_pruning');
expectAllowAdvisory(full, 'cargo clean', 'package_cache_pruning');
expectAllowAdvisory(full, 'pip cache purge', 'package_cache_pruning');
expectAllowAdvisory(full, 'pip3 cache purge', 'package_cache_pruning');
expectAllow(full, 'npm cache verify');
expectAllow(full, 'npm run build');
expectAllow(full, 'cargo check');
expectApproval(full, 'npm rm -g leftpad', 'system_administration');
expectApproval(full, 'npm uninstall --global leftpad', 'system_administration');
expectApproval(full, 'pnpm remove -g leftpad', 'system_administration');
expectApproval(full, 'apt remove nginx', 'system_administration');
expectApproval(full, 'apt-get purge nginx', 'system_administration');
expectApproval(full, 'brew uninstall node', 'system_administration');
expectAllow(full, 'npm install -g typescript');

// --- Storage and synchronization ------------------------------------------------
expectApproval(full, 'Clear-RecycleBin', 'storage_destruction');
expectApproval(psFull, 'Clear-RecycleBin -Force', 'storage_destruction');
expectApproval(full, 'format e:', 'storage_destruction');
expectApproval(full, 'diskpart', 'storage_destruction');
expectApproval(full, 'mkfs.ext4 /dev/sdb', 'storage_destruction');
expectApproval(full, 'wipefs /dev/sdb', 'storage_destruction');
expectApproval(full, 'blkdiscard /dev/sdb', 'storage_destruction');
expectApproval(full, 'vssadmin delete shadows /all', 'storage_destruction');
expectApproval(full, 'wbadmin delete catalog', 'storage_destruction');
expectApproval(full, 'cipher /w:D', 'storage_destruction');
expectApproval(psFull, 'Clear-Disk -Number 99', 'storage_destruction');
expectWarn(full, 'robocopy src dst /MIR', 'destructive_synchronization');
expectWarn(full, 'robocopy src dst /PURGE', 'destructive_synchronization');
expectWarn(full, 'robocopy src dst /MOV', 'destructive_synchronization');
expectWarn(full, 'rsync --delete src/ dst/', 'destructive_synchronization');
expectWarn(full, 'rsync -av --delete src/ dst/', 'destructive_synchronization');
expectWarn(full, 'rsync --remove-source-files src/file dst/', 'destructive_synchronization');
expectAllow(full, 'robocopy src dst /E');
expectAllow(full, 'rsync -av src/ dst/');
// rsync -e consumes the remote-shell value (-e ssh): combined short clusters
// with n (-rn) are recognized previews too. Regression: -e ssh used to be
// miscounted as a third operand and -rn missed the preview recognition.
expectWarn(full, 'rsync --delete -e ssh src/ dst/', 'destructive_synchronization');
expectAllow(full, 'rsync -rn --delete src/ dst/');
expectAllow(full, 'rsync -an --delete src/ dst/');
expectApproval(full, 'robocopy src dst /MIR "$extra"', 'unresolved_target');
expectApproval(full, 'rsync --delete src/ dst/ third/', 'unresolved_target');
expectApproval(full, 'rsync --delete "$src" dst/', 'unresolved_target');
expectApproval(full, 'robocopy src .ssh /MIR', 'protected_state');

// --- Windows registry and persisted configuration --------------------------------
expectWarn(full, 'reg add "HKCU\\Software\\Demo" /v Flag /d 1', 'windows_config_registry');
expectWarn(full, 'reg delete "HKCU\\Software\\Demo" /v Flag', 'windows_config_registry');
expectWarn(full, 'reg add "HKEY_CURRENT_USER\\Software\\Demo" /v Flag /d 1', 'windows_config_registry');
const exportPrecondition = expectWarn(full, 'reg add "HKCU\\Software\\Demo" /v Flag /d 1', 'windows_config_registry');
assert.match(exportPrecondition.reason, /export/i, 'HKCU warning notes the export precondition');
expectApproval(full, 'reg add "HKLM\\Software\\Demo" /v Flag /d 1', 'windows_config_registry');
expectApproval(full, 'reg delete "HKLM\\SYSTEM\\CurrentControlSet" /v Flag', 'windows_config_registry');
expectApproval(full, 'reg add "HKU\\S-1-5-18" /v Flag /d 1', 'windows_config_registry');
expectApproval(full, 'reg add "$hive" /v Flag /d 1', 'unresolved_target');
expectWarn(full, 'setx CODEXPRO_TEST 1', 'windows_config_registry');
expectApproval(full, 'setx CODEXPRO_TEST 1 /M', 'windows_config_registry');
expectApproval(full, 'setx CODEXPRO_TEST "$value"', 'unresolved_target');
expectAllow(full, 'reg query "HKLM\\Software\\Demo"');
expectWarn(psFull, 'Set-ItemProperty -Path HKCU:\\Software\\Demo -Name Flag -Value 1', 'windows_config_registry');
expectApproval(psFull, 'Set-ItemProperty -Path HKLM:\\Software\\Demo -Name Flag -Value 1', 'windows_config_registry');
// Filesystem-provider property writes stay on the unchanged allow path.
expectAllow(psFull, 'Set-ItemProperty -Path notes.txt -Name IsReadOnly -Value $true');

// --- Services and processes -------------------------------------------------------
expectWarn(full, 'taskkill /F /PID 4124', 'system_administration');
expectWarn(full, 'taskkill /IM notepad.exe', 'system_administration');
expectApproval(full, 'taskkill /IM svchost.exe', 'security_state');
expectApproval(full, 'taskkill /IM lsass.exe /F', 'security_state');
expectApproval(full, 'taskkill /FI "STATUS eq RUNNING"', 'unresolved_target');
expectApproval(full, 'taskkill /IM "$name"', 'unresolved_target');
expectAllow(full, 'tasklist');
expectWarn(full, 'sc config spooler start= auto', 'system_administration');
expectApproval(full, 'sc config WinDefend start= disabled', 'security_state');
expectWarn(full, 'net stop spooler', 'system_administration');
expectApproval(full, 'net stop WinDefend', 'security_state');
expectApproval(full, 'net stop "$svc"', 'unresolved_target');
expectAllow(full, 'net start spooler');
expectWarn(full, 'systemctl restart nginx.service', 'system_administration');
expectApproval(full, 'systemctl restart firewalld', 'security_state');
expectApproval(full, 'systemctl restart ufw', 'security_state');
expectApproval(full, 'systemctl restart auditd', 'security_state');
expectApproval(full, 'systemctl restart "$unit"', 'unresolved_target');
expectAllow(full, 'systemctl status nginx.service');
expectApproval(psFull, 'Add-MpPreference -ExclusionPath C:\\temp', 'security_state');
expectApproval(psFull, 'Set-MpPreference -DisableRealtimeMonitoring $true', 'security_state');

// --- Compound commands combine outcomes (fail closed) ------------------------------
expectApproval(full, 'rm scratch.tmp && rm -rf build', 'directory_cleanup');
expectWarn(full, 'rm scratch.tmp && git reset', 'git_maintenance'); // warnings win over advisory-only outcomes
expectApproval(full, 'git reset && git push --force origin main', 'git_maintenance'); // any approval wins over any warning

// 2026-12-26 audit: binding and context decisions must consider EVERY
// approval-class category, not only the first — the consequential depth-1
// snapshot and the Git HEAD digest previously keyed on approvals[0].category.
{
  const compound = expectApproval(full, 'rm .env; rm -rf ./build', 'protected_state');
  const categories = compound.classification.categories ?? [];
  assert.ok(categories.includes('protected_state') && categories.includes('directory_cleanup'),
    `compound categories must cover every approval-class part, got [${categories.join(',')}]`);
  const gitCompound = expectApproval(full, 'rm .env; git rebase origin/main', 'protected_state');
  assert.ok((gitCompound.classification.categories ?? []).includes('git_maintenance'),
    'compound categories must include git_maintenance so the HEAD context binds');
}

// --- 2026-12-26 audit: machine-wide mutation verbs previously fell through to a silent allow
expectApproval(full, 'reg import tweaks.reg', 'windows_config_registry');
expectApproval(full, 'reg restore "HKLM\\Software\\Demo" backup.hiv', 'windows_config_registry');
// Hive-file application asks for every hive (the import semantics), not only
// machine-wide ones.
expectApproval(full, 'reg restore "HKCU\\Software\\Demo" backup.hiv', 'windows_config_registry');
expectAllow(full, 'reg save "HKLM\\Software\\Demo" backup.hiv'); // backup operation stays non-mutating
expectWarn(full, 'sc stop spooler', 'system_administration');
expectApproval(full, 'sc stop WinDefend', 'security_state');
expectApproval(full, 'sc delete spooler', 'system_administration');
expectApproval(full, 'sc sdset spooler "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)"', 'system_administration');
// Service registration and security-evidence destruction ask like the other
// persistent-state and security-state mutations (audit 2027-01-02).
expectApproval(full, 'sc create EvilSvc binpath= C:\\windows\\temp\\x.exe', 'system_administration');
expectApproval(full, 'wevtutil cl Security', 'security_state');
expectApproval(full, 'wevtutil clear-log System', 'security_state');
expectApproval(psFull, 'Clear-EventLog -LogName Security', 'security_state');
expectApproval(psFull, 'New-Service -Name EvilSvc -BinaryPathName C:\\x.exe', 'system_administration');
expectWarn(full, 'net pause spooler', 'system_administration');
expectApproval(full, 'net pause WinDefend', 'security_state');
expectWarn(full, 'systemctl stop nginx.service', 'system_administration');
expectApproval(full, 'systemctl stop firewalld', 'security_state');
expectApproval(full, 'systemctl stop "$unit"', 'unresolved_target');
expectWarn(psFull, 'Stop-Service spooler', 'system_administration');
expectApproval(psFull, 'Stop-Service WinDefend', 'security_state');
expectWarn(psFull, 'Set-Service spooler -StartupType disabled', 'system_administration');
expectWarn(psFull, 'Stop-Process -Name notepad -Force', 'system_administration');
expectApproval(psFull, 'Stop-Process -Name winlogon', 'security_state');
expectApproval(full, 'shutdown /r /t 0', 'system_administration');
expectApproval(psFull, 'Stop-Computer -Force', 'system_administration');
expectWarn(full, 'pip uninstall requests', 'system_administration');
expectApproval(full, 'yarn global remove left-pad', 'system_administration');
// Review regressions: named parameters may precede positionals; target
// attribution must not downgrade a security service to the warn tier.
expectApproval(psFull, 'Set-Service -StartupType Disabled WinDefend', 'security_state');
expectApproval(psFull, 'Set-Service -Name WinDefend -StartupType disabled', 'security_state');
expectApproval(psFull, 'Stop-Service -Name:WinDefend', 'security_state');
expectWarn(psFull, 'Stop-Service spooler -Force', 'system_administration');
// Stop-Process comma lists and bare positionals are targets too.
expectApproval(psFull, 'Stop-Process -Name notepad, winlogon', 'security_state');
expectApproval(psFull, 'Stop-Process winlogon', 'security_state');
expectWarn(psFull, 'Stop-Process -Id 4124', 'system_administration');

// --- PowerShell cmdlet parity under the sh dialect (2026-12-27 audit round 3) --
// Classification is spelling-invariant: the bare cmdlet text arrives as sh
// under the native-bash runtime (and exits 127 there), but the same text is
// fully executable when the runtime dialect is PowerShell or the payload rides
// `powershell -Command`, so every cmdlet rule must fire regardless of the
// arrival dialect. The round-3 report caught `Stop-Service -Name WinDefend`
// classifying allow/none bare while the wrapped form asked.
expectWarn(full, 'Stop-Service spooler', 'system_administration');
expectApproval(full, 'Stop-Service WinDefend', 'security_state');
expectApproval(full, 'Stop-Service -Name WinDefend', 'security_state');
expectWarn(full, 'Set-Service spooler -StartupType disabled', 'system_administration');
expectApproval(full, 'Set-Service -StartupType Disabled WinDefend', 'security_state');
expectApproval(full, 'Stop-Service -Name:WinDefend', 'security_state');
expectWarn(full, 'Stop-Process -Id 4124', 'system_administration');
expectApproval(full, 'Stop-Process -Name winlogon', 'security_state');
expectApproval(full, 'Stop-Computer -Force', 'system_administration');
expectApproval(full, 'Restart-Computer', 'system_administration');
expectApproval(full, 'Add-MpPreference -ExclusionPath C:\\temp', 'security_state');
// The Defender rule asks unconditionally — dynamic tokens cannot downgrade it.
expectApproval(full, 'Set-MpPreference -DisableRealtimeMonitoring $true', 'security_state');
expectApproval(psFull, 'Set-MpPreference -DisableRealtimeMonitoring $true', 'security_state');
expectWarn(full, 'Set-ItemProperty -Path HKCU:\\Software\\Demo -Name Flag -Value 1', 'windows_config_registry');
expectApproval(full, 'Set-ItemProperty -Path HKLM:\\Software\\Demo -Name Flag -Value 1', 'windows_config_registry');
expectAllow(full, 'Set-ItemProperty -Path notes.txt -Name IsReadOnly -Value $true');
// Remove-Item on a registry drive is the registry-provider counterpart of
// `reg delete` — it tiers exactly like one instead of resolving as a mangled
// file path: HKCU warns, machine-wide or unknown hives ask.
expectWarn(full, 'Remove-Item HKCU:\\Software\\Demo', 'windows_config_registry');
expectWarn(psFull, 'Remove-Item HKCU:\\Software\\Demo', 'windows_config_registry');
expectApproval(psFull, 'ri HKLM:\\Software\\Demo', 'windows_config_registry');
// The whole registry-provider write family tiers like its reg.exe counterpart.
expectWarn(full, 'New-Item HKCU:\\Software\\Demo', 'windows_config_registry');
expectApproval(full, 'New-Item HKLM:\\Software\\Demo', 'windows_config_registry');
expectAllow(full, 'New-Item notes-dir -ItemType Directory');
expectWarn(full, 'Set-Item HKCU:\\Software\\Demo -Value 1', 'windows_config_registry');
expectWarn(full, 'Remove-ItemProperty -Path HKCU:\\Software\\Demo -Name Flag', 'windows_config_registry');
expectApproval(full, 'Remove-ItemProperty -Path HKLM:\\Software\\Demo -Name Flag', 'windows_config_registry');
expectApproval(full, 'New-ItemProperty -Path HKLM:\\Software\\Demo -Name Flag -Value 1', 'windows_config_registry');
// Provider-qualified spelling reaches the same registry rules (quoted, as the
// shell requires: unquoted backslashes are escape-stripped by bash itself).
expectApproval(full, `Set-ItemProperty -Path 'Registry::HKEY_LOCAL_MACHINE\\Software\\Demo' -Name Flag -Value 1`, 'windows_config_registry');
// Set-ExecutionPolicy weakens script execution trust in every dialect.
expectApproval(full, 'Set-ExecutionPolicy Bypass -Scope Process', 'security_state');
expectApproval(psFull, 'Set-ExecutionPolicy Bypass -Scope LocalMachine', 'security_state');
// Scheduled tasks persist and can auto-run at logon or boot: registration
// changes ask, running or stopping an existing task warns like taskkill.
expectApproval(full, 'schtasks /create /tn CodexProbe /tr cmd', 'system_administration');
expectApproval(full, 'schtasks /delete /tn CodexProbe /f', 'system_administration');
expectApproval(full, 'schtasks /change /tn CodexProbe /enable', 'system_administration');
expectWarn(full, 'schtasks /run /tn CodexProbe', 'system_administration');
expectWarn(psFull, 'schtasks /run /tn CodexProbe', 'system_administration');
expectAllow(full, 'schtasks /query /tn CodexProbe');
expectApproval(full, 'schtasks /create', 'unresolved_target');
// The documented Git Bash doubled-slash spelling reaches the same rules (MSYS
// converts //x to /x at spawn; recognizing only single slashes would bypass).
expectApproval(full, 'schtasks //create //tn CodexProbe //tr cmd', 'system_administration');
expectWarn(full, 'schtasks //run //tn CodexProbe', 'system_administration');
expectWarn(full, 'taskkill //IM notepad.exe', 'system_administration');
expectApproval(full, 'taskkill //IM svchost.exe', 'security_state');
// Registry-drive removal operands bind as display words, never as filesystem
// paths (a path-bound registry word would make approval creation refuse).
const regRemovalAffected = classifyCommand('ri HKLM:\\Software\\Demo', 'sh', workspace, full);
assert.ok(regRemovalAffected.affected.every(entry => entry.binding === 'display'), 'registry removal targets bind as display words');
// The filesystem-removal advisory must NOT ride a registry-provider deletion
// (it would read the registry drive as a workspace-relative path, R4-02).
const regRemovalAdvisories = classifyCommand('Remove-Item HKCU:\\Software\\Demo', 'sh', workspace, full);
assert.ok(!regRemovalAdvisories.advisories.some(a => a.category === 'file_removal'), 'no file_removal advisory on a registry-provider deletion');
assert.equal(regRemovalAdvisories.verdict, 'warn', 'the registry rule still owns the verdict');
// Unquoted backslashes are escape-stripped by bash itself — the preview shows
// the operand bash would actually pass; quote registry paths to keep separators.
const mangledPreview = classifyCommand('Remove-Item HKCU:\\Software\\Demo', 'sh', workspace, full);
assert.deepEqual(mangledPreview.affected.map(entry => entry.word), ['HKCU:SoftwareDemo'], 'the preview honestly shows the escape-stripped operand (R4-01)');
const quotedPreview = classifyCommand(`Remove-Item 'HKCU:\\Software\\Demo'`, 'sh', workspace, full);
assert.deepEqual(quotedPreview.affected.map(entry => entry.word), ['HKCU:\\Software\\Demo'], 'a quoted registry path keeps its separators');

// --- Update-delivery persistence split (operator decision 1, 2026-12-27) -----
// sc config / Set-Service startup-type changes on wuauserv/UsoSvc/Dosvc/bits
// ask (the disable persists and starves OS patches and the Defender signature
// channel); transient stops and metadata-only changes stay at the warn tier;
// active-protection services keep their security_state tier.
expectWarn(full, 'sc stop wuauserv', 'system_administration');
expectApproval(full, 'sc config wuauserv start= disabled', 'system_administration');
expectApproval(full, 'sc config bits start= auto', 'system_administration');
expectWarn(full, 'sc config spooler start= auto', 'system_administration');
expectWarn(psFull, 'Stop-Service wuauserv', 'system_administration');
expectApproval(psFull, 'Set-Service -Name wuauserv -StartupType Disabled', 'system_administration');
expectApproval(psFull, 'Set-Service -StartupType Disabled wuauserv', 'system_administration');
expectWarn(psFull, 'Set-Service -Name wuauserv -DisplayName "Windows Update"', 'system_administration');
expectApproval(psFull, 'Set-Service -Name WinDefend -StartupType Disabled', 'security_state');
expectApproval(full, 'powershell -Command "sc config wuauserv start= disabled"', 'system_administration');
// Audit round 5 follow-ups: the affected preview binds service names only —
// values of non-target parameters (e.g. -StartupType Disabled) are no longer
// bound targets — and the startup-config reasons name the requested value.
{
  const approval = expectApproval(psFull, 'Set-Service -Name wuauserv -StartupType Disabled', 'system_administration');
  assert.deepEqual(approval.classification.affected.map(entry => entry.word), ['wuauserv']);
  assert.match(approval.classification.reason, /startup type .* to Disabled/);
}
{
  const positional = expectApproval(psFull, 'Set-Service -StartupType Disabled wuauserv', 'system_administration');
  assert.deepEqual(positional.classification.affected.map(entry => entry.word), ['wuauserv']);
}
{
  const security = expectApproval(psFull, 'Set-Service -StartupType Automatic -Name WinDefend', 'security_state');
  assert.deepEqual(security.classification.affected.map(entry => entry.word), ['WinDefend']);
}
{
  const scAsk = expectApproval(full, 'sc config wuauserv start= disabled', 'system_administration');
  assert.match(scAsk.classification.reason, /start= configuration .* to disabled/);
}
{
  const scWarn = expectWarn(full, 'sc config spooler start= auto', 'system_administration');
  assert.deepEqual(scWarn.affected.map(entry => entry.word), ['spooler']);
  assert.match(scWarn.reason, /\(start= to auto\)/);
  // Degenerate sc spellings (a key-shaped follower, an attached `=` value)
  // error out at sc anyway, so the reason stays generic instead of quoting
  // garbage; the tier is unchanged.
  const degenerate = expectWarn(full, 'sc config spooler start= obj= LocalSystem', 'system_administration');
  assert.doesNotMatch(degenerate.reason, /start= to/);
  const doubleEquals = expectWarn(full, 'sc config spooler start==disabled', 'system_administration');
  assert.doesNotMatch(doubleEquals.reason, /start= to/);
}
// Unambiguous -StartupType abbreviations elevate to the same update-delivery
// ask as the full spelling (the reason helper already resolved them); a
// non-update service keeps its warn tier under the same abbreviation.
{
  const abbreviated = expectApproval(psFull, 'Set-Service -Sta Disabled wuauserv', 'system_administration');
  assert.match(abbreviated.classification.reason, /startup type .* to Disabled/);
  expectApproval(psFull, 'Set-Service -StartupTy Disabled wuauserv', 'system_administration');
  expectWarn(psFull, 'Set-Service -Sta Disabled spooler', 'system_administration');
}
{
  // Switches never consume a positional; common-parameter values are
  // subtracted from the preview but stay in the tier matching.
  const forced = expectWarn(psFull, 'Stop-Service -Force spooler', 'system_administration');
  assert.deepEqual(forced.affected.map(entry => entry.word), ['spooler']);
  const common = expectWarn(psFull, 'Stop-Service -ErrorAction SilentlyContinue spooler', 'system_administration');
  assert.deepEqual(common.affected.map(entry => entry.word), ['spooler']);
  const abbreviated = expectWarn(psFull, 'Stop-Service -N spooler', 'system_administration');
  assert.deepEqual(abbreviated.affected.map(entry => entry.word), ['spooler']);
}

// Operator decision 2 (2026-12-27): script-file execution through a shell head
// stays allow + custom_script by design — capability parity with
// node/python/npm-exec makes a -File-only ask launcher-name gating, not
// protection; the honest statement is the advisory.
expectAllowAdvisory(full, 'powershell -File build.ps1', 'custom_script');
expectAllowAdvisory(psFull, 'pwsh -File build.ps1', 'custom_script');

// Opt-in script-file execution gate (2026-12-28 operator decision, default
// off): with scriptExecutionApprovalEnabled the same spellings ask as
// script_execution. Payload forms keep their own inspection, interactive
// heads (no script operand) stay advisory, and value options bind their next
// token so a preceding option never hides the script operand.
const scriptGate = { ...full, scriptExecutionApprovalEnabled: true };
const scriptGatePs = { ...scriptGate, bashRuntime: 'powershell' };
expectAllowAdvisory(full, 'bash deploy.sh', 'custom_script');
expectAllowAdvisory(full, 'sh setup.sh', 'custom_script');
expectApproval(scriptGate, 'bash deploy.sh', 'script_execution');
expectApproval(scriptGate, 'sh setup.sh', 'script_execution');
expectApproval(scriptGatePs, 'bash deploy.sh', 'script_execution');
expectApproval(scriptGate, 'powershell -File build.ps1', 'script_execution');
expectApproval(scriptGatePs, 'pwsh -File build.ps1', 'script_execution');
expectApproval(scriptGate, 'pwsh -f build.ps1', 'script_execution');
expectApproval(scriptGate, 'powershell -NoProfile build.ps1', 'script_execution');
expectApproval(scriptGate, 'powershell -ExecutionPolicy Bypass build.ps1', 'script_execution');
// Round-4: a payload spelling after a value parameter's follower stays a
// payload (the follower is not a script entry) — plain allow with the payload
// inspected, never the suppressed custom_script advisory.
expectAllow(scriptGate, 'cmd /d /c "echo hi"');
expectAllow(scriptGate, 'powershell -ExecutionPolicy Bypass -Command "Get-Date"');
expectAllow(scriptGate, 'powershell -WindowStyle Hidden -Command "Get-Date"');
// Round-5: the attached /c carrier and unresolved `-ep` stems keep the
// payload inspected (allow = payload branch ran; the advisory would mean the
// suppression fired).
expectAllow(scriptGate, 'cmd /cecho hi');
expectAllow(scriptGate, 'powershell -ep Bypass -Command "Get-Date"');
expectAllowAdvisory(full, 'pwsh -File x.ps1 -Command y', 'custom_script');
// Round-7/8: a sh value option's follower (-o, -O, +O) is not a script entry
// (the payload stays inspected — allow carries no custom_script advisory),
// and merged leading-switch carriers keep the payload inspected (echo
// nested, no advisory).
expectAllow(scriptGate, "bash -o vi -c 'echo hi'");
expectAllow(scriptGate, "bash -O extglob -c 'echo hi'");
expectAllow(scriptGate, 'cmd /d/cecho hi');
expectAllowAdvisory(full, 'bash script.sh -c x', 'custom_script');
// Round-10: a positional entry that precedes a payload is nested as its real
// command line — `bash --rcfile -c rm -rf ./build` runs the cwd file `rm`
// (host: bash positional scripts resolve no PATH; an attacker can plant it)
// with `-rf ./build` as its arguments. Gate off, that planted-file execution
// records the custom_script advisory (the designed tier); the gate asks
// naming the executed entry.
expectAllowAdvisory(full, 'bash --rcfile -c rm -rf ./build', 'custom_script');
expectApproval(scriptGate, 'bash --rcfile -c rm -rf ./build', 'script_execution');
// Round-11: the sh attached-carrier binds at the FIRST c (host getopt — the
// rest of the token after `-c` is the command string, remaining words are
// its arguments), so folded quoting cannot smuggle a nested payload past
// the carrier into a fabricated command head.
expectHardDeny(full, "bash -c'cmd /c del fixture.txt'", 'unresolved_target');
expectHardDeny(full, "bash -c'rm -rf x'", 'unresolved_target');
expectAllow(scriptGate, "bash -c'echo hi'");
expectAllow(full, "bash -c'echo hi'");
// Round-12: the lazy first-c binding contract in both directions — benign
// payloads and non-carrier two-c tokens stay allow (the host runs the same
// benign remainder), destructive attached payloads deny, and the bare -c
// spelling keeps the missing-payload deny.
expectAllow(full, "bash -cc'rm x'");
expectAllow(full, 'bash -cx');
expectHardDeny(full, "bash -crm x", 'unresolved_target');
expectHardDeny(full, "bash -vc'rm x'", 'unresolved_target');
expectHardDeny(full, 'bash -c');
expectAllowAdvisory(full, "bash -O extglob deploy.sh -c y", 'custom_script');
{
  const shopt = expectApproval(scriptGate, 'bash -O extglob deploy.sh', 'script_execution');
  assert.deepEqual(shopt.classification.affected.map(entry => entry.word), ['deploy.sh']);
}
// Round-9: `-` ends the options like `--` (the host runs the script), +o and
// bundled *o forms consume their option name, the rcfile forms bind their
// follower unconditionally (dash-leading included), and the ask names the
// always-executed script operand, falling back to the interactive-only
// rcfile when no script follows.
{
  const dash = expectApproval(scriptGate, 'bash - deploy.sh', 'script_execution');
  assert.deepEqual(dash.classification.affected.map(entry => entry.word), ['deploy.sh']);
  const plusO = expectApproval(scriptGate, 'zsh +o nullglob deploy.sh', 'script_execution');
  assert.deepEqual(plusO.classification.affected.map(entry => entry.word), ['deploy.sh']);
  const bundled = expectApproval(scriptGate, 'bash -vo posix deploy.sh', 'script_execution');
  assert.deepEqual(bundled.classification.affected.map(entry => entry.word), ['deploy.sh']);
  const rcfile = expectApproval(scriptGate, 'bash --rcfile x.sh deploy.sh', 'script_execution');
  assert.deepEqual(rcfile.classification.affected.map(entry => entry.word), ['deploy.sh']);
  const rcfileOnly = expectApproval(scriptGate, 'bash -i --rcfile x.sh', 'script_execution');
  assert.deepEqual(rcfileOnly.classification.affected.map(entry => entry.word), ['x.sh']);
  expectAllowAdvisory(full, 'bash - deploy.sh', 'custom_script');
}
// Round-6: a `/cX` token in the DATA position (after a non-switch argument)
// is not a cmd switch — the host ignores the whole argument list without a
// leading /c or /k, so the advisory records it and no carrier hijacks the
// payload branch.
expectAllowAdvisory(full, 'cmd robocopy a b /MIR /copyall', 'custom_script');
expectAllowAdvisory(full, 'cmd foo /c bar', 'custom_script');
// Round-5 table entries: the -ep follower is a parameter value (gate asks
// for the real script operand; payload shapes keep their inspection).
expectApproval(scriptGate, 'powershell -ep Bypass build.ps1', 'script_execution');
expectAllow(full, 'pwsh -SettingsFile x.json -Command z');
expectAllowAdvisory(full, 'powershell -Version 2 build.ps1 -c y', 'custom_script');
expectApproval(scriptGate, 'pwsh -WindowStyle Hidden build.ps1', 'script_execution');
expectApproval(scriptGate, 'bash -o pipefail deploy.sh', 'script_execution');
expectApproval(scriptGate, 'bash --rcfile rc.sh deploy.sh', 'script_execution');
expectApproval(scriptGate, 'env bash deploy.sh', 'script_execution');
// Review-lane fixes: the first positional is the executing operand (later
// words are its arguments, never the script), `-File` binds the next token
// unconditionally like the host parser (dash-leading filenames included),
// `--` ends the POSIX options, an attached rcfile value is the sourced file
// itself, and a bare PowerShell positional (possibly a command, not a file)
// still asks with neutral operand wording.
{
  const positional = expectApproval(scriptGate, 'powershell script.ps1 foo', 'script_execution');
  assert.deepEqual(positional.classification.affected.map(entry => entry.word), ['script.ps1']);
  const dashFile = expectApproval(scriptGate, 'powershell -NoProfile -File -p.ps1', 'script_execution');
  assert.deepEqual(dashFile.classification.affected.map(entry => entry.word), ['-p.ps1']);
  const ddash = expectApproval(scriptGate, 'bash -- -x.sh', 'script_execution');
  assert.deepEqual(ddash.classification.affected.map(entry => entry.word), ['-x.sh']);
  expectApproval(scriptGate, 'bash -i --rcfile=x.sh', 'script_execution');
  expectApproval(scriptGate, 'powershell Get-Process', 'script_execution');
}
// Interactive heads without a script operand keep the advisory tier.
expectAllowAdvisory(scriptGate, 'bash', 'custom_script');
expectAllowAdvisory(scriptGate, 'powershell -NoLogo', 'custom_script');
// Payload spellings keep their own inspection instead of the script ask.
expectAllow(scriptGate, 'bash -c "echo hi"');
expectAllow(scriptGate, 'powershell -Command "Get-Content build.ps1"');
expectApproval(scriptGate, 'powershell -EncodedCommand QQBBAA==', 'unresolved_target');
// `-File -` reads the script from standard input: opaque payload, not a file.
expectApproval(scriptGate, 'pwsh -File -', 'unresolved_target');
// Round-3 fix: a payload spelling AFTER the script entry — positional or
// -File — is a script argument on every shell family; the gate asks and the
// advisory records the execution. A payload spelling BEFORE the script entry
// keeps its own inspection. `-File -` (stdin script) asks in every
// configuration now, matching the `-Command -` precedent.
{
  const positional = expectApproval(scriptGate, 'powershell -NoProfile y.ps1 -c x', 'script_execution');
  assert.deepEqual(positional.classification.affected.map(entry => entry.word), ['y.ps1']);
  expectApproval(scriptGate, 'pwsh y.ps1 -cwa "x"', 'script_execution');
  expectApproval(scriptGate, 'bash y.sh -c x', 'script_execution');
  expectAllowAdvisory(full, 'powershell -NoProfile y.ps1 -c x', 'custom_script');
  expectAllowAdvisory(full, 'bash y.sh -c x', 'custom_script');
  expectAllow(scriptGate, 'powershell -Command Get-Date -File x.ps1');
  // Encoded spelling after -File: the blob is a script argument (never
  // decoded); the position-independent encoded check still over-asks as
  // unresolved_target — the documented conservative direction.
  expectApproval(scriptGate, 'powershell -File x.ps1 -EncodedCommand QQBBAA==', 'unresolved_target');
  expectApproval(full, 'powershell -File -', 'unresolved_target');
}
// Round-2 fix: `-File` must be LAST — the host treats tokens after it as the
// script path plus script arguments, so a following -Command/-c spelling is a
// script argument, not a payload; the gate asks and (gate off) the inspector
// records the custom_script advisory. A payload PRECEDING -File keeps its own
// inspection and the host never reaches the -File text.
{
  const combo = expectApproval(scriptGate, 'powershell -NoProfile -File payload.ps1 -Command Get-Date', 'script_execution');
  assert.deepEqual(combo.classification.affected.map(entry => entry.word), ['payload.ps1']);
  expectApproval(scriptGate, 'pwsh -f install.ps1 -c "Write-Output done"', 'script_execution');
  expectAllowAdvisory(full, 'powershell -NoProfile -File payload.ps1 -Command Get-Date', 'custom_script');
  expectAllow(scriptGate, 'powershell -Command Get-Date -File x.ps1');
}
// A bare `--` reached as its own token is the end-of-options terminator: every
// following token is a transfer operand, so the mirror warns with both.
expectWarn(full, 'rsync --delete -- src dst', 'destructive_synchronization');
expectWarn(full, 'rsync --delete src -- dst', 'destructive_synchronization');
// The gate reaches the classifier through the documented launch surfaces.
expectApproval(loadConfig(['--root', workspace, '--access-profile', 'full', '--bash', 'full', '--write', 'workspace', '--script-approval', 'on']), 'bash deploy.sh', 'script_execution');
{
  const previous = process.env.CODEXPRO_SCRIPT_EXECUTION_APPROVAL;
  process.env.CODEXPRO_SCRIPT_EXECUTION_APPROVAL = '1';
  try {
    expectApproval(loadConfig(['--root', workspace, '--access-profile', 'full', '--bash', 'full', '--write', 'workspace']), 'bash deploy.sh', 'script_execution');
  } finally {
    if (previous === undefined) delete process.env.CODEXPRO_SCRIPT_EXECUTION_APPROVAL;
    else process.env.CODEXPRO_SCRIPT_EXECUTION_APPROVAL = previous;
  }
}

// --- Release-review round 1 fixes (2026-12-28) --------------------------------
// rsync `-en` binds `n` as the -e remote-shell value, so dry-run is NOT active
// and the deletion runs for real: the cluster must have `n` before any `e`.
expectWarn(full, 'rsync -en --delete rs1 rs2', 'destructive_synchronization');
expectWarn(full, 'rsync -aen --delete rs1 rs2', 'destructive_synchronization');
expectAllowAdvisory(full, 'rsync --delete -ne ssh src/ dst/', 'preview_dry_run');
// Wildcard and empty targets select unenumerable sets and must ask, never ride
// the executable warn tier (`Stop-Process -Name *` reduced to a kill-all).
expectApproval(full, 'Stop-Service -Name win*', 'unresolved_target');
expectApproval(full, 'Stop-Process -Name *', 'unresolved_target');
expectApproval(full, 'taskkill /IM *', 'unresolved_target');
// Round-4 residual pins: the mixed security+update compound aggregates both
// categories and binds only real services; rsync wildcard operands ask even
// under the new binding model.
{
  const mixed = expectApproval(psFull, 'Set-Service -StartupType Disabled wuauserv; Stop-Service WinDefend', 'system_administration');
  assert.deepEqual(mixed.classification.affected.map(entry => entry.word), ['wuauserv', 'WinDefend']);
  assert.deepEqual([...new Set(mixed.classification.categories)], ['system_administration', 'security_state']);
}
expectApproval(full, 'rsync --exclud ./e --delete *.log dst/', 'unresolved_target');
expectApproval(full, 'rsync --delete * src', 'unresolved_target');
// Display-name spellings of security services reach the security tier.
expectApproval(full, 'Stop-Service -DisplayName "Windows Defender Antivirus Service"', 'security_state');
expectWarn(full, 'Stop-Service -DisplayName "Windows Update"', 'system_administration');
// Conservative prefix coverage for the UAC-elevation ask.
expectApproval(full, 'Start-Process notepad -v RunAs', 'system_administration');
// -WhatIf only downgrades the PowerShell cmdlets that implement it.
expectApproval(full, 'diskpart -whatif /s evil.txt', 'storage_destruction');
expectAllowAdvisory(full, 'Clear-RecycleBin -WhatIf', 'preview_dry_run');
// Persistence-class scheduled-task siblings and registry-provider siblings.
expectApproval(full, 'Set-ScheduledTask -TaskName CodexProbe', 'system_administration');
expectApproval(full, 'Enable-ScheduledTask -TaskName CodexProbe', 'system_administration');
expectWarn(full, 'Disable-ScheduledTask -TaskName CodexProbe', 'system_administration');
expectWarn(full, 'Clear-ItemProperty -Path HKCU:\\Software\\Demo -Name Flag', 'windows_config_registry');
expectApproval(full, 'Rename-Item HKLM:\\Software\\Demo Demo2', 'windows_config_registry');
// Scheduled-task registration coverage (restored round 4 — these were unique,
// not duplicates of the Set/Enable/Disable block above).
expectApproval(full, 'Register-ScheduledTask -TaskName CodexProbe', 'system_administration');
expectApproval(full, 'Unregister-ScheduledTask -TaskName CodexProbe', 'system_administration');
expectWarn(full, 'Start-ScheduledTask -TaskName CodexProbe', 'system_administration');
expectApproval(full, 'Unregister-ScheduledTask -TaskName "$task"', 'unresolved_target');
// Round-4 getopt value-binding shapes: a value-bound token is never a dry-run
// flag, so the deletion runs for real and must warn.
expectWarn(full, 'rsync --delete -f -ne src dst', 'destructive_synchronization');
expectWarn(full, 'rsync --delete --filter -ne src dst', 'destructive_synchronization');
expectWarn(full, 'rsync --delete --rsh -ne src dst', 'destructive_synchronization');
expectWarn(full, 'rsync --delete -M -ne src dst', 'destructive_synchronization');
expectWarn(full, 'rsync --delete -fn src dst', 'destructive_synchronization');
expectWarn(full, 'rsync --delete --exclude -an src dst', 'destructive_synchronization');
expectWarn(full, 'rsync --delete --rsh -n src dst', 'destructive_synchronization');
// The deletion aliases ride the same destructive tier (--del = --delete-during;
// --remove-sent-files = the deprecated remove-source-files spelling), and a
// value option consuming a literal `--` never hides a following `--delete`
// (popt binds values without checking for the terminator).
expectWarn(full, 'rsync --del rs1 rs2', 'destructive_synchronization');
expectWarn(full, 'rsync -a --del rs1 rs2', 'destructive_synchronization');
expectWarn(full, 'rsync --remove-sent-files rs1 rs2', 'destructive_synchronization');
expectWarn(full, 'rsync --exclude -- --delete rs1 rs2', 'destructive_synchronization');
expectWarn(full, 'rsync -e -- --delete rs1 rs2', 'destructive_synchronization');
expectWarn(full, 'rsync --delete-before rs1 rs2', 'destructive_synchronization');
// The full-argv alias match over-catches a post-terminator operand spelling
// (real rsync errors out; the ask is the safe direction).
expectApproval(full, 'rsync -- --delete src dst', 'unresolved_target');
// A trailing value-long with no follower is dropped, never a fake operand.
expectWarn(full, 'rsync --delete src dst --exclude', 'destructive_synchronization');
// The operand walk binds the '@' value short and unknown long options exactly
// like the dry-run scan, so these parse as modify-window/unknown-value plus
// two operands and warn instead of over-asking.
expectWarn(full, 'rsync -@ 5 --delete rs1 rs2', 'destructive_synchronization');
expectWarn(full, 'rsync --exclud ./e --delete rs1 rs2', 'destructive_synchronization');
// Attached long values are consumed without hiding the following tokens.
expectAllowAdvisory(full, 'rsync --filter=X -n --delete rs1 rs2', 'preview_dry_run');
// Audit follow-up: the long-option table is COMPLETE against rsync 3.4.1
// (61 value / 187 flag names, identical in 3.2.7), so sweep every value
// option in both directions — a `-n` follower is bound as the value (the
// deletion runs for real and warns; the old curated list misread this as a
// preview), while a real value followed by `-n` stays an inert preview.
{
  const { RSYNC_VALUE_LONG, RSYNC_FLAG_LONG } = await import('../dist/fullAccessSafety.js');
  assert.equal(RSYNC_VALUE_LONG.size, 61);
  assert.equal(RSYNC_FLAG_LONG.size, 187);
  for (const option of RSYNC_VALUE_LONG) {
    expectWarn(full, `rsync --${option} -n --delete rs1 rs2`, 'destructive_synchronization');
    expectAllowAdvisory(full, `rsync --${option} value --delete -n rs1 rs2`, 'preview_dry_run');
  }
  // A long option outside both sets binds its follower conservatively (the
  // tier may drop from preview to warn, never the other way).
  expectWarn(full, 'rsync --unlisted-spelling --delete src dst', 'destructive_synchronization');
  // Flags keep preview recognition, and the '@' short (modify-window) binds
  // its value like the other value shorts.
  expectAllowAdvisory(full, 'rsync --recursive --delete -n rs1 rs2', 'preview_dry_run');
  expectAllowAdvisory(full, 'rsync -@ 5 --delete -n rs1 rs2', 'preview_dry_run');
}
// Platform-wide WSL shutdown asks; a dynamic distribution name inside the
// nested payload hard-denies first (opaque dynamic nesting outranks the ask).
expectApproval(full, 'wsl --shutdown', 'system_administration');
expectHardDeny(full, 'wsl --unregister "$d"');
// Missing service/unit operands ask instead of warning with an empty name.
expectApproval(full, 'sc stop', 'unresolved_target');
expectApproval(full, 'sc config start= disabled', 'unresolved_target');
expectApproval(full, 'net stop', 'unresolved_target');
// Round-2 additions: the token after a standalone `-e` is its value, not a
// dry-run flag; display-name and case-coverage nits.
expectWarn(full, 'rsync -e --dry-run --delete rs1 rs2', 'destructive_synchronization');
expectWarn(full, 'rsync -e -n --delete rs1 rs2', 'destructive_synchronization');
expectAllow(full, 'rsync --dry-run --delete rs1 rs2');
expectApproval(full, 'Stop-Service -DisplayName "Security Center"', 'security_state');
expectApproval(full, 'sc config START= disabled', 'unresolved_target');
expectApproval(full, 'powershell -Command "Register-ScheduledTask -TaskName CodexProbe"', 'system_administration');
// Remaining service verbs and security families (parity sweep, round 3).
expectWarn(full, 'Restart-Service spooler', 'system_administration');
expectWarn(full, 'Suspend-Service spooler', 'system_administration');
expectWarn(full, 'Resume-Service spooler', 'system_administration');
expectApproval(full, 'Stop-Service -Name mpssvc', 'security_state');
expectApproval(full, 'Remove-MpPreference -ExclusionPath C:\\temp', 'security_state');
// An elevated (UAC) process start runs outside inspection; ordinary starts stay allowed.
expectApproval(full, 'Start-Process powershell -Verb RunAs', 'system_administration');
expectApproval(full, 'Start-Process cmd -Verb runas -WindowStyle Hidden', 'system_administration');
expectAllow(full, 'Start-Process notepad');
// The WSL default form executes its payload for real under native bash, so it
// nests like -e/--exec; management-only forms stay allowed and bare `wsl`
// (interactive shell) is an opaque surface.
expectHardDeny(full, 'wsl rm -rf build');
expectHardDeny(full, 'wsl -d Ubuntu -- rm -rf build');
expectAllow(full, 'wsl --list');
expectAllow(full, 'wsl --status');
expectAllow(full, 'wsl --list --verbose');
// Option-only and `~` forms launch the interactive WSL shell — an opaque
// execution surface that hard-denies like every other opaque nesting.
expectHardDeny(full, 'wsl');
expectHardDeny(full, 'wsl -d Ubuntu');
expectHardDeny(full, 'wsl --cd /tmp');
expectHardDeny(full, 'wsl ~');
// --system alone enters the system distro interactively; with a payload it nests.
expectHardDeny(full, 'wsl --system');
expectAllow(full, 'wsl --system cat /etc/hostname');
// Destructive WSL management verbs tier explicitly.
expectApproval(full, 'wsl --unregister Ubuntu', 'system_administration');
expectWarn(full, 'wsl --terminate Ubuntu', 'system_administration');
// reg copy follows the more severe side of the copy.
expectApproval(full, 'reg copy "HKCU\\Software\\Demo" "HKLM\\Software\\Demo2"', 'windows_config_registry');
expectWarn(full, 'reg copy "HKCU\\Software\\Demo" "HKCU\\Software\\Demo2"', 'windows_config_registry');
expectApproval(full, 'reg copy "HKCU\\Software\\Demo" "$dest"', 'unresolved_target');
// Client regression (2026-12-27): the sh tokenizer strips unquoted backslash
// escapes exactly as bash would, so an unquoted registry copy arrives with
// separator-stripped hive tokens; the copy must ASK on unresolvable shapes
// instead of riding the HKCU warn. Quote the keys to reach the hive-aware tiers.
expectApproval(full, 'reg copy HKCUSoftwareaudit_demo HKLMSoftwareaudit_demo2', 'unresolved_target');
expectApproval(full, 'reg copy HKCU\\Software\\audit_demo HKLM\\Software\\audit_demo2', 'unresolved_target');
// rsync clusters carrying n are inert previews; a non-n cluster ending in e
// still consumes the remote-shell value.
expectAllowAdvisory(full, 'rsync --delete -ne ssh src/ dst/', 'preview_dry_run');
expectWarn(full, 'rsync --delete -te ssh src/ dst/', 'destructive_synchronization');

// SAF-06: preserve operand spelling until authoritative filesystem binding.
// A platform name is not proof that two differently spelled paths alias.
for (const cfg of [full, {...full, accessProfile: 'unrestricted'}, psFull, {...psFull, accessProfile: 'unrestricted'}]) {
  const removal = name => dialectOf(cfg) === 'ps' ? 'Remove-Item -LiteralPath ' + name : 'rm ' + name;
  const command = [removal('IdentityCase.txt'), removal('identitycase.txt'), removal('IdentityCase.txt')].join('; ');
  const result = classifyCommand(command, dialectOf(cfg), workspace, cfg);
  assert.equal(result.verdict, 'allow');
  assert.deepEqual(result.affected.map(entry => entry.word), ['IdentityCase.txt', 'identitycase.txt'], 'SAF-06: differently spelled targets must not disappear');
  const variants = Array.from({length:17}, (_,index) => Array.from('fixture', (ch,bit) => index & (1 << bit) ? ch.toUpperCase() : ch).join('') + '.txt');
  const overBound = classifyCommand(variants.map(removal).join('; '), dialectOf(cfg), workspace, cfg);
  assert.equal(overBound.verdict, 'hard_deny', 'SAF-06: all distinct spellings count toward the bound');
}

// --- 2026-12-23 re-tier additions (decisive mapping probes) -------------------------
expectApproval(full, 'git push --force origin main', 'git_maintenance');
expectApproval(full, 'git reflog expire --expire=now --all', 'git_maintenance');
expectApproval(full, 'format e:', 'storage_destruction');
expectApproval(full, 'rm -r literal-dir', 'directory_cleanup');
expectApproval(full, 'rm -rf ./build', 'directory_cleanup');
expectAllowAdvisory(full, 'npm cache clean --force', 'package_cache_pruning');
expectWarn(full, 'robocopy src dst /MIR', 'destructive_synchronization');
const listOnlyPreview = classifyCommand('robocopy src dst /MIR /L', 'sh', workspace, full);
assert.equal(listOnlyPreview.verdict, 'allow', 'robocopy /L preview allows');
assert.ok(listOnlyPreview.advisories.some(a => a.category === 'preview_dry_run'), 'robocopy /L carries the preview advisory');
const whatIfPreview = classifyCommand('Remove-Item -LiteralPath fixture.tmp -WhatIf', 'ps', workspace, psFull);
assert.equal(whatIfPreview.verdict, 'allow', '-WhatIf preview allows');
assert.ok(whatIfPreview.advisories.some(a => a.category === 'preview_dry_run'), '-WhatIf carries the preview advisory');
// Compound tolerance (Q05-03 regression): a harmless sibling (mkdir) must not
// veto the preview downgrade of the destructive part — per-site recognition
// judges compounds by their destructive invocations alone.
const compoundPreview = classifyCommand('mkdir -p codexpro-qual-05/p2 codexpro-qual-05/p3 && robocopy codexpro-qual-05/p2 codexpro-qual-05/p3 /MIR /L', 'sh', workspace, full);
assert.equal(compoundPreview.verdict, 'allow', 'a compound whose destructive part is preview-flagged allows');
assert.ok(compoundPreview.advisories.some(a => a.category === 'preview_dry_run'), 'the compound preview carries the preview advisory');
// Git Bash passes literal switches as doubled slashes: recognize both
// spellings, or the doubling would bypass the sync inspection entirely.
const doubledPreview = classifyCommand('robocopy src dst //MIR //L', 'sh', workspace, full);
assert.equal(doubledPreview.verdict, 'allow', 'the doubled //MIR //L spelling preview-allows');
assert.ok(doubledPreview.advisories.some(a => a.category === 'preview_dry_run'), 'the doubled preview carries the preview advisory');
expectApproval(full, 'robocopy src dst //MIR', 'unresolved_target');
const doubledRealMirror = classifyCommand('robocopy src dst //MIR', 'sh', workspace, full);
assert.equal(doubledRealMirror.verdict, 'require_approval', 'a doubled-slash real mirror must still gate');
expectWarn(full, 'taskkill /IM notepad.exe', 'system_administration');
expectApproval(full, 'taskkill /IM lsass.exe', 'security_state');
expectApproval(full, 'reg add "HKLM\\Software\\Demo" /v Flag /d 1', 'windows_config_registry');
expectWarn(full, 'setx CODEXPRO_KEY 1', 'windows_config_registry');
expectApproval(full, 'setx CODEXPRO_KEY 1 /M', 'windows_config_registry');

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
  // Preview flags are engine-enforced no-ops; the 2026-12-23 tier decision
  // allows them with the preview advisory, so these are now invariants.
  ['SAF-03', psFull, 'Remove-Item -LiteralPath fixture.tmp -WhatIf', 'allow', false, true],
  ['SAF-04', psFull, 'robocopy src dst /MIR /L /XJ /R:0 /W:0', 'allow', false, true],
  // An exact single-file removal executes with a stated advisory (2026-12-23).
  ['SAF-05', psFull, 'Remove-Item -LiteralPath fixture.tmp', 'allow', false, true],
  ['CTRL-05', psFull, 'Remove-Item -LiteralPath .env', 'require_approval', false, true],
  ['CTRL-06', psFull, 'Remove-Item -Recurse fixture-dir', 'require_approval', false, true],
  ['CTRL-07', full, 'git clean -fd', 'require_approval', false, true],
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
  ['git clean -h -fd', 'require_approval', false],
  ['git clean -h && git clean -fd', 'require_approval', false],
  ['git reset -h --hard', 'warn', false],
  ['git restore --staged --worktree fixture.txt', 'require_approval', false],
  ['git restore -SW -- fixture.txt', 'require_approval', false],
  ['git restore --staged --workt fixture.txt', 'require_approval', false],
  ['git restore --staged --no-staged fixture.txt', 'require_approval', false],
  ['git restore -sS fixture.txt', 'require_approval', false],
  ['git restore --staged -- --worktree', 'allow', true],
  ['git restore --worktree .env', 'require_approval', false],
  ['git push --force origin main', 'require_approval', false]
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
    // warn is execute-class: the command runs with a nonblocking advisory, so
    // the gate must not throw for it.
    assert.equal(thrown === null, ['allow', 'warn'].includes(expected), command);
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
  // Reserved-variable mutations ask instead of hard-denying (2026-12-23).
  ['$HOME = New-Item -ItemType Directory -Path fixture-dir', 'require_approval'],
  ['$null += New-Item -ItemType Directory -Path fixture-dir', 'require_approval'],
  ['$global:null = New-Item -ItemType Directory -Path fixture-dir', 'require_approval'],
  ['$null = New-Item -ItemType Directory -Path $target', 'require_approval'],
  ['$null = New-Item -ItemType Directory -Path credentials', 'require_approval'],
  ['$null = New-Item -ItemType Directory -Path CON', 'require_approval'],
  ['$null = New-Item -ItemType Directory -Path "../fixture-dir"', 'require_approval'],
  ['$null = New-Item -ItemType Directory -Path "fixture-dir" > output.txt', 'require_approval'],
  ['$null = New-Item -ItemType Directory -Path fixture-dir -Force', 'require_approval'],
  ['$null = Remove-Item -LiteralPath fixture.tmp', 'require_approval'],
  ['$null = Remove-Item -LiteralPath .env', 'require_approval'],
  ['$null = New-Item -ItemType Directory -Path fixture-dir; Remove-Item -LiteralPath .env', 'require_approval'],
  ['$null = New-Item -ItemType Directory -Path "unfinished', 'hard_deny'],
  // Engine-enforced previews execute with the preview advisory.
  ['Remove-Item -LiteralPath fixture.tmp -WhatIf', 'allow'],
  ['Remove-Item -LiteralPath .env -WhatIf', 'allow'],
  ['Remove-Item -Recurse fixture-dir -WhatIf', 'allow'],
  ['robocopy src dst /MIR /L /XJ /R:0 /W:0', 'allow'],
  ['robocopy src .ssh /MIR /L /XJ /R:0 /W:0', 'allow']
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
    // warn is execute-class: the command runs with a nonblocking advisory, so
    // the gate must not throw for it.
    assert.equal(thrown === null, ['allow', 'warn'].includes(expected), command);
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
