import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fixtureDir } from './smoke-fixtures.mjs';
import { discoverSkillInventory, loadSkill } from '../dist/capabilitiesOps.js';

async function writeSkill(root, relativeDir, name, description, heading) {
  const dir = path.join(root, relativeDir);
  await fs.mkdir(dir, { recursive: true });
  await fs.writeFile(path.join(dir, 'SKILL.md'), [
    '---',
    `name: ${name}`,
    `description: ${description}`,
    '---',
    '',
    `# ${heading}`,
    ''
  ].join('\n'), 'utf8');
}

function onlySkill(inventory, name) {
  const matches = inventory.filter((skill) => skill.name === name);
  if (matches.length !== 1) {
    throw new Error(`expected exactly one active ${name}, found ${matches.length}: ${JSON.stringify(matches)}`);
  }
  return matches[0];
}

const workspaceRootRaw = await fixtureDir('codexpro-skill-workspace-');
const homeRootRaw = await fixtureDir('codexpro-skill-home-');
const workspaceRoot = await fs.realpath(workspaceRootRaw);
const homeRoot = await fs.realpath(homeRootRaw);
// One Codex home: user Codex skills and the plugin cache scan the configured codexDir,
// never the process home of whoever happens to run the suite.
const codexDir = path.join(homeRoot, '.codex');

{
  await writeSkill(workspaceRoot, path.join('.codex', 'skills', 'smoke-skill'), 'smoke-skill', 'Preferred workspace skill.', 'Workspace Codex Skill');
  await writeSkill(workspaceRoot, path.join('.agents', 'skills', 'smoke-skill'), 'smoke-skill', 'Suppressed workspace duplicate.', 'Workspace Agents Duplicate');
  await writeSkill(homeRoot, path.join('.codex', 'skills', 'smoke-skill'), 'smoke-skill', 'Suppressed user duplicate.', 'User Duplicate');
  await writeSkill(homeRoot, path.join('.agents', 'skills', 'global-smoke-skill'), 'global-smoke-skill', 'Preferred user-global skill.', 'User Global Preferred Skill');
  await writeSkill(homeRoot, path.join('.codex', 'plugins', 'cache', 'test-plugin-a', '1.0.0', 'skills', 'smoke-skill'), 'smoke-skill', 'Suppressed plugin duplicate.', 'Plugin Smoke Duplicate');
  await writeSkill(homeRoot, path.join('.codex', 'plugins', 'cache', 'test-plugin-a', '1.0.0', 'skills', 'global-smoke-skill'), 'global-smoke-skill', 'Suppressed plugin global duplicate.', 'Plugin Global Duplicate');
  await writeSkill(homeRoot, path.join('.codex', 'plugins', 'cache', 'test-plugin-a', '1.0.0', 'skills', 'plugin-only-skill'), 'plugin-only-skill', 'First plugin copy.', 'Plugin First Copy');
  await writeSkill(homeRoot, path.join('.codex', 'plugins', 'cache', 'test-plugin-b', '2.0.0', 'skills', 'plugin-only-skill'), 'plugin-only-skill', 'Second plugin copy.', 'Plugin Second Copy');
  await writeSkill(homeRoot, path.join('.cc-switch', 'skills', 'linked-skill'), 'linked-skill', 'Symlinked user skill.', 'Symlinked User Skill');
  // Point the junction at the pre-realpath home spelling when it differs so
  // Windows short/long path mismatches are exercised end-to-end.
  await fs.symlink(
    path.join(homeRootRaw, '.cc-switch', 'skills', 'linked-skill'),
    path.join(homeRoot, '.codex', 'skills', 'linked-skill'),
    process.platform === 'win32' ? 'junction' : 'dir'
  );
  // Contained links stay discoverable; links escaping their source scope must be
  // excluded (and counted by the inventory) instead of being followed silently.
  const containedTarget = path.join(homeRootRaw, '.cc-switch', 'skills', 'contained-skill');
  await writeSkill(homeRoot, path.join('.cc-switch', 'skills', 'contained-skill'), 'contained-skill', 'Link target inside the user home.', 'Contained Skill');
  await fs.symlink(containedTarget, path.join(homeRoot, '.codex', 'skills', 'contained-link'), process.platform === 'win32' ? 'junction' : 'dir');
  await writeSkill(homeRoot, 'escape-staging', 'escape-skill', 'Target outside the workspace scope.', 'Escaped Workspace Skill');
  await fs.symlink(path.join(homeRoot, 'escape-staging'), path.join(workspaceRoot, '.codex', 'skills', 'escape-link'), process.platform === 'win32' ? 'junction' : 'dir');
  await writeSkill(workspaceRoot, 'user-escape-staging', 'user-escape-skill', 'Target outside the user home scope.', 'Escaped User Skill');
  await fs.symlink(path.join(workspaceRoot, 'user-escape-staging'), path.join(homeRoot, '.codex', 'skills', 'user-escape-link'), process.platform === 'win32' ? 'junction' : 'dir');

  const workspace = {
    id: 'skill-precedence-smoke',
    root: workspaceRoot,
    openedAt: new Date().toISOString()
  };
  const discoveryOptions = { includeGlobal: true, maxSkills: 50, homeDir: homeRootRaw, codexDir };
  const inventory = await discoverSkillInventory(workspace, discoveryOptions);

  const workspaceWinner = onlySkill(inventory, 'smoke-skill');
  if (workspaceWinner.source !== 'workspace' || workspaceWinner.path !== '$WORKSPACE/.codex/skills/smoke-skill/SKILL.md') {
    throw new Error(`workspace precedence winner was wrong: ${JSON.stringify(workspaceWinner)}`);
  }

  const userWinner = onlySkill(inventory, 'global-smoke-skill');
  if (userWinner.source !== 'user' || userWinner.path !== '~/.agents/skills/global-smoke-skill/SKILL.md') {
    throw new Error(`user precedence winner was wrong: ${JSON.stringify(userWinner)}`);
  }

  const pluginWinner = onlySkill(inventory, 'plugin-only-skill');
  if (pluginWinner.source !== 'plugin') {
    throw new Error(`plugin duplicate was not reduced to one plugin winner: ${JSON.stringify(pluginWinner)}`);
  }

  const linkedSkill = onlySkill(inventory, 'linked-skill');
  if (linkedSkill.source !== 'user' || linkedSkill.path !== '~/.cc-switch/skills/linked-skill/SKILL.md') {
    throw new Error(`symlinked user skill was not discovered through its real directory: ${JSON.stringify(linkedSkill)}`);
  }

  const containedLinkedSkill = onlySkill(inventory, 'contained-skill');
  if (containedLinkedSkill.source !== 'user') {
    throw new Error(`contained user link was not followed: ${JSON.stringify(containedLinkedSkill)}`);
  }

  const escapedNames = new Set(['escape-skill', 'user-escape-skill']);
  const escapedFound = inventory.filter((skill) => escapedNames.has(skill.name));
  if (escapedFound.length) {
    throw new Error(`links escaping their source scope were followed: ${JSON.stringify(escapedFound)}`);
  }

  const loadedWorkspace = await loadSkill(workspace, { name: 'smoke-skill', maxSkills: 50, homeDir: homeRoot, codexDir });
  if (!loadedWorkspace.text.includes('# Workspace Codex Skill')) {
    throw new Error(`name-only load did not choose the workspace winner: ${loadedWorkspace.skill.path}`);
  }

  const loadedUser = await loadSkill(workspace, { name: 'global-smoke-skill', maxSkills: 50, homeDir: homeRoot, codexDir });
  if (!loadedUser.text.includes('# User Global Preferred Skill')) {
    throw new Error(`name-only load did not choose the user winner: ${loadedUser.skill.path}`);
  }

  const loadedLinkedSkill = await loadSkill(workspace, { name: 'linked-skill', maxSkills: 50, homeDir: homeRoot, codexDir });
  if (!loadedLinkedSkill.text.includes('# Symlinked User Skill')) {
    throw new Error(`name-only load did not follow the symlinked skill directory: ${loadedLinkedSkill.skill.path}`);
  }

  const loadedContainedSkill = await loadSkill(workspace, { name: 'contained-skill', maxSkills: 50, homeDir: homeRoot, codexDir });
  if (!loadedContainedSkill.text.includes('# Contained Skill')) {
    throw new Error(`name-only load did not follow the contained user link: ${loadedContainedSkill.skill.path}`);
  }

  const loadedPluginOverride = await loadSkill(workspace, {
    name: 'global-smoke-skill',
    source: 'plugin',
    maxSkills: 50,
    homeDir: homeRoot,
    codexDir
  });
  if (!loadedPluginOverride.text.includes('# Plugin Global Duplicate')) {
    throw new Error(`source override did not load the suppressed plugin copy: ${loadedPluginOverride.skill.path}`);
  }

  const loadedPathOverride = await loadSkill(workspace, {
    name: 'smoke-skill',
    path: '$WORKSPACE/.agents/skills/smoke-skill/SKILL.md',
    maxSkills: 50,
    homeDir: homeRoot,
    codexDir
  });
  if (!loadedPathOverride.text.includes('# Workspace Agents Duplicate')) {
    throw new Error(`path override did not load the suppressed workspace copy: ${loadedPathOverride.skill.path}`);
  }

  // The run-owned fixture cleanup fails closed on links anywhere in the tree:
  // unlink the intentional precedence-test links before the exit hook fires.
  for (const linked of [
    path.join(homeRoot, '.codex', 'skills', 'contained-link'),
    path.join(homeRoot, '.codex', 'skills', 'linked-skill'),
    path.join(workspaceRoot, '.codex', 'skills', 'escape-link'),
    path.join(homeRoot, '.codex', 'skills', 'user-escape-link')
  ]) {
    await fs.rm(linked, { force: true }).catch(() => {});
  }

  console.log('✓ skill precedence smoke test passed');
}
