import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import path from 'node:path';
import { loadConfig } from '../dist/config.js';
import { explainCapabilities } from '../dist/capabilityExplain.js';
import { codexproInventory } from '../dist/capabilitiesOps.js';
import { fixtureDir } from './smoke-fixtures.mjs';

const config = loadConfig(['--tool-mode', 'full', '--write', 'off', '--bash', 'off']);
const capabilities = explainCapabilities({
  config: { ...config, analysisEnabled: true, codeGraphEnabled: true, lspEnabled: true, localServiceProbeEnabled: false },
  registeredTools: ['job_status', 'start_checks', 'inspect_workspace', 'codegraph_sync', 'code_intelligence_status'],
  providerStatuses: [{ id: 'codegraph', available: false, detail: 'fixture unavailable' }, { id: 'lsp', available: true }]
});
assert.equal(capabilities.find((item) => item.id === 'workspace_write')?.state, 'disabled');
assert.equal(capabilities.find((item) => item.id === 'codegraph')?.state, 'unavailable');
assert.equal(capabilities.find((item) => item.id === 'lsp')?.state, 'available');
const readOnlyGraph = explainCapabilities({ config: { ...config, codeGraphEnabled: true }, registeredTools: ['code_intelligence_status'], providerStatuses: [{ id: 'codegraph', available: true, detail: 'CodeGraph index is available and current.' }] });
assert.equal(readOnlyGraph.find((item) => item.id === 'codegraph')?.state, 'available');
const noStatusTool = explainCapabilities({ config: { ...config, codeGraphEnabled: true }, registeredTools: ['codegraph_sync'], providerStatuses: [{ id: 'codegraph', available: true }] });
assert.equal(noStatusTool.find((item) => item.id === 'codegraph')?.state, 'unavailable');
const unknown = explainCapabilities({ config: { ...config, codeGraphEnabled: true }, registeredTools: ['code_intelligence_status'] });
assert.equal(unknown.find((item) => item.id === 'codegraph')?.state, 'degraded');
const availableExport = explainCapabilities({ config: { ...config, artifactExportEnabled: true }, registeredTools: ['export_file'] });
assert.equal(availableExport.find((item) => item.id === 'artifact_export')?.state, 'available');
const absentExport = explainCapabilities({ config: { ...config, artifactExportEnabled: true }, registeredTools: [] });
assert.equal(absentExport.find((item) => item.id === 'artifact_export')?.state, 'unavailable');
const disabledExport = explainCapabilities({ config: { ...config, artifactExportEnabled: false }, registeredTools: ['export_file'] });
assert.equal(disabledExport.find((item) => item.id === 'artifact_export')?.state, 'disabled');
const docker = {...config,executionBackend:'docker',goalsEnabled:true,bashMode:'full',writeMode:'workspace'};
const dockerCaps=explainCapabilities({config:docker,registeredTools:['job_status','start_workspace_process','propose_goal','goal_status']});
assert.equal(dockerCaps.find(item=>item.id==='structured_jobs')?.state,'unavailable');
assert.equal(dockerCaps.find(item=>item.id==='durable_goals')?.state,'unavailable');
assert.match(dockerCaps.find(item=>item.id==='durable_goals')?.reason,/host.only/i);
const managedOnly=explainCapabilities({config,registeredTools:['job_status','start_workspace_process']});
assert.equal(managedOnly.find(item=>item.id==='structured_jobs')?.state,'unavailable');
// Capability discovery truthfulness: one Codex home everywhere, per-source disclosure of
// truncated/unparseable MCP config sources, and link containment during skill discovery.
const discoveryRoot=await fixtureDir('codexpro-capability-discovery-');
const escapeRoot=await fixtureDir('codexpro-capability-escape-');
const codexHome=path.join(discoveryRoot,'codex-home');
const redirectedHome=path.join(discoveryRoot,'home');
const prevDiscoveryEnv={USERPROFILE:process.env.USERPROFILE,HOME:process.env.HOME,CODEXPRO_CODEX_DIR:process.env.CODEXPRO_CODEX_DIR};
// Keep os.homedir() in a fixture that is distinct from the workspace root so the
// user cursor config candidate never aliases the workspace one.
process.env.USERPROFILE=redirectedHome;process.env.HOME=redirectedHome;
process.env.CODEXPRO_CODEX_DIR=codexHome;
try {
  const skillDir=path.join(discoveryRoot,'.codex','skills','inventory-skill');
  await fs.mkdir(skillDir,{recursive:true});
  await fs.writeFile(path.join(skillDir,'SKILL.md'),'---\nname: inventory-skill\ndescription: Inventory fixture skill.\n---\n\n# Inventory Skill\n','utf8');
  await fs.mkdir(codexHome,{recursive:true});
  // Bare, double-quoted dotted, and camelCase table names with trailing comments; a padded
  // region pushes the last server beyond the 200 KB read cap.
  const padding='# '+'x'.repeat(200_000)+'\n';
  const toml=[
    '# fixture codex config',
    '[mcp_servers.plain_name]',
    'url = "https://example.invalid/plain"',
    '',
    '[mcp_servers."dotted.name.with.parts"]  # trailing comment',
    'url = "https://example.invalid/dotted"',
    '',
    '[mcpServers.camelCase] # another comment',
    'url = "https://example.invalid/camel"',
    '',
    padding,
    '[mcp_servers.after_cap_server]',
    'url = "https://example.invalid/after"'
  ].join('\n')+'\n';
  await fs.writeFile(path.join(codexHome,'config.toml'),toml,'utf8');
  await fs.writeFile(path.join(discoveryRoot,'.mcp.json'),'{ not valid json','utf8');
  const cursorDir=path.join(discoveryRoot,'.cursor');
  await fs.mkdir(cursorDir,{recursive:true});
  await fs.writeFile(path.join(cursorDir,'mcp.json'),JSON.stringify({mcpServers:{'workspace-cursor-server':{}}}),'utf8');
  // A link pointing outside the workspace skill scope must not be followed.
  const escapeDir=path.join(escapeRoot,'escape-staging');
  await fs.mkdir(escapeDir,{recursive:true});
  await fs.writeFile(path.join(escapeDir,'SKILL.md'),'---\nname: escape-skill\ndescription: Outside the workspace scope.\n---\n\n# Escaped\n','utf8');
  await fs.symlink(escapeDir,path.join(discoveryRoot,'.codex','skills','escape-link'),process.platform==='win32'?'junction':'dir');
  const discoveryConfig=loadConfig(['--root',discoveryRoot,'--allow-root',discoveryRoot,'--bash','off','--write','off','--tool-mode','full']);
  assert.equal(discoveryConfig.codexDir,codexHome,'config.codexDir must follow CODEXPRO_CODEX_DIR');
  const workspace={id:'capability-explain-discovery',root:discoveryRoot,openedAt:new Date().toISOString()};
  const inventory=await codexproInventory(discoveryConfig,workspace,{includeGlobalSkills:true,includeMcpServers:true});
  const serverNames=inventory.mcpServers.map((server)=>server.name).sort();
  assert.deepEqual(serverNames,['camelCase','dotted.name.with.parts','plain_name','workspace-cursor-server'],`quoted dotted table names and trailing comments must parse: ${JSON.stringify(inventory.mcpServers)}`);
  assert(!serverNames.includes('after_cap_server'),'server names beyond the source read cap must not be listed silently');
  assert(inventory.notes.some((note)=>/user codex config/.test(note)&&/truncated/i.test(note)),`truncated source must be disclosed: ${JSON.stringify(inventory.notes)}`);
  assert(inventory.notes.some((note)=>/workspace config/.test(note)&&/JSON/i.test(note)),`unparseable .mcp.json must be disclosed: ${JSON.stringify(inventory.notes)}`);
  assert(inventory.notes.some((note)=>/link/.test(note)&&/scope/.test(note)),`excluded skill links must be disclosed: ${JSON.stringify(inventory.notes)}`);
  assert.match(inventory.text,/Notes:/,'inventory text must carry the disclosure notes');
  const skillNames=inventory.skills.map((skill)=>skill.name);
  assert(skillNames.includes('inventory-skill'),'workspace skill must be discovered');
  assert(!skillNames.includes('escape-skill'),`links outside their source scope must not be followed: ${JSON.stringify(inventory.skills)}`);
  // The run-owned fixture cleanup fails closed on links anywhere in the tree:
  // unlink the intentional escape-link before the exit hook fires.
  await fs.rm(path.join(discoveryRoot,'.codex','skills','escape-link'),{force:true}).catch(()=>{});
  console.log('capability discovery smoke assertions passed');
} finally {
  if(prevDiscoveryEnv.USERPROFILE===undefined)delete process.env.USERPROFILE;else process.env.USERPROFILE=prevDiscoveryEnv.USERPROFILE;
  if(prevDiscoveryEnv.HOME===undefined)delete process.env.HOME;else process.env.HOME=prevDiscoveryEnv.HOME;
  if(prevDiscoveryEnv.CODEXPRO_CODEX_DIR===undefined)delete process.env.CODEXPRO_CODEX_DIR;else process.env.CODEXPRO_CODEX_DIR=prevDiscoveryEnv.CODEXPRO_CODEX_DIR;
}
console.log('capability explanation smoke passed');
