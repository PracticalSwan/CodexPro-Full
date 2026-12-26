import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import path from 'node:path';
import { Client } from '@modelcontextprotocol/client';
import { StdioClientTransport } from '@modelcontextprotocol/client/stdio';
import { fixtureDir } from './smoke-fixtures.mjs';

// End-to-end contract for the connection-scoped approval client surface:
// approval_status, approval_cancel and the non-executing command_classification
// preview. Two stdio servers on one redirected approval home act as two client
// connections; cancellation is ownership-bound and can never grant authority.
const home = await fixtureDir('codexpro-approval-client-home-');
const workspace = await fixtureDir('codexpro-approval-client-ws-');
await fs.writeFile(path.join(workspace, 'audit.reg'), 'Windows Registry Editor Version 5.00\n\n[HKEY_CURRENT_USER\\Software\\approval_client_demo]\n"demo"="synthetic"\n');
const captured = [];
const clients = [];
const clientEnv = { ...process.env, CODEXPRO_HOME: home, CODEXPRO_CODEGRAPH: '0', CODEXPRO_LSP: '0' };

async function startClient(name) {
  const client = new Client({ name, version: '1' });
  const transport = new StdioClientTransport({
    command: process.execPath,
    args: [path.resolve('dist/stdio.js'), '--root', workspace, '--allow-root', workspace, '--access-profile', 'full', '--bash', 'full', '--tool-mode', 'full', '--write', 'workspace'],
    env: clientEnv
  });
  await client.connect(transport);
  clients.push(client);
  return {
    client,
    call: async (tool, args = {}) => {
      const result = await client.callTool({ name: tool, arguments: args });
      captured.push({ name, tool, result });
      return result;
    }
  };
}

const pendingDir = () => path.join(home, 'approvals', 'pending');
const pendingIds = async () => {
  const names = await fs.readdir(pendingDir()).catch(error => error.code === 'ENOENT' ? [] : Promise.reject(error));
  return names.filter(file => file.endsWith('.json')).map(file => file.slice(0, -'.json'.length));
};

try {
  const a = await startClient('approval-client-a');
  console.log('[approval-client] tool surface');
  const tools = await a.client.listTools();
  const names = tools.tools.map(tool => tool.name);
  for (const expected of ['approval_status', 'approval_cancel', 'command_classification']) {
    assert.ok(names.includes(expected), `tool surface missing ${expected}`);
  }

  console.log('[approval-client] classification preview is pure');
  const preview = await a.call('command_classification', { command: 'reg import audit.reg' });
  assert.equal(Boolean(preview.isError), false);
  const pc = preview.structuredContent;
  assert.equal(pc.verdict_path_active, true);
  assert.equal(pc.execution_started, false);
  assert.equal(pc.approval_created, false);
  assert.equal(pc.require_approval, true);
  assert.equal(pc.verdict, 'require_approval');
  assert.equal(pc.category, 'windows_config_registry');
  assert.ok(Array.isArray(pc.categories) && pc.categories.includes('windows_config_registry'));
  assert.ok(pc.risk_context && typeof pc.risk_context.risk === 'string', 'approval-class preview carries the double-check risk context');
  const shutdownPreview = await a.call('command_classification', { command: 'shutdown /r /t 0' });
  assert.equal(shutdownPreview.structuredContent.require_approval, true);
  assert.equal(shutdownPreview.structuredContent.category, 'system_administration');
  const benignPreview = await a.call('command_classification', { command: 'echo classification-preview-benign' });
  assert.equal(benignPreview.structuredContent.require_approval, false);
  assert.equal(benignPreview.structuredContent.verdict, 'allow');
  const denyPreview = await a.call('command_classification', { command: 'git commit -m "unterminated-quote' });
  assert.equal(denyPreview.structuredContent.verdict, 'hard_deny');
  assert.equal(denyPreview.structuredContent.require_approval, false);
  assert.deepEqual(await pendingIds(), [], 'classification preview must not create approval records');

  console.log('[approval-client] pending request and connection-scoped status');
  const first = await a.call('bash', { command: 'reg import audit.reg' });
  const firstContent = first.structuredContent;
  assert.equal(firstContent.approval_required, true);
  assert.equal(firstContent.execution_started, false);
  const id1 = firstContent.approval_id;
  assert.match(id1, /^appr_[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/);
  assert.deepEqual(await pendingIds(), [id1]);
  const ownList = await a.call('approval_status', {});
  const ownListContent = ownList.structuredContent;
  assert.equal(ownListContent.pending.length, 1);
  assert.equal(ownListContent.pending[0].approval_id, id1);
  assert.equal(ownListContent.pending[0].command, 'reg import audit.reg');
  assert.equal(ownListContent.pending[0].already_approved_by_operator, false);
  assert.equal(ownListContent.other_pending_count, 0);
  const ownStatus = await a.call('approval_status', { approval_id: id1 });
  const ownStatusContent = ownStatus.structuredContent;
  assert.equal(ownStatusContent.state, 'pending');
  assert.equal(ownStatusContent.connection_scope, 'own');
  assert.equal(ownStatusContent.category, 'windows_config_registry');
  assert.equal(ownStatusContent.expired, false);
  assert.equal(ownStatusContent.command, 'reg import audit.reg');

  const b = await startClient('approval-client-b');
  console.log('[approval-client] foreign connection is blind and refused');
  const foreignList = await b.call('approval_status', {});
  assert.deepEqual(foreignList.structuredContent.pending, []);
  assert.equal(foreignList.structuredContent.other_pending_count, 1);
  const foreignStatus = await b.call('approval_status', { approval_id: id1 });
  const foreignStatusContent = foreignStatus.structuredContent;
  assert.equal(foreignStatusContent.state, 'pending');
  assert.equal(foreignStatusContent.connection_scope, 'other');
  assert.equal(foreignStatusContent.command, undefined, 'command details must not cross connections');
  assert.equal(foreignStatusContent.reason, undefined);
  assert.equal(foreignStatusContent.category, undefined);
  assert.equal(foreignStatusContent.created_at, undefined);
  assert.equal(foreignStatusContent.expires_at, undefined);
  const foreignCancel = await b.call('approval_cancel', { approval_id: id1 });
  assert.equal(Boolean(foreignCancel.isError), true, 'cross-connection cancellation must refuse');
  assert.match(String(foreignCancel.content?.[0]?.text ?? ''), /different client connection/i);
  assert.deepEqual(await pendingIds(), [id1], 'refused cancellation leaves the request pending');

  console.log('[approval-client] owning connection withdraws the request');
  const cancelled = await a.call('approval_cancel', { approval_id: id1, reason: 'withdrawn by the qualification battery' });
  assert.equal(Boolean(cancelled.isError), false);
  assert.equal(cancelled.structuredContent.outcome, 'denied');
  assert.ok(cancelled.structuredContent.resolved_at, 'cancellation reports the resolution time');
  assert.equal(cancelled.structuredContent.void_reason, 'withdrawn by the qualification battery');
  assert.deepEqual(await pendingIds(), []);
  const resolvedStatus = await a.call('approval_status', { approval_id: id1 });
  assert.equal(resolvedStatus.structuredContent.state, 'denied');
  assert.ok(resolvedStatus.structuredContent.resolved_at);
  const recancel = await a.call('approval_cancel', { approval_id: id1 });
  assert.equal(Boolean(recancel.isError), true, 'cancelling a resolved request must refuse');
  assert.match(String(recancel.content?.[0]?.text ?? ''), /was denied locally|unknown|resolved/i);

  console.log('[approval-client] denial closes consumption; expiry is honest');
  const second = await a.call('bash', { command: 'reg import audit.reg' });
  const id2 = second.structuredContent.approval_id;
  assert.ok(id2 && id2 !== id1, 'a withdrawn request cannot be consumed; a fresh request is minted');
  const recordPath = path.join(pendingDir(), `${id2}.json`);
  const record = JSON.parse(await fs.readFile(recordPath, 'utf8'));
  record.expiresAt = new Date(Date.now() - 1000).toISOString();
  await fs.writeFile(recordPath, JSON.stringify(record));
  const expiredStatus = await a.call('approval_status', { approval_id: id2 });
  assert.equal(expiredStatus.structuredContent.state, 'pending');
  assert.equal(expiredStatus.structuredContent.expired, true, 'a past-expiry pending record reports expired honestly');
  const expiredCancel = await a.call('approval_cancel', { approval_id: id2 });
  assert.equal(Boolean(expiredCancel.isError), false);
  assert.equal(expiredCancel.structuredContent.outcome, 'expired', 'cancellation of an expired request resolves as expired');
  assert.deepEqual(await pendingIds(), []);

  console.log('[approval-client] operator decisions cannot be retracted; unbound records refuse');
  const third = await a.call('bash', { command: 'reg import audit.reg' });
  const id3 = third.structuredContent.approval_id;
  const record3Path = path.join(pendingDir(), `${id3}.json`);
  const record3 = JSON.parse(await fs.readFile(record3Path, 'utf8'));
  record3.decision = 'approved';
  record3.decidedAt = new Date().toISOString();
  await fs.writeFile(record3Path, JSON.stringify(record3));
  const approvedStatus = await a.call('approval_status', { approval_id: id3 });
  assert.equal(approvedStatus.structuredContent.state, 'approved_pending_consumption');
  const approvedList = await a.call('approval_status', {});
  assert.equal(approvedList.structuredContent.pending[0].already_approved_by_operator, true, 'own listing carries the operator-approval marker');
  const approvedCancel = await a.call('approval_cancel', { approval_id: id3 });
  assert.equal(Boolean(approvedCancel.isError), true, 'a client cannot retract an operator approval');
  assert.match(String(approvedCancel.content?.[0]?.text ?? ''), /already approved/i);
  assert.deepEqual(await pendingIds(), [id3], 'the operator-approved request survives the refused cancellation');
  delete record3.decision;
  delete record3.decidedAt;
  delete record3.connectionId;
  await fs.writeFile(record3Path, JSON.stringify(record3));
  const unboundStatus = await a.call('approval_status', { approval_id: id3 });
  assert.equal(unboundStatus.structuredContent.state, 'pending');
  assert.equal(unboundStatus.structuredContent.connection_scope, 'unbound');
  assert.equal(unboundStatus.structuredContent.command, undefined, 'unbound records expose no detail fields');
  const unboundCancel = await a.call('approval_cancel', { approval_id: id3 });
  assert.equal(Boolean(unboundCancel.isError), true, 'an unbound record refuses client cancellation');
  assert.match(String(unboundCancel.content?.[0]?.text ?? ''), /different client connection|unbound direct server/i);
  const bogusStatus = await a.call('approval_status', { approval_id: 'appr_00000000-0000-0000-0000-000000000000' });
  assert.equal(bogusStatus.structuredContent.state, 'unknown');
  assert.deepEqual(await pendingIds(), [id3]);

  console.log('[approval-client] credential hygiene');
  const serialized = JSON.stringify(captured);
  // The word "confirmation" legitimately appears in guidance text; the secret
  // itself is a 32-hex confirm token (and its path-embedded form) — neither may
  // ever reach a client result.
  assert.ok(!/[0-9a-f]{32}/.test(serialized), 'confirmation token material never reaches client results');
  assert.ok(!/confirm\/[0-9a-f]/.test(serialized), 'confirmation path material never reaches client results');

  console.log('[approval-client] passed');
} finally {
  for (const client of clients) await client.close().catch(() => {});
  await fs.rm(home, { recursive: true, force: true });
  await fs.rm(workspace, { recursive: true, force: true });
}
