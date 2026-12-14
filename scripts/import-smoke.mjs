import { createHash } from 'node:crypto';
import fs from 'node:fs/promises';
import http from 'node:http';
import assert from 'node:assert/strict';
import { createScratch, removeScratch } from '../dist/scratchSafety.js';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { pathToFileURL } from 'node:url';

const png = Buffer.from(
  'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==',
  'base64'
);
const pngSha = createHash('sha256').update(png).digest('hex');

class McpStdioClient {
  constructor(command, args, options = {}) {
    this.child = spawn(command, args, {
      cwd: options.cwd,
      env: options.env,
      stdio: ['pipe', 'pipe', 'pipe']
    });
    this.buffer = '';
    this.nextId = 1;
    this.pending = new Map();
    this.child.stdout.setEncoding('utf8');
    this.child.stdout.on('data', (chunk) => {
      this.buffer += chunk;
      while (true) {
        const index = this.buffer.indexOf('\n');
        if (index < 0) break;
        const line = this.buffer.slice(0, index).trim();
        this.buffer = this.buffer.slice(index + 1);
        if (!line) continue;
        let message;
        try {
          message = JSON.parse(line);
        } catch {
          continue;
        }
        if (message.id == null) continue;
        const pending = this.pending.get(message.id);
        if (!pending) continue;
        this.pending.delete(message.id);
        if (message.error) pending.reject(new Error(JSON.stringify(message.error)));
        else pending.resolve(message.result);
      }
    });
  }

  request(method, params = {}) {
    const id = this.nextId++;
    const payload = JSON.stringify({ jsonrpc: '2.0', id, method, params });
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject });
      this.child.stdin.write(`${payload}\n`);
    });
  }

  notify(method, params = {}) {
    this.child.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', method, params })}\n`);
  }

  close() {
    this.child.stdin.end();
    this.child.kill('SIGTERM');
  }
}

function startFixtureServer(payload, options = {}) {
  return new Promise((resolve) => {
    const server = http.createServer(async (req, res) => {
      try { await options.beforeSend?.(); } catch { res.writeHead(500); res.end(); return; }
      if (options.redirectTo) {
        res.statusCode = 302;
        res.setHeader('Location', options.redirectTo);
        res.end();
        return;
      }
      if (options.oversizedHeader) {
        res.statusCode = 200;
        res.setHeader('Content-Length', String(options.oversizedHeader));
        res.setHeader('Content-Type', 'application/octet-stream');
        res.end(payload);
        return;
      }
      res.statusCode = 200;
      res.setHeader('Content-Type', options.contentType ?? 'image/png');
      res.end(payload);
    });
    server.listen(0, '127.0.0.1', () => {
      const { port } = server.address();
      resolve({
        server,
        url: `http://127.0.0.1:${port}/fixture.png`,
        close: () => new Promise((done) => server.close(() => done()))
      });
    });
  });
}

const scratch = await createScratch();
const root = scratch.root;
const {
  assertSafeImportUrl,
  detectMimeType,
  importAttachmentFile,
  mimeTypeStatus,
  parseAttachmentFileReference
} = await import(pathToFileURL(path.join(path.resolve('.'), 'dist', 'importOps.js')).href);
const { loadConfig } = await import(pathToFileURL(path.join(path.resolve('.'), 'dist', 'config.js')).href);
const { PathGuard, WorkspaceManager } = await import(pathToFileURL(path.join(path.resolve('.'), 'dist', 'guard.js')).href);

try {
  try {
    parseAttachmentFileReference('file_abc');
    throw new Error('bare file id should be rejected');
  } catch (error) {
    if (!String(error.message).includes('Unsupported attachment reference')) throw error;
  }

  try {
    await assertSafeImportUrl('https://evil.example/file.bin');
    throw new Error('unapproved host should be rejected');
  } catch (error) {
    if (!String(error.message).includes('approved ChatGPT file origin')) throw error;
  }

  try {
    await assertSafeImportUrl('http://127.0.0.1/file.bin');
    throw new Error('loopback should be rejected by default');
  } catch (error) {
    if (!String(error.message).includes('HTTPS') && !String(error.message).includes('blocked')) throw error;
  }

  if (detectMimeType(png) !== 'image/png') throw new Error('PNG detection failed');
  if (mimeTypeStatus('image/png', 'image/png') !== 'matched') throw new Error('matched mime status failed');
  if (mimeTypeStatus('image/jpeg', 'image/png') !== 'mismatched') throw new Error('mismatched mime status failed');
  if (mimeTypeStatus(undefined, null) !== 'unknown') throw new Error('unknown mime status failed');

  const fixture = await startFixtureServer(png);
  const redirectFixture = await startFixtureServer(png);
  const redirector = await startFixtureServer(png, { redirectTo: redirectFixture.url });
  try {
    const config = loadConfig(['--root', root, '--write', 'workspace', '--bash', 'off']);
    const guard = new PathGuard(config);
    const workspace = new WorkspaceManager(config).defaultWorkspace();
    const env = { ...process.env, CODEXPRO_IMPORT_ALLOW_LOOPBACK: '1' };

    const imported = await importAttachmentFile(config, guard, workspace, {
      file: {
        download_url: fixture.url,
        file_id: 'file_smoke_png',
        mime_type: 'image/png',
        file_name: 'fixture.png'
      },
      destination: 'docs/evidence/fixture.png',
      expectedSha256: pngSha,
      env
    });
    if (imported.sha256 !== pngSha || imported.mime_type_status !== 'matched' || imported.bytes !== png.byteLength) {
      throw new Error(`PNG import failed: ${JSON.stringify(imported)}`);
    }
    const saved = await fs.readFile(path.join(root, 'docs/evidence/fixture.png'));
    if (!saved.equals(png)) throw new Error('saved PNG bytes mismatch');

    try {
      await importAttachmentFile(config, guard, workspace, {
        file: {
          download_url: fixture.url,
          file_id: 'file_smoke_png',
          mime_type: 'image/png'
        },
        destination: 'docs/evidence/fixture.png',
        env
      });
      throw new Error('default no-overwrite should fail');
    } catch (error) {
      if (!String(error.message).includes('overwrite=false')) throw error;
    }

    const overwritten = await importAttachmentFile(config, guard, workspace, {
      file: {
        download_url: fixture.url,
        file_id: 'file_smoke_png',
        mime_type: 'image/png'
      },
      destination: 'docs/evidence/fixture.png',
      overwrite: true,
      env
    });
    if (!overwritten.overwritten) throw new Error('overwrite path did not report overwritten');
    assert.deepEqual(await fs.readFile(path.join(root, 'docs/evidence/fixture.png')), png);
    assert.equal(overwritten.sha256, pngSha);

    const full=loadConfig(['--root',root,'--access-profile','full','--bash','off','--write','workspace']);
    const fullGuard=new PathGuard(full), fullWorkspace=new WorkspaceManager(full).defaultWorkspace();
    await fs.mkdir(path.join(root,'dist'));
    const fullReference={download_url:fixture.url,file_id:'file_full_fixture',mime_type:'image/png'};
    const ordinary=await importAttachmentFile(full,fullGuard,fullWorkspace,{file:fullReference,destination:'dist/ordinary.png',env});
    assert.equal(ordinary.sha256,pngSha);
    await assert.rejects(()=>importAttachmentFile(full,fullGuard,fullWorkspace,{file:fullReference,destination:'dist/.env',env}),/blocked|protected/i);
    const existing=path.join(root,'dist','existing.bin'), created=path.join(root,'dist','created.bin');
    await fs.writeFile(existing,'original fixture');
    let raceTarget=existing;
    const racing=await startFixtureServer(png,{beforeSend:()=>fs.writeFile(raceTarget,'concurrent fixture')});
    try {
      const reference={download_url:racing.url,file_id:'file_race'};
      for(const target of [existing,created]){
        raceTarget=target;
        await assert.rejects(()=>importAttachmentFile(full,fullGuard,fullWorkspace,{file:reference,destination:path.relative(root,target),overwrite:true,env}),/changed|identity|target/i);
        assert.equal(await fs.readFile(target,'utf8'),'concurrent fixture');
      }
    } finally {await racing.close();}

    const redirected = await importAttachmentFile(config, guard, workspace, {
      file: {
        download_url: redirector.url,
        file_id: 'file_smoke_redirect',
        mime_type: 'image/png'
      },
      destination: 'docs/evidence/redirected.png',
      env
    });
    if (redirected.sha256 !== pngSha) throw new Error(`redirect import failed: ${JSON.stringify(redirected)}`);

    const tinyConfig = {
      ...config,
      maxImportBytes: 8
    };
    try {
      await importAttachmentFile(tinyConfig, guard, workspace, {
        file: {
          download_url: fixture.url,
          file_id: 'file_smoke_oversize',
          mime_type: 'image/png'
        },
        destination: 'docs/evidence/too-big.png',
        env
      });
      throw new Error('oversized import should fail');
    } catch (error) {
      if (!String(error.message).includes('too large') && !String(error.message).includes('exceeded import size')) {
        throw error;
      }
    }

    const client = new McpStdioClient(process.execPath, ['dist/stdio.js', '--root', root, '--allow-root', root, '--write', 'workspace', '--bash', 'off'], {
      cwd: path.resolve('.'),
      env: {
        ...process.env,
        CODEXPRO_ROOT: root,
        CODEXPRO_ALLOWED_ROOTS: root,
        CODEXPRO_WRITE_MODE: 'workspace',
        CODEXPRO_IMPORT_ALLOW_LOOPBACK: '1',
        CODEXPRO_ALLOW_NO_HTTP_TOKEN: '1'
      }
    });
    try {
      await client.request('initialize', {
        protocolVersion: '2024-11-05',
        capabilities: {},
        clientInfo: { name: 'codexpro-import-smoke', version: '0.1.0' }
      });
      client.notify('notifications/initialized');
      const tools = await client.request('tools/list', {});
      const importTool = tools.tools.find((tool) => tool.name === 'import_file');
      if (!importTool) throw new Error('import_file tool missing');
      const fileParams = importTool._meta?.['openai/fileParams'] ?? importTool.annotations?._meta?.['openai/fileParams'];
      const metaFileParams = importTool._meta?.['openai/fileParams'];
      // MCP SDK may nest meta differently; accept descriptor presence via tools/list raw shape.
      const listedMeta = importTool._meta || {};
      if (!Array.isArray(listedMeta['openai/fileParams']) || !listedMeta['openai/fileParams'].includes('file')) {
        // Some SDK versions expose _meta only after unwrap; still require the tool schema file object.
        const props = importTool.inputSchema?.properties?.file?.properties;
        if (!props?.download_url || !props?.file_id) {
          throw new Error(`import_file missing fileParams/schema: ${JSON.stringify(importTool)}`);
        }
      }
      const opened = await client.request('tools/call', {
        name: 'open_current_workspace',
        arguments: { include_tree: false }
      });
      const viaTool = await client.request('tools/call', {
        name: 'import_file',
        arguments: {
          workspace_id: opened.structuredContent.workspace_id,
          file: {
            download_url: fixture.url,
            file_id: 'file_smoke_tool',
            mime_type: 'image/png',
            file_name: 'tool.png'
          },
          destination: 'docs/evidence/tool.png'
        }
      });
      if (viaTool.isError) throw new Error(`import_file tool failed: ${JSON.stringify(viaTool)}`);
      if (viaTool.structuredContent.sha256 !== pngSha) {
        throw new Error(`import_file tool hash mismatch: ${JSON.stringify(viaTool.structuredContent)}`);
      }
      if (String(JSON.stringify(viaTool)).includes(fixture.url)) {
        throw new Error('import_file result leaked download_url');
      }
      } finally {
        client.close();
      }

      // IMPORT-01 regression: the overwrite branch must publish through a staging
      // file inside the destination directory. The download staging file lives in
      // os.tmpdir(), so a cross-filesystem rename (EXDEV) fails there; the fixture
      // workspace normally shares the temp volume, which is why that failure is
      // masked. Simulate it deterministically in-process: while the wrapper is
      // active, any rename whose source directory differs from the destination
      // directory is rejected with EXDEV, exactly as rename(2) does across volumes.
      // A fix that stages inside the destination directory publishes via a
      // same-directory rename and succeeds.
      const crossVolumeScratch = process.env.CODEXPRO_SMOKE_ALT_VOLUME_PARENT
        ? await createScratch(process.env.CODEXPRO_SMOKE_ALT_VOLUME_PARENT)
        : null;
      try {
        const exdevTarget = path.join(root, 'docs/evidence/overwrite-exdev.png');
        await fs.writeFile(exdevTarget, png);
        const originalRename = fs.rename;
        fs.rename = async (source, destination) => {
          if (path.dirname(String(source)) !== path.dirname(String(destination))) {
            const error = new Error(`rename ${source} -> ${destination}: cross-filesystem rename refused`);
            error.code = 'EXDEV';
            error.errno = 18;
            error.syscall = 'rename';
            throw error;
          }
          return originalRename(source, destination);
        };
        try {
          const exdevOverwrite = await importAttachmentFile(config, guard, workspace, {
            file: { download_url: fixture.url, file_id: 'file_smoke_exdev', mime_type: 'image/png' },
            destination: 'docs/evidence/overwrite-exdev.png',
            overwrite: true,
            env
          });
          if (!exdevOverwrite.overwritten) throw new Error('simulated cross-volume overwrite did not report overwritten');
          const exdevSaved = await fs.readFile(exdevTarget);
          if (!exdevSaved.equals(png)) throw new Error('simulated cross-volume overwrite bytes mismatch');
          const evidence = await fs.readdir(path.join(root, 'docs/evidence'));
          const leftovers = evidence.filter((entry) => entry.includes('codexpro-'));
          if (leftovers.length) throw new Error(`overwrite import left staging files behind: ${leftovers.join(', ')}`);
        } finally {
          fs.rename = originalRename;
        }

        // Optional real cross-volume check: with CODEXPRO_SMOKE_ALT_VOLUME_PARENT set
        // to a directory on another volume, the same overwrite case runs without the
        // simulated wrapper and must survive the genuine EXDEV condition.
        if (crossVolumeScratch) {
          const altRoot = crossVolumeScratch.root;
          const altConfig = loadConfig(['--root', altRoot, '--write', 'workspace', '--bash', 'off']);
          const altGuard = new PathGuard(altConfig);
          const altWorkspace = new WorkspaceManager(altConfig).defaultWorkspace();
          await importAttachmentFile(altConfig, altGuard, altWorkspace, {
            file: { download_url: fixture.url, file_id: 'file_smoke_alt_volume', mime_type: 'image/png' },
            destination: 'docs/evidence/alt-volume.png',
            env
          });
          const altOverwrite = await importAttachmentFile(altConfig, altGuard, altWorkspace, {
            file: { download_url: fixture.url, file_id: 'file_smoke_alt_volume', mime_type: 'image/png' },
            destination: 'docs/evidence/alt-volume.png',
            overwrite: true,
            env
          });
          if (!altOverwrite.overwritten) throw new Error('alt-volume overwrite did not report overwritten');
          const altSaved = await fs.readFile(path.join(altRoot, 'docs/evidence/alt-volume.png'));
          if (!altSaved.equals(png)) throw new Error('alt-volume overwrite bytes mismatch');
        }
      } finally {
        if (crossVolumeScratch) await removeScratch(crossVolumeScratch);
      }
    } finally {
      await fixture.close();
    await redirectFixture.close();
    await redirector.close();
  }

  console.log('✓ import smoke test passed');
} finally {
  await removeScratch(scratch);
}
