import assert from 'node:assert/strict';
import { introducedSecretFindings, hasSecretValue, redactSensitiveText, redactStructured } from '../dist/redact.js';
const fakeTokenA = 'ghp_' + 'abcdefghijklmnopqrstuvwxyz012345';
const old = 'const accessToken = "' + fakeTokenA + '";\nconst safe = 1;\n';
const changed = old.replace('const safe = 1;', 'const safe = 2;');
assert.equal(hasSecretValue(old), true);
assert.deepEqual(introducedSecretFindings(old, changed), [], 'existing secret must not veto unrelated edit');
assert.deepEqual(introducedSecretFindings(old, old.replace('accessToken =', 'accessToken  =')), [],
  'formatting an unchanged secret assignment must not block a safe edit');
assert(introducedSecretFindings(old, old.replace('accessToken =','differentToken =')).length >= 1,
  'moving the value into a different credential field must still be rejected');

const fakeTokenB = 'ghp_' + 'abcdefghijklmnopqrstuvwxyz012346';
const newSecret = 'const accessToken = "' + fakeTokenB + '";\n';
const introduced = introducedSecretFindings(old, old + newSecret);
assert.equal(introduced.length, 1, 'duplicating/replacing token must be rejected');
assert.equal(introduced[0].line, 3);
assert.equal(introduced[0].category, 'token');
assert(!JSON.stringify(introduced).includes('abcdefghijklmnopqrstuvwxyz'));
assert.equal(introducedSecretFindings('', old).length, 1);
// Inert JWT-shaped data generated locally, never signed or used to authenticate.
const fixtureJwt = [Buffer.from(JSON.stringify({alg:'fixture',typ:'JWT'})).toString('base64url'),Buffer.from(JSON.stringify({sub:'fixture',exp:1})).toString('base64url'),'fixture-only-not-a-signature'].join('.');
const header = 'Bearer ' + fixtureJwt;
const credentialForms=[fixtureJwt,JSON.stringify({Authorization:header}),"@{Authorization = '"+header+"'}"];
for(const form of credentialForms){
  assert(!redactSensitiveText(form).includes(fixtureJwt),'JWT-shaped credential was returned without redaction');
}
assert(hasSecretValue(fixtureJwt),'raw JWT-shaped credential must be detected');
// Two-segment alg:none form: credential-shaped without any signature segment.
const fixtureJwtUnsigned = [Buffer.from(JSON.stringify({alg:'none'})).toString('base64url'),Buffer.from(JSON.stringify({sub:'fixture',exp:1})).toString('base64url')].join('.');
assert(!redactSensitiveText(`bearer ${fixtureJwtUnsigned}`).includes(fixtureJwtUnsigned),'two-segment alg:none JWT-shaped credential was returned without redaction');
assert(hasSecretValue(fixtureJwtUnsigned),'unsigned JWT-shaped credential must be detected');
// JWT findings must carry a defined category: the category array is
// index-aligned with SECRET_PATTERNS, and an insertion without extending it
// shifted the JWT rule past the array tail (undefined categories reached
// user-facing block messages before this pin existed).
assert.equal(introducedSecretFindings('', `const t = '${fixtureJwt}';\n`)[0]?.category, 'token',
  'JWT findings must carry a defined token category');
// Fixed-shape cloud access-key literals carry no secret keyword in their
// field name — the literal itself is the credential — so detection,
// category and display redaction must all agree.
const fakeCloudKey = 'AKIA' + 'ZQ'.repeat(8);
assert(hasSecretValue(`aws_access_key_id=${fakeCloudKey}`), 'cloud access-key literal must be detected without a secret-keyword field name');
const cloudIntroduced = introducedSecretFindings('let id = 1;\n', `let id = 1;\nlet cloud = '${fakeCloudKey}';\n`);
assert.equal(cloudIntroduced.length, 1, 'introduced cloud access-key literal must be blocked');
assert.equal(cloudIntroduced[0].category, 'credential', 'cloud access-key findings must carry the credential category');
assert(!redactSensitiveText(`id=${fakeCloudKey}`).includes(fakeCloudKey), 'cloud access-key literal must redact in display text');
const longPayload = Buffer.from(JSON.stringify({note:'X'.repeat(1200)})).toString('base64url');
const longJwt = [fixtureJwt.split('.')[0], longPayload, 'fixture-only-not-a-signature'].join('.');
for (const form of [longJwt, 'access_token='+longJwt, JSON.stringify({accessToken:longJwt})]) {
  const redacted = redactSensitiveText(form);
  assert(!redacted.includes(longPayload.slice(-40)) && !redacted.includes('fixture-only-not-a-signature'), 'long JWT fragment escaped redaction');
}
let deep={value:fixtureJwt};
for(let depth=0;depth<12;depth++)deep={next:deep};
assert(!JSON.stringify(redactStructured(deep)).includes(fixtureJwt),'deep structured output leaked credential');
console.log('[redaction] raw and header JWT-shaped values and deep structures protected');
import fs from 'node:fs/promises';
import { realpathSync } from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { loadConfig } from '../dist/config.js';
import { PathGuard } from '../dist/guard.js';
import { editTextFile, writeTextFile } from '../dist/fsOps.js';
import { preflightChanges } from '../dist/preflightOps.js';
import { fixtureDir } from './smoke-fixtures.mjs';

const tempRoot=await fixtureDir('codexpro-secret-baseline-');
const root=realpathSync.native(tempRoot); // Match WorkspaceManager's canonical root identity.
{ // fixtureDir owns bounded, identity-validated cleanup at process exit.
  const git=(...args)=>execFileSync('git',args,{cwd:root,encoding:'utf8'});
  git('init','-q');git('config','user.name','Fixture');git('config','user.email','fixture@example.invalid');
  await fs.writeFile(path.join(root,'session.py'),old);
  git('add','session.py');git('commit','-q','-m','synthetic test baseline');
  const config=loadConfig(['--root',root,'--allow-root',root]);
  const workspace={id:'ws_secrets',root,openedAt:new Date().toISOString()};
  const guard=new PathGuard(config);
  const accepted=await editTextFile(config,guard,workspace,'session.py','const safe = 1;','const safe = 2;');
  assert.equal(accepted.replacements,1);
  assert.equal((await preflightChanges(config,guard,workspace,{paths:['session.py']})).ok,true);
  const unsafe=old+newSecret;
  await assert.rejects(()=>writeTextFile(config,guard,workspace,'session.py',unsafe),
    (error)=>/Secret-looking content is blocked/.test(error.message)&&
      /session\.py:3/.test(error.message)&&!error.message.includes('abcdefghijklmnopqrstuvwxyz'));
  const result=await preflightChanges(config,guard,workspace,{paths:['session.py']});
  assert.equal(result.ok,true);
  assert(result.notices.some(n=>n.kind==='secret'&&n.baseline==='HEAD'));
  await fs.writeFile(path.join(root,'session.py'),unsafe);
  const flagged=await preflightChanges(config,guard,workspace,{paths:['session.py']});
  assert.equal(flagged.ok,false);
  assert(flagged.issues.some(n=>n.kind==='secret'&&n.line===3&&n.baseline==='HEAD'));
  assert(!JSON.stringify(flagged.issues).includes('abcdefghijklmnopqrstuvwxyz'));
  // Git path prefixes are relative to the repository top-level, not the opened workspace.
  const nested=path.join(root,'nested');await fs.mkdir(nested);
  await fs.writeFile(path.join(nested,'inside.py'),old);
  git('add','nested/inside.py');git('commit','-q','-m','nested synthetic fixture');
  const nestedConfig=loadConfig(['--root',nested,'--allow-root',nested]);
  const nestedWorkspace={id:'ws_nested',root:nested,openedAt:new Date().toISOString()};
  const nestedResult=await preflightChanges(nestedConfig,new PathGuard(nestedConfig),nestedWorkspace,{paths:['inside.py']});
  assert.equal(nestedResult.ok,true,'unchanged secret in nested Git checkout must be identified against its own HEAD path');
  assert(nestedResult.notices.some(n=>n.kind==='secret'&&n.baseline==='HEAD'));

}

console.log('introduced secret regression passed');
