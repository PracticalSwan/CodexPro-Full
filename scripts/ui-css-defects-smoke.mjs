// Rendered CSS defect evidence for the local dashboard. Starts a task-owned server on a
// loopback port with run-owned fixtures, drives the real rendered page through Playwright
// Chromium, and asserts the Settings "Connection and access" grid keeps its label/field
// pairs on one baseline (the reported "Codex sessions" misalignment), selects stay inside
// their grid cells at phone width, and section headers do not collide when long values
// wrap. Checked across desktop 1280px and mobile 390px in light and dark themes.
import assert from 'node:assert/strict';
import net from 'node:net';
import { spawn } from 'node:child_process';
import { pathToFileURL } from 'node:url';
import { fixtureDir } from './smoke-fixtures.mjs';

const playwrightModule = process.env.CODEXPRO_SETTINGS_PLAYWRIGHT;
const chromiumExecutable = process.env.CODEXPRO_SETTINGS_CHROMIUM || undefined;
const TOLERANCE_PX = 1.5;

// Optional local rendered-browser coverage, consistent with the HTTP and Settings suites.
if (!playwrightModule) {
  console.log('ui-css-defects smoke skipped: no local Playwright module (set CODEXPRO_SETTINGS_PLAYWRIGHT to enable)');
  process.exit(0);
}

async function getFreePort() {
  return new Promise((resolve, reject) => {
    const server = net.createServer();
    server.on('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const address = server.address();
      const port = typeof address === 'object' && address ? address.port : undefined;
      server.close(() => (port ? resolve(port) : reject(new Error('no free port'))));
    });
  });
}

async function waitForHealth(url, stderr, timeoutMs = 20000) {
  const started = Date.now();
  let lastError = '';
  while (Date.now() - started < timeoutMs) {
    try {
      const response = await fetch(url);
      if (response.ok) return;
      lastError = `${response.status}`;
    } catch (error) {
      lastError = error instanceof Error ? error.message : String(error);
    }
    await new Promise((resolve) => setTimeout(resolve, 200));
  }
  throw new Error(`dashboard server never became healthy: ${url}\n${lastError}\n${stderr}`);
}

const measurePage = () => {
  const rectOf = (el) => {
    const r = el.getBoundingClientRect();
    return { top: r.top, left: r.left, right: r.right, bottom: r.bottom, width: r.width, height: r.height };
  };
  const visible = (r) => r.width > 0 && r.height > 0;
  const out = { grids: [], headers: [] };
  for (const grid of document.querySelectorAll('.form-grid')) {
    const items = [];
    for (const label of grid.querySelectorAll(':scope > label')) {
      const box = rectOf(label);
      if (!visible(box)) continue;
      const span = label.querySelector(':scope > span');
      const control = label.querySelector(':scope > select, :scope > input:not([type="checkbox"])');
      if (!span || !control) continue;
      const spanBox = rectOf(span);
      const controlBox = rectOf(control);
      if (!visible(spanBox) || !visible(controlBox)) continue;
      items.push({
        label: (span.textContent || '').trim().slice(0, 48) || label.textContent.trim().slice(0, 48),
        box,
        spanBottom: spanBox.bottom,
        control: controlBox,
      });
    }
    if (items.length) out.grids.push({ items });
  }
  for (const head of document.querySelectorAll('.section-head, .capability-head')) {
    const box = rectOf(head);
    if (!visible(box)) continue;
    const kids = Array.from(head.children)
      .map((k) => ({ tag: k.tagName.toLowerCase() + (k.className ? '.' + k.className : ''), box: rectOf(k) }))
      .filter((k) => visible(k.box));
    if (kids.length > 1) out.headers.push(kids);
  }
  for (const row of document.querySelectorAll('#overview .status .row')) {
    const box = rectOf(row);
    if (!visible(box)) continue;
    const kids = Array.from(row.children)
      .map((k) => ({ tag: k.tagName.toLowerCase() + (k.className ? '.' + k.className : ''), box: rectOf(k) }))
      .filter((k) => visible(k.box));
    if (kids.length > 1) out.headers.push(kids);
  }
  out.docOverflow = document.documentElement.scrollWidth > window.innerWidth + 0.5;
  return out;
};

function groupRows(items) {
  const sorted = [...items].sort((a, b) => a.box.top - b.box.top);
  const rows = [];
  for (const item of sorted) {
    const row = rows.find((candidate) => Math.abs(candidate[0].box.top - item.box.top) <= TOLERANCE_PX);
    if (row) row.push(item);
    else rows.push([item]);
  }
  return rows;
}

function analyzeLayout(measured, width, theme) {
  const failures = [];
  const round = (n) => Math.round(n * 10) / 10;
  const described = (item) => `"${item.label}"`;
  measured.grids.forEach((grid, gridIndex) => {
    const gridName = `grid #${gridIndex + 1} (${grid.items.map(described).join(', ')})`;
    for (const item of grid.items) {
      const finite = [item.box, { top: item.spanBottom }, item.control].every((part) =>
        Object.values(part).every((n) => typeof n === 'number' && Number.isFinite(n)));
      if (!finite) failures.push(`[${width}px ${theme}] ${gridName} ${described(item)}: measurement is not finite; evidence instrumentation failed`);
    }
    for (const item of grid.items) {
      const overhangLeft = round(item.box.left - item.control.left);
      const overhangRight = round(item.control.right - item.box.right);
      if (overhangLeft > 0.5 || overhangRight > 0.5) {
        failures.push(`[${width}px ${theme}] ${gridName} ${described(item)}: control overflows its grid cell (left ${overhangLeft}px, right ${overhangRight}px)`);
      }
    }
    const rows = groupRows(grid.items);
    const spanToSelectGaps = grid.items.map((item) => round(item.control.top - item.spanBottom));
    const uniqueGaps = [...new Set(spanToSelectGaps)];
    if (uniqueGaps.length > 1 && Math.max(...uniqueGaps) - Math.min(...uniqueGaps) > TOLERANCE_PX) {
      const detail = grid.items.map((item) => `${described(item)} label-to-control ${round(item.control.top - item.spanBottom)}px`).join(', ');
      failures.push(`[${width}px ${theme}] ${gridName}: label-to-field spacing is inconsistent across the grid (${detail}); label/field pairs must share one structural rhythm`);
    }
    for (const row of rows) {
      if (row.length < 2) continue;
      const tops = row.map((item) => round(item.control.top));
      if (Math.max(...tops) - Math.min(...tops) > TOLERANCE_PX) {
        failures.push(`[${width}px ${theme}] ${gridName}: controls in one grid row are not on one baseline (tops ${tops.join(' vs ')}px): ${row.map(described).join(', ')}`);
      }
      const heights = row.map((item) => round(item.control.height));
      if (Math.max(...heights) - Math.min(...heights) > TOLERANCE_PX) {
        failures.push(`[${width}px ${theme}] ${gridName}: sibling control heights differ in one grid row (heights ${heights.join(' vs ')}px): ${row.map(described).join(', ')}`);
      }
      if (width >= 800) {
        const leftToRight = [...row].sort((a, b) => a.box.left - b.box.left);
        for (let i = 1; i < leftToRight.length; i += 1) {
          if (leftToRight[i].box.left < leftToRight[i - 1].box.right - TOLERANCE_PX) {
            failures.push(`[${width}px ${theme}] ${gridName}: ${described(leftToRight[i])} is stacked under ${described(leftToRight[i - 1])} instead of beside it in the two-column rhythm`);
          }
        }
      }
    }
  });
  for (const kids of measured.headers) {
    for (let i = 0; i < kids.length; i += 1) {
      for (let j = i + 1; j < kids.length; j += 1) {
        const overlapX = Math.min(kids[i].box.right, kids[j].box.right) - Math.max(kids[i].box.left, kids[j].box.left);
        const overlapY = Math.min(kids[i].box.bottom, kids[j].box.bottom) - Math.max(kids[i].box.top, kids[j].box.top);
        if (overlapX > 1 && overlapY > 1) {
          failures.push(`[${width}px ${theme}] section header parts collide: ${kids[i].tag} overlaps ${kids[j].tag} by ${round(Math.min(overlapX, overlapY))}px`);
        }
      }
    }
  }
  if (measured.docOverflow) failures.push(`[${width}px ${theme}] document scrolls horizontally; some control overflows its container`);
  return failures;
}

const root = await fixtureDir('codexpro-ui-css-');
const port = await getFreePort();
const env = {
  ...process.env,
  CODEXPRO_ROOT: root,
  CODEXPRO_ALLOWED_ROOTS: root,
  CODEXPRO_HOST: '127.0.0.1',
  CODEXPRO_PORT: String(port),
  CODEXPRO_ALLOW_NO_HTTP_TOKEN: '1',
  CODEXPRO_TOOL_CARDS: '1'
};
delete env.CODEXPRO_HTTP_TOKEN;
delete env.CODEBASE_BRIDGE_HTTP_TOKEN;
const child = spawn('node', ['dist/http.js'], { cwd: process.cwd(), env, stdio: ['ignore', 'pipe', 'pipe'], windowsHide: true });
let serverStderr = '';
child.stderr.on('data', (chunk) => { serverStderr += String(chunk); });
try {
  await waitForHealth(`http://127.0.0.1:${port}/healthz`, serverStderr);
  const { chromium } = await import(pathToFileURL(playwrightModule).href);
  const browser = await chromium.launch({ executablePath: chromiumExecutable, headless: process.env.CODEXPRO_SETTINGS_HEADED !== '1' });
  const failures = [];
  try {
    const page = await browser.newPage({ viewport: { width: 1280, height: 900 } });
    for (const width of [1280, 390]) {
      await page.setViewportSize({ width, height: width === 1280 ? 900 : 844 });
      for (const theme of ['light', 'dark']) {
        await page.goto(`http://127.0.0.1:${port}/#profile`, { waitUntil: 'load' });
        await page.selectOption('[data-theme-choice]', theme);
        const applied = await page.getAttribute('html', 'data-theme');
        assert.equal(applied, theme, `appearance select must drive data-theme (wanted ${theme}, got ${applied})`);
        await page.waitForFunction(() => {
          const control = document.querySelector('.form-grid select[name="codexSessions"]');
          return control && control.getBoundingClientRect().width > 0;
        });
        const advanced = page.locator('details[data-settings-advanced] > summary');
        if (await advanced.count() && !(await page.locator('details[data-settings-advanced]').getAttribute('open'))) {
          await advanced.click();
        }
        const measured = await page.evaluate(measurePage);
        failures.push(...analyzeLayout(measured, width, theme));
      }
    }
  } finally {
    await browser.close();
  }
  assert.equal(failures.length, 0, `rendered CSS defects:\n${failures.join('\n')}`);
  console.log(`Rendered dashboard CSS rhythm verified across 1280px/390px light+dark: label/field rows share one baseline, controls stay in their cells, headers do not collide`);
} finally {
  child.kill('SIGTERM');
}
