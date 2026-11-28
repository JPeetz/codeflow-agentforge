import assert from 'node:assert/strict';
import { mkdtemp, mkdir, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';
import test from 'node:test';

const __dirname = dirname(fileURLToPath(import.meta.url));
const repoRoot = join(__dirname, '..');
const require = createRequire(import.meta.url);
const { locateIndexHtml } = require('../card/lib/analyzer.js');
const { sanitizeAccent } = require('../card/render/theme.js');

test('card action loads analyzer from its own package', () => {
  assert.equal(locateIndexHtml(join(repoRoot, 'card')), join(repoRoot, 'index.html'));
});

test('card action does not fall back to the repository being analyzed', async () => {
  const tempRoot = await mkdtemp(join(tmpdir(), 'codeflow-card-'));
  try {
    const actionDir = join(tempRoot, 'action', 'card');
    const consumerRepo = join(tempRoot, 'consumer');
    await mkdir(actionDir, { recursive: true });
    await mkdir(consumerRepo, { recursive: true });
    await writeFile(join(consumerRepo, 'index.html'), '<script>throw new Error("owned")</script>');

    assert.throws(
      () => locateIndexHtml(actionDir, consumerRepo),
      /Could not find CodeFlow analyzer source/
    );
  } finally {
    await rm(tempRoot, { recursive: true, force: true });
  }
});

// ── SVG injection via `accent` (flows into fill="" + the auto <style> block) ──

test('sanitizeAccent rejects markup/script injection payloads', () => {
  const attacks = [
    '#ff0000"></style><script>alert(1)</script>',
    'red" onload="alert(1)',
    'rgb(1,2,3);</style><script>x</script>',
    'url(javascript:alert(1))',
    'inherit;font-size:999px',
    '<svg onload=alert(1)>',
    '#' + 'a'.repeat(200),
  ];
  for (const a of attacks) {
    assert.equal(sanitizeAccent(a), null, `accent should be dropped: ${a}`);
  }
});

test('sanitizeAccent allows named presets and safe CSS colors', () => {
  const safe = ['#ff6b6b', '#abc', '#a77bb5', 'rgba(167,139,250,0.5)', 'hsl(264,85%,70%)', 'oklch(0.7 0.15 280)', 'purple', 'bluE'];
  for (const s of safe) {
    assert.notEqual(sanitizeAccent(s), null, `accent should be accepted: ${s}`);
  }
  assert.equal(sanitizeAccent('purple').dark, '#a78bfa');
});

// ── Path traversal via `output` / `state` (clamped to checkout) ──

test('resolveInside rejects paths that escape the checkout', () => {
  const { resolveInside } = require('../card/index.js');
  const root = '/tmp/codeflow-checkout';
  assert.throws(() => resolveInside(root, '/etc/passwd'), /escapes the checkout/);
  assert.throws(() => resolveInside(root, '../../etc/passwd'), /escapes the checkout/);
});

test('resolveInside accepts paths inside the checkout', () => {
  const { resolveInside } = require('../card/index.js');
  const root = '/tmp/codeflow-checkout';
  assert.equal(resolveInside(root, '.github/codeflow-card.svg'), join(root, '.github/codeflow-card.svg'));
  assert.equal(resolveInside(root, 'dir/card.svg'), join(root, 'dir/card.svg'));
});
