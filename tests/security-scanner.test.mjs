// Verify the hardened detectSecurity scanner catches modern secret-leak classes
// (private keys, cloud tokens, high-entropy strings) and clean env references.
import assert from 'node:assert/strict';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';
import test from 'node:test';

const __dirname = dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);
const { loadAnalyzer } = require('../card/lib/analyzer.js');

const { Parser } = loadAnalyzer(join(__dirname, '..', 'index.html'));

function scan(content, name = 'file.py') {
  return Parser.detectSecurity([{ name, path: name, content }]);
}
function titles(issues) { return issues.map(i => i.title); }

test('detectSecurity flags PRIVATE KEY material (new)', () => {
  const issues = scan('x = """-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----"""');
  assert.ok(titles(issues).includes('Hardcoded Secret'), 'private key should be flagged');
});

test('detectSecurity flags cloud tokens: AWS AKIA (new)', () => {
  assert.ok(titles(scan('aws_key="AKIAIOSFODNN7EXAMPLE"')).includes('Hardcoded Secret'));
});

test('detectSecurity flags GitHub PAT + npm + sk- tokens (new)', () => {
  assert.ok(titles(scan('tok = "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghij"', 'a.js')).includes('Hardcoded Secret'));
  assert.ok(titles(scan('secret = "npm_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghij"', 'a.js')).includes('Hardcoded Secret'));
  assert.ok(titles(scan('k = "sk-abcdefghijklmnopqrstuvwxyzABCDEFGHIJ"', 'a.js')).includes('Hardcoded Secret'));
});

test('detectSecurity flags generic high-entropy string literal (new)', () => {
  assert.ok(titles(scan('key = "Kqf7XmZ9eR2LpNw5TbYcV3HgQ8uJdA1sM0nP"', 'a.js')).includes('Hardcoded Secret'));
});

test('detectSecurity does NOT flag safe env references', () => {
  const clean = 'pw = process.env.DB_PASSWORD; api_secret = config.SECRET;';
  assert.equal(titles(scan(clean)).includes('Hardcoded Secret'), false, 'env/config refs are not secrets');
});

test('detectSecurity still flags classic inline secret and eval', () => {
  assert.ok(titles(scan('password = "hunter2"', 'a.js')).includes('Hardcoded Secret'));
  assert.ok(titles(scan('eval(userInput)', 'a.js')).includes('Dynamic Code Execution'));
});