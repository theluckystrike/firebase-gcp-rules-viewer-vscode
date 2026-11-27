'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const {
  parseFireGcpConfig,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildInventoryCsv,
  buildInventoryMarkdown,
} = require('../src/firegcpview');
const { FireGcpViewModel } = require('../src/view');
const { editorHtml } = require('../src/html');

const sampleRules = fs.readFileSync(path.join(__dirname, '..', 'samples', 'firestore.rules'));
const sampleCb = fs.readFileSync(path.join(__dirname, '..', 'samples', 'cloudbuild.yaml'));

test('parses firestore.rules and detects open allow if true', () => {
  const parsed = parseFireGcpConfig(sampleRules, 'firestore.rules');
  assert.equal(parsed.meta.id, 'firestore-rules');
  assert.ok(parsed.stats.ruleCount >= 4);
  assert.ok(parsed.findings.some((f) => f.rule === 'FB002' && f.severity === 'error'));
});

test('parses cloudbuild.yaml and detects unpinned image, default SA, and plaintext secret', () => {
  const parsed = parseFireGcpConfig(sampleCb, 'cloudbuild.yaml');
  assert.equal(parsed.meta.id, 'cloudbuild-yaml');
  assert.ok(parsed.stats.stepCount === 2);
  assert.ok(parsed.findings.some((f) => f.rule === 'GCP001'));
  assert.ok(parsed.findings.some((f) => f.rule === 'GCP003'));
  assert.ok(parsed.findings.some((f) => f.rule === 'GCP005' && f.severity === 'error'));
});

test('parses firebase.json and detects wildcard CORS and missing CSP', () => {
  const json = JSON.stringify({
    firestore: { rules: 'firestore.rules', indexes: 'firestore.indexes.json' },
    hosting: {
      public: 'dist',
      headers: [{ source: '**', headers: [{ key: 'Access-Control-Allow-Origin', value: '*' }] }],
    },
    functions: { source: 'functions', runtime: 'nodejs16' },
  });
  const parsed = parseFireGcpConfig(json, 'firebase.json');
  assert.equal(parsed.meta.id, 'firebase-json');
  assert.ok(parsed.findings.some((f) => f.rule === 'FB102'));
  assert.ok(parsed.findings.some((f) => f.rule === 'FB103'));
  assert.ok(parsed.findings.some((f) => f.rule === 'FB104'));
});

test('view model filters and paginates entries', () => {
  const parsed = parseFireGcpConfig(sampleRules, 'firestore.rules');
  const vm = new FireGcpViewModel(parsed, 'firestore.rules', sampleRules.length);
  assert.ok(vm.totalCount() >= 6);
  const fCount = vm.setFilter({ kind: 'findings', text: '' });
  assert.ok(fCount >= 1);
  assert.ok(vm.rows(0, 10).length === fCount);
  assert.ok(vm.detail(0));
});

test('audit, diff and inventory generators produce valid Markdown and CSV', () => {
  const p1 = parseFireGcpConfig(sampleRules, 'firestore.rules');
  const p2 = parseFireGcpConfig(sampleCb, 'cloudbuild.yaml');
  const audit = buildAuditMarkdown([{ fileName: 'firestore.rules', parsed: p1 }, { fileName: 'cloudbuild.yaml', parsed: p2 }]);
  assert.match(audit, /Firebase & GCP Security Audit/);
  const diff = buildDiffMarkdown('firestore.rules', p1, 'cloudbuild.yaml', p2);
  assert.match(diff, /Firebase & GCP Config Diff/);
  const csv = buildInventoryCsv(p1);
  assert.match(csv, /^line,kind,badge,scope,name,value,security,errors,warnings/);
  const md = buildInventoryMarkdown(p1, 'firestore.rules');
  assert.match(md, /Firebase & GCP Inventory/);
});

test('editorHtml sets strict CSP with nonce', () => {
  const html = editorHtml({ cspSource: 'vscode-webview:', script: 'a.js', styleUri: 'a.css', title: 'firestore.rules', nonce: 'testnonce' });
  assert.match(html, /default-src 'none'/);
  assert.match(html, /nonce-testnonce/);
});
