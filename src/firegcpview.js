'use strict';
// Offline parser & security auditor for firestore.rules, storage.rules, firebase.json, cloudbuild.yaml and app.yaml.

const SECRET_KEY_RE = /(api[_-]?key|secret|token|password|passwd|private[_-]?key|client[_-]?secret|auth[_-]?token|service[_-]?account[_-]?key)/i;
const PLACEHOLDER_RE = /^(\$\{?[_A-Z0-9]+\}?|changeme|example|replace|placeholder|<[^>]+>|\*+|""|''|null|undefined)$/i;
const SECRET_VAL_RE = /(AIza[0-9A-Za-z_-]{20,}|ghp_[0-9A-Za-z]{20,}|sk_(live|test)_[0-9A-Za-z]{16,}|-----BEGIN (RSA |EC |)PRIVATE KEY-----|ya29\.[0-9A-Za-z_-]{20,})/;

function detectFormat(fileName, text) {
  const lower = String(fileName || '').toLowerCase();
  if (lower.endsWith('firestore.rules')) return { id: 'firestore-rules', format: 'Firestore Security Rules' };
  if (lower.endsWith('storage.rules')) return { id: 'storage-rules', format: 'Cloud Storage Rules' };
  if (lower.endsWith('.rules')) {
    if (/service\s+firebase\.storage/i.test(text)) return { id: 'storage-rules', format: 'Cloud Storage Rules' };
    return { id: 'firestore-rules', format: 'Firestore Security Rules' };
  }
  if (lower.endsWith('firebase.json') || lower.endsWith('.json')) return { id: 'firebase-json', format: 'Firebase Project Config' };
  if (lower.includes('cloudbuild')) return { id: 'cloudbuild-yaml', format: 'GCP Cloud Build YAML' };
  if (lower === 'app.yaml' || lower === 'app.yml') return { id: 'app-yaml', format: 'App Engine YAML' };
  if (/rules_version\s*=/.test(text) || /service\s+cloud\.firestore/.test(text)) return { id: 'firestore-rules', format: 'Firestore Security Rules' };
  if (/^\s*steps\s*:/m.test(text)) return { id: 'cloudbuild-yaml', format: 'GCP Cloud Build YAML' };
  if (/^\s*runtime\s*:/m.test(text) && /^\s*handlers\s*:/m.test(text)) return { id: 'app-yaml', format: 'App Engine YAML' };
  return { id: 'firebase-json', format: 'Firebase / GCP Config' };
}

function makeCollector(fileName, fmt, totalLines) {
  const rows = [];
  const ruleItems = [];
  const stepItems = [];
  const hygieneItems = [];
  const findings = [];

  function addFinding(rule, severity, target, message, line) {
    const f = { rule, severity, target, message, line: line || 1 };
    findings.push(f);
    return f;
  }

  function addRow({ line, kind, badge, scope, name, value, raw, attrs, rowFindings = [] }) {
    const errorCount = rowFindings.filter((f) => f.severity === 'error').length;
    const warningCount = rowFindings.filter((f) => f.severity === 'warning').length;
    const risk = errorCount > 0 ? 'high' : warningCount > 0 ? 'medium' : 'low';
    const security = errorCount > 0 ? 'error' : warningCount > 0 ? 'warning' : 'ok';
    rows.push({
      index: rows.length,
      line: line || 1,
      kind,
      badge,
      scope,
      name,
      value,
      security,
      risk,
      errorCount,
      warningCount,
      raw: raw || '',
      attrs: attrs || {},
      findings: rowFindings,
    });
  }

  function addHygiene(line, check, target, status, detail) {
    hygieneItems.push({ line: line || 1, check, target, status, detail });
  }

  function finish() {
    const findingErrors = findings.filter((f) => f.severity === 'error').length;
    const findingWarnings = findings.filter((f) => f.severity === 'warning').length;
    return {
      fileName,
      meta: fmt,
      totalLines,
      rows,
      ruleItems,
      stepItems,
      hygieneItems,
      findings,
      stats: {
        rowCount: rows.length,
        ruleCount: ruleItems.length,
        stepCount: stepItems.length,
        hygieneCount: hygieneItems.length,
        findingErrors,
        findingWarnings,
      },
    };
  }

  return { addFinding, addRow, addHygiene, ruleItems, stepItems, finish };
}

function parseRulesFile(text, c) {
  const lines = text.split(/\r?\n/);
  const matchStack = [];
  let braceDepth = 0;
  let rulesVersion = null;
  let serviceName = '';

  for (let i = 0; i < lines.length; i += 1) {
    const raw = lines[i];
    const lineNo = i + 1;
    const trimmed = raw.replace(/\/\/.*$/, '').trim();
    if (!trimmed) continue;

    const verM = trimmed.match(/^rules_version\s*=\s*['"]([^'"]+)['"]/);
    if (verM) {
      rulesVersion = verM[1];
      const rf = [];
      if (rulesVersion !== '2') {
        rf.push(c.addFinding('FB001', 'warning', 'rules_version', `rules_version '${rulesVersion}' is legacy; upgrade to '2' for recursive wildcard safety.`, lineNo));
        c.addHygiene(lineNo, 'rules-version', `rules_version=${rulesVersion}`, 'warning', 'Legacy rules_version 1 detected; migrate to rules_version 2.');
      } else {
        c.addHygiene(lineNo, 'rules-version', 'rules_version=2', 'ok', 'Uses modern rules_version 2.');
      }
      c.addRow({ line: lineNo, kind: 'setting', badge: 'VERSION', scope: 'header', name: 'rules_version', value: rulesVersion, raw, attrs: { version: rulesVersion }, rowFindings: rf });
    }

    const svcM = trimmed.match(/^service\s+([a-zA-Z0-9_.]+)/);
    if (svcM) {
      serviceName = svcM[1];
      c.addRow({ line: lineNo, kind: 'setting', badge: 'SERVICE', scope: 'service', name: serviceName, value: 'security rules', raw, attrs: { service: serviceName } });
    }

    const fnM = trimmed.match(/^function\s+([a-zA-Z0-9_]+)\s*\(([^)]*)\)/);
    if (fnM) {
      c.addRow({ line: lineNo, kind: 'setting', badge: 'FUNC', scope: serviceName || 'rules', name: fnM[1], value: `(${fnM[2].trim()})`, raw, attrs: { params: fnM[2].trim() } });
    }

    const matchM = trimmed.match(/^match\s+(\S+)\s*\{?/);
    if (matchM) {
      matchStack.push({ path: matchM[1], depth: braceDepth });
      c.addRow({ line: lineNo, kind: 'rule', badge: 'MATCH', scope: serviceName || 'rules', name: matchM[1], value: matchStack.map((m) => m.path).join(''), raw, attrs: { path: matchM[1] } });
    }

    const allowM = trimmed.match(/^allow\s+([^:;]+?)\s*:\s*if\s+(.+?);?\s*$/);
    if (allowM) {
      const ops = allowM[1].trim();
      const cond = allowM[2].trim();
      const fullPath = matchStack.map((m) => m.path).join('') || '/';
      const rf = [];
      const isWildcard = /\{[^}]*=\*\*\}/.test(fullPath);
      const isWrite = /\b(write|create|update|delete)\b/i.test(ops);
      const isAlwaysTrue = /^true\b/i.test(cond) || /\|\|\s*true\b/i.test(cond);
      const hasAuth = /request\.auth/.test(cond) || /isSignedIn|isAdmin|isOwner|hasRole/i.test(cond);

      if (isAlwaysTrue) {
        const sev = isWrite || isWildcard ? 'error' : 'warning';
        rf.push(c.addFinding('FB002', sev, fullPath, `Open rule "allow ${ops}: if ${cond}" exposes ${fullPath} without authentication.`, lineNo));
        c.addHygiene(lineNo, 'open-allow-true', `${fullPath} (${ops})`, sev, `Condition "${cond}" allows unrestricted access.`);
      } else if (isWrite && isWildcard && !hasAuth) {
        rf.push(c.addFinding('FB003', 'error', fullPath, `Recursive wildcard write rule on ${fullPath} lacks request.auth check.`, lineNo));
        c.addHygiene(lineNo, 'wildcard-write', `${fullPath} (${ops})`, 'error', 'Recursive wildcard write without auth check.');
      } else if (isWrite && !hasAuth && !/^false$/i.test(cond)) {
        rf.push(c.addFinding('FB004', 'warning', fullPath, `Write rule "${ops}" on ${fullPath} does not visibly check request.auth.`, lineNo));
        c.addHygiene(lineNo, 'unauth-write-check', `${fullPath} (${ops})`, 'warning', `Verify authentication inside "${cond}".`);
      } else {
        c.addHygiene(lineNo, 'rule-predicate', `${fullPath} (${ops})`, 'ok', `Condition: ${cond}`);
      }

      const status = rf.some((x) => x.severity === 'error') ? 'error' : rf.some((x) => x.severity === 'warning') ? 'warning' : 'ok';
      c.ruleItems.push({ line: lineNo, scope: serviceName || 'rules', path: fullPath, ops, condition: cond, status, detail: rf.length ? rf[0].message : 'Protected predicate' });
      c.addRow({
        line: lineNo,
        kind: 'rule',
        badge: 'ALLOW',
        scope: fullPath,
        name: ops,
        value: `if ${cond}`,
        raw,
        attrs: { path: fullPath, operations: ops, condition: cond },
        rowFindings: rf,
      });
    }

    const opens = (trimmed.match(/\{/g) || []).length;
    const closes = (trimmed.match(/\}/g) || []).length;
    braceDepth += opens - closes;
    while (matchStack.length && braceDepth <= matchStack[matchStack.length - 1].depth) {
      matchStack.pop();
    }
  }
}

function parseFirebaseJson(text, c) {
  let obj;
  try {
    obj = JSON.parse(text);
  } catch (e) {
    throw new Error(`Invalid JSON in firebase.json: ${e.message}`);
  }
  const lines = text.split(/\r?\n/);
  const findLine = (needle) => {
    const idx = lines.findIndex((l) => l.includes(needle));
    return idx >= 0 ? idx + 1 : 1;
  };

  if (obj.firestore) {
    const ln = findLine('"firestore"');
    const rulesFile = obj.firestore.rules || '(missing)';
    const rf = [];
    if (!obj.firestore.rules) {
      rf.push(c.addFinding('FB101', 'warning', 'firestore.rules', 'firestore block does not declare a rules file path.', ln));
    }
    c.ruleItems.push({ line: ln, scope: 'firestore', path: rulesFile, ops: 'rules', condition: obj.firestore.indexes || 'default', status: rf.length ? 'warning' : 'ok', detail: `Indexes: ${obj.firestore.indexes || 'none'}` });
    c.addRow({ line: ln, kind: 'rule', badge: 'FIRESTORE', scope: 'firebase.json', name: 'firestore.rules', value: rulesFile, raw: JSON.stringify(obj.firestore, null, 2), attrs: obj.firestore, rowFindings: rf });
  }

  if (obj.storage) {
    const ln = findLine('"storage"');
    const rulesFile = obj.storage.rules || '(missing)';
    c.ruleItems.push({ line: ln, scope: 'storage', path: rulesFile, ops: 'rules', condition: 'storage', status: 'ok', detail: 'Cloud Storage security rules binding' });
    c.addRow({ line: ln, kind: 'rule', badge: 'STORAGE', scope: 'firebase.json', name: 'storage.rules', value: rulesFile, raw: JSON.stringify(obj.storage, null, 2), attrs: obj.storage });
  }

  const hostings = Array.isArray(obj.hosting) ? obj.hosting : (obj.hosting ? [obj.hosting] : []);
  hostings.forEach((h, idx) => {
    const ln = findLine('"hosting"');
    const target = h.target || h.site || `hosting[${idx}]`;
    const headers = Array.isArray(h.headers) ? h.headers : [];
    const flatHeaders = headers.flatMap((x) => (x.headers || []).map((kv) => `${kv.key}:${kv.value}`));
    const rf = [];
    const hasWildcardCors = flatHeaders.some((s) => /access-control-allow-origin:\s*\*/i.test(s));
    const hasCsp = flatHeaders.some((s) => /content-security-policy:/i.test(s));
    if (hasWildcardCors) {
      rf.push(c.addFinding('FB102', 'warning', target, 'Hosting headers set Access-Control-Allow-Origin: * (overly permissive CORS).', ln));
      c.addHygiene(ln, 'hosting-cors', target, 'warning', 'Wildcard Access-Control-Allow-Origin: * detected.');
    }
    if (!hasCsp) {
      rf.push(c.addFinding('FB103', 'warning', target, 'Hosting config does not define a Content-Security-Policy header.', ln));
      c.addHygiene(ln, 'hosting-csp', target, 'warning', 'No Content-Security-Policy header configured.');
    } else {
      c.addHygiene(ln, 'hosting-csp', target, 'ok', 'Content-Security-Policy header present.');
    }
    const status = rf.length ? 'warning' : 'ok';
    c.stepItems.push({ line: ln, group: 'hosting', name: target, target: h.public || '(no public dir)', status, detail: `${(h.rewrites || []).length} rewrites, ${headers.length} header blocks` });
    c.addRow({ line: ln, kind: 'step', badge: 'HOSTING', scope: target, name: h.public || 'hosting', value: `${(h.rewrites || []).length} rewrites`, raw: JSON.stringify(h, null, 2), attrs: { public: h.public, rewrites: (h.rewrites || []).length, headers: headers.length }, rowFindings: rf });
  });

  if (obj.functions) {
    const fns = Array.isArray(obj.functions) ? obj.functions : [obj.functions];
    fns.forEach((fn, idx) => {
      const ln = findLine('"functions"');
      const name = fn.codebase || `functions[${idx}]`;
      const runtime = fn.runtime || 'default';
      const rf = [];
      if (/nodejs1[0246]/i.test(runtime)) {
        rf.push(c.addFinding('FB104', 'warning', name, `Cloud Functions runtime "${runtime}" is deprecated; upgrade to nodejs20+.`, ln));
        c.addHygiene(ln, 'functions-runtime', name, 'warning', `Deprecated runtime ${runtime}.`);
      }
      c.stepItems.push({ line: ln, group: 'functions', name, target: fn.source || 'functions', status: rf.length ? 'warning' : 'ok', detail: `runtime=${runtime}` });
      c.addRow({ line: ln, kind: 'step', badge: 'FUNCTIONS', scope: 'firebase.json', name, value: `${fn.source || 'functions'} (${runtime})`, raw: JSON.stringify(fn, null, 2), attrs: fn, rowFindings: rf });
    });
  }

  if (obj.emulators) {
    const ln = findLine('"emulators"');
    for (const [k, v] of Object.entries(obj.emulators)) {
      if (v && typeof v === 'object' && v.host === '0.0.0.0') {
        const rf = [c.addFinding('FB105', 'warning', `emulators.${k}`, `Emulator "${k}" binds to 0.0.0.0 instead of 127.0.0.1.`, ln)];
        c.addHygiene(ln, 'emulator-bind', `emulators.${k}`, 'warning', 'Binds to 0.0.0.0 (network exposed).');
        c.addRow({ line: ln, kind: 'hygiene', badge: 'EMULATOR', scope: 'emulators', name: k, value: `${v.host}:${v.port || ''}`, raw: JSON.stringify(v), attrs: v, rowFindings: rf });
      } else {
        c.addRow({ line: ln, kind: 'setting', badge: 'EMULATOR', scope: 'emulators', name: k, value: typeof v === 'object' ? JSON.stringify(v) : String(v), raw: JSON.stringify(v), attrs: typeof v === 'object' ? v : { value: v } });
      }
    }
  }
}

function parseCloudBuildOrAppYaml(text, fmt, c) {
  const lines = text.split(/\r?\n/);
  let section = 'root';
  let stepIdx = 0;

  for (let i = 0; i < lines.length; i += 1) {
    const raw = lines[i];
    const lineNo = i + 1;
    const stripped = raw.replace(/#.*$/, '');
    const trimmed = stripped.trim();
    if (!trimmed) continue;

    const indent = raw.search(/\S/);
    if (indent === 0) {
      const topM = trimmed.match(/^([a-zA-Z0-9_-]+)\s*:\s*(.*)$/);
      if (topM) {
        section = topM[1];
        const val = topM[2].trim().replace(/^['"]|['"]$/g, '');
        if (val) {
          const rf = [];
          if (section === 'serviceAccount' && /@developer\.gserviceaccount\.com|@cloudbuild\.gserviceaccount\.com/i.test(val)) {
            rf.push(c.addFinding('GCP001', 'warning', 'serviceAccount', `Uses default GCP service account "${val}" instead of a least-privilege custom SA.`, lineNo));
            c.addHygiene(lineNo, 'default-sa', val, 'warning', 'Default GCP service account detected.');
          }
          if (section === 'runtime' && /(python3[789]|nodejs1[0246]|go11[0-8])/i.test(val)) {
            rf.push(c.addFinding('GCP002', 'warning', 'runtime', `App Engine runtime "${val}" is deprecated.`, lineNo));
            c.addHygiene(lineNo, 'deprecated-runtime', val, 'warning', 'Upgrade to a supported runtime.');
          }
          c.addRow({ line: lineNo, kind: 'setting', badge: section.toUpperCase().slice(0, 8), scope: fmt.id, name: section, value: val, raw, attrs: { key: section, value: val }, rowFindings: rf });
        }
        continue;
      }
    }

    // Cloud Build step image
    const stepM = trimmed.match(/^-?\s*name\s*:\s*['"]?([^'"]+)['"]?$/);
    if (section === 'steps' && stepM) {
      stepIdx += 1;
      const img = stepM[1].trim();
      const rf = [];
      if (/:latest$/i.test(img) || (!img.includes(':') && !img.includes('@sha256:'))) {
        rf.push(c.addFinding('GCP003', 'warning', `step[${stepIdx}]`, `Cloud Build image "${img}" is not pinned to a version tag or @sha256 digest.`, lineNo));
        c.addHygiene(lineNo, 'unpinned-image', img, 'warning', 'Pin builder image to a specific tag or @sha256 digest.');
      } else {
        c.addHygiene(lineNo, 'pinned-image', img, 'ok', 'Builder image is version-pinned.');
      }
      const status = rf.length ? 'warning' : 'ok';
      c.stepItems.push({ line: lineNo, group: 'cloudbuild', name: `step-${stepIdx}`, target: img, status, detail: rf.length ? rf[0].message : 'Pinned builder image' });
      c.addRow({ line: lineNo, kind: 'step', badge: 'STEP', scope: 'steps', name: `step-${stepIdx}`, value: img, raw, attrs: { image: img, step: stepIdx }, rowFindings: rf });
      continue;
    }

    // App Engine handler secure check
    const urlM = trimmed.match(/^-?\s*url\s*:\s*['"]?([^'"]+)['"]?$/);
    if (section === 'handlers' && urlM) {
      c.stepItems.push({ line: lineNo, group: 'handler', name: urlM[1], target: 'app.yaml', status: 'ok', detail: 'App Engine URL handler' });
      c.addRow({ line: lineNo, kind: 'step', badge: 'HANDLER', scope: 'handlers', name: urlM[1], value: 'route', raw, attrs: { url: urlM[1] } });
      continue;
    }

    const secM = trimmed.match(/^secure\s*:\s*['"]?([^'"]+)['"]?$/);
    if (section === 'handlers' && secM) {
      const val = secM[1].trim();
      const rf = [];
      if (val !== 'always') {
        rf.push(c.addFinding('GCP004', 'error', 'handlers.secure', `App Engine handler sets secure: ${val}; use "secure: always" to enforce HTTPS.`, lineNo));
        c.addHygiene(lineNo, 'https-enforcement', `secure:${val}`, 'error', 'Non-HTTPS handler allowed.');
      }
      c.addRow({ line: lineNo, kind: 'hygiene', badge: 'TLS', scope: 'handlers', name: 'secure', value: val, raw, attrs: { secure: val }, rowFindings: rf });
      continue;
    }

    // Key-value checks (substitutions, env, env_variables, options)
    const kvM = trimmed.match(/^-?\s*([A-Za-z0-9_.-]+)\s*[:=]\s*(.+)$/);
    if (kvM) {
      const key = kvM[1].trim();
      const val = kvM[2].trim().replace(/^['"]|['"]$/g, '');
      const rf = [];
      if ((SECRET_KEY_RE.test(key) && !PLACEHOLDER_RE.test(val) && !val.startsWith('$$') && !val.startsWith('${')) || SECRET_VAL_RE.test(val)) {
        rf.push(c.addFinding('GCP005', 'error', `${section}.${key}`, `Possible plaintext secret in "${key}" under ${section}; move to Secret Manager (availableSecrets / secretEnv).`, lineNo));
        c.addHygiene(lineNo, 'plaintext-secret', `${section}.${key}`, 'error', 'Plaintext secret value detected.');
      }
      if (key === 'logging' && /NONE/i.test(val)) {
        rf.push(c.addFinding('GCP006', 'warning', 'options.logging', 'Cloud Build logging is disabled (NONE), reducing audit trail visibility.', lineNo));
        c.addHygiene(lineNo, 'build-logging', 'logging:NONE', 'warning', 'Build logging disabled.');
      }
      if (rf.length || section === 'substitutions' || section === 'env_variables' || section === 'options') {
        c.addRow({
          line: lineNo,
          kind: rf.length ? 'hygiene' : 'setting',
          badge: rf.length ? 'SECRET' : section.toUpperCase().slice(0, 8),
          scope: section,
          name: key,
          value: rf.length ? '*** (redacted)' : val,
          raw: rf.length ? `${key}: *** (redacted)` : raw,
          attrs: { section, key, redacted: rf.length > 0 },
          rowFindings: rf,
        });
      }
    }
  }
}

function parseFireGcpConfig(buf, fileName = 'firestore.rules') {
  const text = Buffer.isBuffer(buf) ? buf.toString('utf8') : String(buf || '');
  const totalLines = text ? text.split(/\r?\n/).length : 0;
  const fmt = detectFormat(fileName, text);
  const c = makeCollector(fileName, fmt, totalLines);

  if (fmt.id === 'firestore-rules' || fmt.id === 'storage-rules') {
    parseRulesFile(text, c);
  } else if (fmt.id === 'firebase-json') {
    parseFirebaseJson(text, c);
  } else {
    parseCloudBuildOrAppYaml(text, fmt, c);
  }

  return c.finish();
}

function buildAuditMarkdown(entries) {
  const lines = ['# Firebase & GCP Security Audit', ''];
  let totalErrors = 0;
  let totalWarnings = 0;
  for (const e of entries) {
    totalErrors += e.parsed.stats.findingErrors;
    totalWarnings += e.parsed.stats.findingWarnings;
  }
  lines.push(`- Files audited: **${entries.length}**`);
  lines.push(`- Total errors: **${totalErrors}**`);
  lines.push(`- Total warnings: **${totalWarnings}**`, '');
  for (const e of entries) {
    const p = e.parsed;
    lines.push(`## ${e.fileName} (${p.meta.format})`, '');
    lines.push(`- Entries: ${p.stats.rowCount} | Rules: ${p.stats.ruleCount} | Steps/Targets: ${p.stats.stepCount} | Findings: ${p.findings.length}`);
    if (!p.findings.length) {
      lines.push('- Status: OK (no static findings)', '');
    } else {
      lines.push('', '| Line | Severity | Rule | Target | Message |', '| --- | --- | --- | --- | --- |');
      for (const f of p.findings) {
        lines.push(`| ${f.line} | ${f.severity.toUpperCase()} | \`${f.rule}\` | \`${f.target}\` | ${f.message.replace(/\|/g, '\\|')} |`);
      }
      lines.push('');
    }
  }
  return lines.join('\n');
}

function buildDiffMarkdown(leftName, leftParsed, rightName, rightParsed) {
  const keyOf = (r) => `${r.kind}:${r.scope}:${r.name}`;
  const leftMap = new Map(leftParsed.rows.map((r) => [keyOf(r), r]));
  const rightMap = new Map(rightParsed.rows.map((r) => [keyOf(r), r]));
  const added = [];
  const removed = [];
  const changed = [];
  for (const [k, r] of rightMap) {
    if (!leftMap.has(k)) added.push(r);
    else if (leftMap.get(k).value !== r.value) changed.push({ left: leftMap.get(k), right: r });
  }
  for (const [k, r] of leftMap) {
    if (!rightMap.has(k)) removed.push(r);
  }
  const lines = [
    `# Firebase & GCP Config Diff: ${leftName} vs ${rightName}`,
    '',
    `- Left: **${leftName}** (${leftParsed.meta.format}, ${leftParsed.stats.rowCount} entries, ${leftParsed.findings.length} findings)`,
    `- Right: **${rightName}** (${rightParsed.meta.format}, ${rightParsed.stats.rowCount} entries, ${rightParsed.findings.length} findings)`,
    `- Added: **${added.length}** | Removed: **${removed.length}** | Changed: **${changed.length}**`,
    '',
  ];
  if (added.length) {
    lines.push('## Added Entries', '');
    added.forEach((r) => lines.push(`- \`${r.scope}\` **${r.name}**: \`${r.value}\``));
    lines.push('');
  }
  if (removed.length) {
    lines.push('## Removed Entries', '');
    removed.forEach((r) => lines.push(`- \`${r.scope}\` **${r.name}**: \`${r.value}\``));
    lines.push('');
  }
  if (changed.length) {
    lines.push('## Changed Entries', '');
    changed.forEach((x) => lines.push(`- \`${x.left.scope}\` **${x.left.name}**: \`${x.left.value}\` -> \`${x.right.value}\``));
    lines.push('');
  }
  return lines.join('\n');
}

function csvCell(v) {
  const s = String(v == null ? '' : v);
  return /[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

function buildInventoryCsv(parsed) {
  const header = ['line', 'kind', 'badge', 'scope', 'name', 'value', 'security', 'errors', 'warnings'];
  const out = [header.join(',')];
  for (const r of parsed.rows) {
    out.push([r.line, r.kind, r.badge, r.scope, r.name, r.value, r.security, r.errorCount, r.warningCount].map(csvCell).join(','));
  }
  return `${out.join('\n')}\n`;
}

function buildInventoryMarkdown(parsed, fileName) {
  const lines = [
    `# Firebase & GCP Inventory: ${fileName}`,
    '',
    `- Format: **${parsed.meta.format}**`,
    `- Lines: **${parsed.totalLines}**`,
    `- Entries: **${parsed.stats.rowCount}** | Rules: **${parsed.stats.ruleCount}** | Steps: **${parsed.stats.stepCount}** | Findings: **${parsed.findings.length}**`,
    '',
    '| Line | Type | Scope | Entry | Value | Status |',
    '| --- | --- | --- | --- | --- | --- |',
  ];
  for (const r of parsed.rows) {
    lines.push(`| ${r.line} | ${r.badge} | \`${r.scope}\` | \`${r.name}\` | \`${String(r.value).replace(/\|/g, '\\|')}\` | ${r.security} |`);
  }
  return `${lines.join('\n')}\n`;
}

module.exports = {
  parseFireGcpConfig,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildInventoryCsv,
  buildInventoryMarkdown,
};
