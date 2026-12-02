import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT_DIR = path.resolve(__dirname, '..');
const SRC_DIR = path.join(ROOT_DIR, 'src');

/**
 * Allowed cross-layer dependencies (strict acyclic DAG).
 * Intra-layer imports are permitted provided no file-level cycle exists.
 */
const ALLOWED_LAYER_IMPORTS = new Map([
  ['lattice', new Set(['lattice'])],
  ['audit', new Set(['lattice', 'audit'])],
  ['sinks', new Set(['lattice', 'sinks'])],
  ['webmcp', new Set(['lattice', 'webmcp'])],
  ['proxy', new Set(['lattice', 'audit', 'sinks', 'webmcp', 'proxy'])],
  ['cli', new Set(['lattice', 'audit', 'sinks', 'webmcp', 'proxy', 'cli'])],
]);

/** Allowed external packages per layer (plus node:* stdlib everywhere). */
const ALLOWED_EXTERNALS = new Map([
  ['lattice', new Set()],
  ['audit', new Set()],
  ['sinks', new Set()],
  ['webmcp', new Set()],
  ['proxy', new Set(['ws'])],
  ['cli', new Set(['ws'])],
]);

function collectTsFiles(dir) {
  if (!fs.existsSync(dir)) {
    return [];
  }
  const results = [];
  const entries = fs.readdirSync(dir, { withFileTypes: true });
  for (const entry of entries) {
    const fullPath = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      results.push(...collectTsFiles(fullPath));
    } else if (
      entry.isFile() &&
      (entry.name.endsWith('.ts') || entry.name.endsWith('.mts')) &&
      !entry.name.endsWith('.d.ts')
    ) {
      results.push(fullPath);
    }
  }
  return results.sort();
}

/**
 * Strips comments (preserving string/template literals roughly enough for top-level
 * import/export scanning) and extracts module specifiers.
 */
function extractImportSpecifiers(sourceText) {
  // Remove block comments and line comments outside quotes via single-pass scanner
  let stripped = '';
  let i = 0;
  const n = sourceText.length;
  while (i < n) {
    const ch = sourceText[i];
    const next = sourceText[i + 1];

    // String literals: ' " `
    if (ch === "'" || ch === '"' || ch === '`') {
      const quote = ch;
      stripped += ch;
      i++;
      while (i < n) {
        const c = sourceText[i];
        stripped += c;
        if (c === '\\') {
          i++;
          if (i < n) {
            stripped += sourceText[i];
            i++;
          }
          continue;
        }
        if (c === quote) {
          i++;
          break;
        }
        i++;
      }
      continue;
    }

    // Line comment
    if (ch === '/' && next === '/') {
      while (i < n && sourceText[i] !== '\n') {
        i++;
      }
      continue;
    }

    // Block comment
    if (ch === '/' && next === '*') {
      i += 2;
      while (i < n && !(sourceText[i] === '*' && sourceText[i + 1] === '/')) {
        i++;
      }
      i += 2;
      stripped += ' ';
      continue;
    }

    stripped += ch;
    i++;
  }

  const specifiers = [];
  const patterns = [
    // import ... from 'x' / export ... from 'x'
    /\b(?:import|export)\s+(?:type\s+)?[\s\S]*?\bfrom\s+(['"])([^'"]+)\1/g,
    // side-effect import 'x'
    /(?:^|[;\n])\s*import\s+(['"])([^'"]+)\1/g,
    // dynamic import('x')
    /\bimport\s*\(\s*(['"])([^'"]+)\1\s*\)/g,
    // require('x')
    /\brequire\s*\(\s*(['"])([^'"]+)\1\s*\)/g,
  ];

  for (const re of patterns) {
    let match;
    while ((match = re.exec(stripped)) !== null) {
      specifiers.push(match[2]);
    }
  }

  return [...new Set(specifiers)];
}

function getLayer(filePath) {
  const rel = path.relative(SRC_DIR, filePath).split(path.sep).join('/');
  const firstSegment = rel.split('/')[0];
  if (firstSegment === 'cli.ts' || firstSegment === 'cli.mts') {
    return 'cli';
  }
  return firstSegment ?? '';
}

function resolveInternalImport(fromFile, specifier) {
  const fromDir = path.dirname(fromFile);
  let targetBase = path.resolve(fromDir, specifier);

  // NodeNext ESM uses .js / .mjs extension pointing to .ts / .mts source
  if (targetBase.endsWith('.js')) {
    targetBase = targetBase.slice(0, -3);
  } else if (targetBase.endsWith('.mjs')) {
    targetBase = targetBase.slice(0, -4);
  }

  const candidates = [
    `${targetBase}.ts`,
    `${targetBase}.mts`,
    path.join(targetBase, 'index.ts'),
    path.join(targetBase, 'index.mts'),
    targetBase,
  ];

  for (const candidate of candidates) {
    if (fs.existsSync(candidate) && fs.statSync(candidate).isFile()) {
      return candidate;
    }
  }
  return null;
}

function main() {
  const files = collectTsFiles(SRC_DIR);
  if (files.length === 0) {
    console.log('check:deps: No TypeScript files found in src/ yet (OK).');
    process.exit(0);
  }

  const violations = [];
  const graph = new Map();

  for (const file of files) {
    const layer = getLayer(file);
    const relFile = path.relative(ROOT_DIR, file).split(path.sep).join('/');

    if (!ALLOWED_LAYER_IMPORTS.has(layer)) {
      violations.push(`Unknown layer "${layer}" for file ${relFile}`);
      continue;
    }

    const source = fs.readFileSync(file, 'utf8');
    const specifiers = extractImportSpecifiers(source);
    const edges = [];

    for (const spec of specifiers) {
      if (spec.startsWith('node:')) {
        continue;
      }

      if (spec.startsWith('.') || spec.startsWith('/')) {
        const resolved = resolveInternalImport(file, spec);
        if (!resolved) {
          violations.push(`Unresolved internal import "${spec}" in ${relFile}`);
          continue;
        }
        const relToSrc = path.relative(SRC_DIR, resolved);
        if (relToSrc.startsWith('..') || path.isAbsolute(relToSrc)) {
          violations.push(
            `Forbidden import outside src/: "${spec}" in ${relFile}`,
          );
          continue;
        }
        const targetLayer = getLayer(resolved);
        const allowedTargets = ALLOWED_LAYER_IMPORTS.get(layer);
        if (!allowedTargets || !allowedTargets.has(targetLayer)) {
          const relTarget = path
            .relative(ROOT_DIR, resolved)
            .split(path.sep)
            .join('/');
          violations.push(
            `Layer violation: ${relFile} (${layer}) cannot import ${relTarget} (${targetLayer})`,
          );
        }
        edges.push(resolved);
        continue;
      }

      // External / bare package specifier
      const pkgName = spec.startsWith('@')
        ? spec.split('/').slice(0, 2).join('/')
        : (spec.split('/')[0] ?? spec);
      const allowedPkgs = ALLOWED_EXTERNALS.get(layer);
      if (!allowedPkgs || !allowedPkgs.has(pkgName)) {
        violations.push(
          `Forbidden external dependency "${spec}" in ${relFile} (layer: ${layer})`,
        );
      }
    }

    graph.set(file, edges);
  }

  // DFS cycle detection across all files in src/
  const state = new Map(); // 0 = unvisited, 1 = visiting, 2 = visited
  const stack = [];

  function dfs(node) {
    state.set(node, 1);
    stack.push(node);

    const neighbors = graph.get(node) ?? [];
    for (const next of neighbors) {
      const nextState = state.get(next) ?? 0;
      if (nextState === 1) {
        const cycleStart = stack.indexOf(next);
        const cycle = [...stack.slice(cycleStart), next].map((p) =>
          path.relative(ROOT_DIR, p).split(path.sep).join('/'),
        );
        violations.push(`Circular dependency detected: ${cycle.join(' -> ')}`);
      } else if (nextState === 0) {
        dfs(next);
      }
    }

    stack.pop();
    state.set(node, 2);
  }

  for (const file of files) {
    if ((state.get(file) ?? 0) === 0) {
      dfs(file);
    }
  }

  if (violations.length > 0) {
    console.error('check:deps FAILED:');
    for (const v of violations) {
      console.error(`  - ${v}`);
    }
    process.exit(1);
  }

  console.log(
    `check:deps PASSED: ${files.length} file(s) verified across strict acyclic DAG.`,
  );
}

main();
