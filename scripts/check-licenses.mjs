import fs from 'node:fs';
import path from 'node:path';

const rootDir = path.resolve(import.meta.dirname, '..');
const ALLOWED_RUNTIME_LICENSES = new Set(['MIT']);
const FORBIDDEN_PATTERNS = [
  { name: 'rhea-adapter', regex: /@rhea-finance\/zcash-wallet-adapter|rhea-finance/i },
  { name: 'windows-abs-path', regex: /[CF]:\\(?:Users|AutonomousWork)/i },
  { name: 'private-seed-literal', regex: /000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f/i },
  { name: 'hardcoded-ufvk-literal', regex: /\buview(?:test)?1[023456789acdefghjklmnpqrstuvwxyz]{40,}\b/i },
];

function walkFiles(dir, ignoreDirs = new Set(['node_modules', '.git', '.test-dist'])) {
  const results = [];
  if (!fs.existsSync(dir)) return results;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (ignoreDirs.has(entry.name)) continue;
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      results.push(...walkFiles(full, ignoreDirs));
    } else {
      results.push(full);
    }
  }
  return results;
}

export function runLicenseAndBundleAudit() {
  const errors = [];
  const pkg = JSON.parse(fs.readFileSync(path.join(rootDir, 'package.json'), 'utf8'));
  const lock = JSON.parse(fs.readFileSync(path.join(rootDir, 'package-lock.json'), 'utf8'));

  // 1. Check pinned runtime dependencies
  if (pkg.dependencies['@noir-wallet/sdk'] !== '2.1.0') {
    errors.push(`@noir-wallet/sdk must be pinned to 2.1.0, found ${pkg.dependencies['@noir-wallet/sdk']}`);
  }
  for (const [dep, ver] of Object.entries(pkg.dependencies)) {
    if (dep.includes('rhea')) errors.push(`Forbidden runtime dependency: ${dep}`);
    if (/^[\^~*]/.test(ver)) errors.push(`Unpinned runtime dependency ${dep}: ${ver}`);
  }

  // 2. Check full runtime transitive dependency graph in lockfile
  const runtimeDeps = [];
  for (const [pkgPath, meta] of Object.entries(lock.packages)) {
    if (!pkgPath) continue;
    if (pkgPath.toLowerCase().includes('rhea')) {
      errors.push(`Forbidden package in lockfile: ${pkgPath}`);
    }
    if (!meta.dev) {
      runtimeDeps.push({ pkgPath, version: meta.version, license: meta.license });
      if (!ALLOWED_RUNTIME_LICENSES.has(meta.license)) {
        errors.push(`Non-MIT runtime dependency: ${pkgPath}@${meta.version} (${meta.license})`);
      }
    }
  }

  // 3. Verify MIT notices exist
  for (const reqFile of ['LICENSE', 'CONTRIBUTING.md', 'THIRD-PARTY-NOTICES.md', 'wrangler.jsonc', 'public/_headers']) {
    if (!fs.existsSync(path.join(rootDir, reqFile))) {
      errors.push(`Missing required repository file: ${reqFile}`);
    }
  }
  const notices = fs.readFileSync(path.join(rootDir, 'THIRD-PARTY-NOTICES.md'), 'utf8');
  for (const requiredNotice of [
    '@noir-wallet/sdk',
    '@noble/curves',
    '@noble/hashes',
    'bs58',
    'base-x',
    'zcash-test-vectors',
    'Copyright (c) 2018-2021 The Electric Coin Company',
  ]) {
    if (!notices.includes(requiredNotice)) {
      errors.push(`THIRD-PARTY-NOTICES.md missing required attribution: ${requiredNotice}`);
    }
  }
  if (/unified_full_viewing_keys/i.test(notices)) {
    errors.push('THIRD-PARTY-NOTICES.md must not reference removed unified_full_viewing_keys vector');
  }

  // 4. Check built dist/ for LICENSE, THIRD-PARTY-NOTICES.md, sourcemaps, Rhea, forbidden paths, seeds, or unresolved CSP placeholders
  const distDir = path.join(rootDir, 'dist');
  if (!fs.existsSync(distDir)) {
    errors.push('Missing built dist/ directory (run npm run build before audit:licenses)');
  } else {
    for (const bundledNotice of ['LICENSE', 'THIRD-PARTY-NOTICES.md']) {
      const distNoticePath = path.join(distDir, bundledNotice);
      if (!fs.existsSync(distNoticePath)) {
        errors.push(`Missing bundled notice file in dist/: ${bundledNotice}`);
      } else {
        const rootText = fs.readFileSync(path.join(rootDir, bundledNotice), 'utf8');
        const distText = fs.readFileSync(distNoticePath, 'utf8');
        if (rootText !== distText) {
          errors.push(`dist/${bundledNotice} is out of sync with root ${bundledNotice}`);
        }
      }
    }
    const distFiles = walkFiles(distDir);
    for (const file of distFiles) {
      if (file.endsWith('.map')) {
        errors.push(`Sourcemap found in dist: ${path.relative(rootDir, file)}`);
      }
      const content = fs.readFileSync(file, 'utf8');
      for (const pat of FORBIDDEN_PATTERNS) {
        if (pat.regex.test(content)) {
          errors.push(`Forbidden pattern (${pat.name}) in dist file: ${path.relative(rootDir, file)}`);
        }
      }
      if (file.endsWith('_headers')) {
        if (content.includes('__UFVK_')) {
          errors.push('Unresolved UFVK CSP hash placeholder in dist/_headers');
        }
        if (!content.includes('! Content-Security-Policy')) {
          errors.push('dist/_headers missing "! Content-Security-Policy" detach directive');
        }
      }
    }
  }

  // 5. Check source files (excluding docs that document why Rhea is excluded & this audit script)
  const srcFiles = walkFiles(path.join(rootDir, 'src'));
  for (const file of srcFiles) {
    const content = fs.readFileSync(file, 'utf8');
    for (const pat of FORBIDDEN_PATTERNS) {
      if (pat.regex.test(content)) {
        errors.push(`Forbidden pattern (${pat.name}) in src file: ${path.relative(rootDir, file)}`);
      }
    }
    if (/\bconsole\.log\b/.test(content)) {
      errors.push(`console.log found in src file: ${path.relative(rootDir, file)}`);
    }
  }

  // 6. Check README / docs for accidental Windows paths or seed strings
  for (const doc of ['README.md', 'CONTRIBUTING.md', 'THIRD-PARTY-NOTICES.md']) {
    const content = fs.readFileSync(path.join(rootDir, doc), 'utf8');
    if (/[CF]:\\(?:Users|AutonomousWork)/i.test(content)) {
      errors.push(`Local Windows path leaked in ${doc}`);
    }
    if (/000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f/i.test(content)) {
      errors.push(`Seed literal leaked in ${doc}`);
    }
  }

  return { ok: errors.length === 0, runtimeDeps, errors };
}

if (import.meta.url === `file://${process.argv[1].replace(/\\/g, '/')}` || process.argv[1]?.endsWith('check-licenses.mjs')) {
  const result = runLicenseAndBundleAudit();
  console.log('Runtime dependencies:', result.runtimeDeps.map((d) => `${d.pkgPath}@${d.version} (${d.license})`).join(', '));
  if (!result.ok) {
    console.error('AUDIT FAILED:\n- ' + result.errors.join('\n- '));
    process.exit(1);
  }
  console.log('LICENSE & BUNDLE AUDIT: PASS (0 errors, 0 Rhea, 100% MIT runtime)');
}
