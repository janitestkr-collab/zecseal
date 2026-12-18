import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { build } from 'esbuild';

const rootDir = path.resolve(import.meta.dirname, '..');
const distDir = path.join(rootDir, 'dist');
const ufvkHtmlSrc = path.join(rootDir, 'src', 'ufvk', 'ufvk.html');
const ufvkEntry = path.join(rootDir, 'src', 'ufvk', 'ufvk.ts');
const ufvkHtmlDist = path.join(distDir, 'ufvk.html');
const headersDist = path.join(distDir, '_headers');

function sha256Csp(content) {
  const hash = crypto.createHash('sha256').update(content, 'utf8').digest('base64');
  return `sha256-${hash}`;
}

async function main() {
  const res = await build({
    entryPoints: [ufvkEntry],
    bundle: true,
    write: false,
    format: 'iife',
    platform: 'browser',
    target: 'es2022',
    minify: true,
    sourcemap: false,
  });

  const bundledJs = res.outputFiles[0].text.trim().replace(/<\/script>/gi, '<\\/script>');
  let html = fs.readFileSync(ufvkHtmlSrc, 'utf8');

  const styleMatch = html.match(/<style>([\s\S]*?)<\/style>/);
  if (!styleMatch) {
    throw new Error('Could not locate <style> block in src/ufvk/ufvk.html');
  }
  const styleHash = sha256Csp(styleMatch[1]);
  const scriptHash = sha256Csp(bundledJs);

  const metaCsp = `default-src 'none'; script-src '${scriptHash}'; style-src '${styleHash}'; connect-src 'none'; form-action 'none'; object-src 'none'; base-uri 'none'`;
  html = html.replace(
    '<meta name="referrer" content="no-referrer" />',
    `<meta name="referrer" content="no-referrer" />\n    <meta http-equiv="Content-Security-Policy" content="${metaCsp}" />`
  );
  html = html.replace('<!-- UFVK_INLINE_BUNDLE -->', `<script>${bundledJs}</script>`);
  fs.writeFileSync(ufvkHtmlDist, html, 'utf8');

  let headers = fs.readFileSync(headersDist, 'utf8');
  headers = headers
    .replaceAll('__UFVK_SCRIPT_HASH__', scriptHash)
    .replaceAll('__UFVK_STYLE_HASH__', styleHash);
  fs.writeFileSync(headersDist, headers, 'utf8');

  // Bundle MIT LICENSE and THIRD-PARTY-NOTICES.md into dist/ static output
  fs.copyFileSync(path.join(rootDir, 'LICENSE'), path.join(distDir, 'LICENSE'));
  fs.copyFileSync(
    path.join(rootDir, 'THIRD-PARTY-NOTICES.md'),
    path.join(distDir, 'THIRD-PARTY-NOTICES.md')
  );

  console.log(`Postbuild CSP OK: ufvk.html (${html.length} B), script=${scriptHash}, style=${styleHash}`);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
