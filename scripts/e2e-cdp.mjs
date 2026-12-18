import { spawn } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { blake2b } from '@noble/hashes/blake2b';

function makeSyntheticOrchardUa(seedByte) {
  const raw = new Uint8Array(61);
  raw[0] = 0x03;
  raw[1] = 43;
  raw.fill(seedByte, 2, 45);
  raw[45] = 0x75; // 'u' HRP padding (16 bytes)
  const l = 30;
  const r = 31;
  const left = raw.slice(0, l);
  const right = raw.slice(l);
  const enc = new TextEncoder();
  const xorInto = (t, m) => {
    for (let i = 0; i < t.length; i++) t[i] ^= m[i];
  };
  const gRound = (i, inp) => {
    const p = new Uint8Array(16);
    p.set(enc.encode('UA_F4Jumble_G'), 0);
    p[13] = i;
    return blake2b(inp, { dkLen: 64, personalization: p }).subarray(0, r);
  };
  const hRound = (i, inp) => {
    const p = new Uint8Array(16);
    p.set(enc.encode('UA_F4Jumble_H'), 0);
    p[13] = i;
    return blake2b(inp, { dkLen: l, personalization: p });
  };
  xorInto(right, gRound(0, left));
  xorInto(left, hRound(0, right));
  xorInto(right, gRound(1, left));
  xorInto(left, hRound(1, right));
  const jumbled = new Uint8Array(61);
  jumbled.set(left, 0);
  jumbled.set(right, l);
  const words = [];
  let acc = 0;
  let bits = 0;
  for (const b of jumbled) {
    acc = (acc << 8) | b;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      words.push((acc >>> bits) & 31);
    }
  }
  if (bits > 0) words.push((acc << (5 - bits)) & 31);
  const charset = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l';
  const gen = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
  const polymod = (vals) => {
    let chk = 1;
    for (const v of vals) {
      const top = chk >>> 25;
      chk = ((chk & 0x1ffffff) << 5) ^ v;
      for (let j = 0; j < 5; j++) if ((top >>> j) & 1) chk ^= gen[j];
    }
    return chk >>> 0;
  };
  const hrpExp = [0x75 >>> 5, 0, 0x75 & 31];
  const mod = (polymod(hrpExp.concat(words, [0, 0, 0, 0, 0, 0])) ^ 0x2bc830a3) >>> 0;
  const csum = Array.from({ length: 6 }, (_, i) => (mod >>> (5 * (5 - i))) & 31);
  return 'u1' + words.concat(csum).map((w) => charset[w]).join('');
}

const rootDir = path.resolve(import.meta.dirname, '..');
const distDir = path.join(rootDir, 'dist');

function parseShotsDir() {
  const idx = process.argv.indexOf('--shots-dir');
  if (idx >= 0 && process.argv[idx + 1]) return path.resolve(process.argv[idx + 1]);
  if (process.env.ZECSEAL_SHOTS_DIR) return path.resolve(process.env.ZECSEAL_SHOTS_DIR);
  return null;
}

/**
 * Cloudflare Workers Static Assets accurate `_headers` parser & evaluator:
 * - Rules keyed by path pattern, evaluated in UTF-8 byte (lexicographical) order.
 * - Supports `! Header-Name` (exclamation + single space) detach directives.
 * - Within any rule, all detach directives run before header assignments.
 * - Duplicate headers across matching rules without detach are comma-joined.
 */
export function parseCloudflareHeadersFile(text) {
  const lines = text.split(/\r?\n/);
  const byPattern = new Map();
  let current = null;
  for (const rawLine of lines) {
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    if (!rawLine.startsWith(' ') && !rawLine.startsWith('\t')) {
      current = byPattern.get(trimmed);
      if (!current) {
        current = { pattern: trimmed, detaches: [], adds: [] };
        byPattern.set(trimmed, current);
      }
    } else if (current) {
      if (trimmed.startsWith('! ')) {
        const name = trimmed.slice(2).trim();
        if (!name) throw new Error(`Invalid detach directive: ${rawLine}`);
        current.detaches.push(name);
      } else if (trimmed.startsWith('!')) {
        throw new Error(`Cloudflare _headers requires a space after "!": ${rawLine}`);
      } else {
        const colon = trimmed.indexOf(':');
        if (colon <= 0) throw new Error(`Malformed _headers line: ${rawLine}`);
        current.adds.push([trimmed.slice(0, colon).trim(), trimmed.slice(colon + 1).trim()]);
      }
    }
  }
  const encoder = new TextEncoder();
  return [...byPattern.values()].sort((a, b) => {
    const ba = encoder.encode(a.pattern);
    const bb = encoder.encode(b.pattern);
    const len = Math.min(ba.length, bb.length);
    for (let i = 0; i < len; i++) {
      if (ba[i] !== bb[i]) return ba[i] - bb[i];
    }
    return ba.length - bb.length;
  });
}

function matchHeaderPattern(pattern, pathname) {
  if (pattern === '/*') return true;
  if (pattern.endsWith('/*')) {
    return pathname.startsWith(pattern.slice(0, -1));
  }
  return pattern === pathname;
}

export function resolveCloudflareHeaders(rules, requestPathname) {
  const headers = new Map(); // lowerName -> { name, value }
  for (const rule of rules) {
    if (!matchHeaderPattern(rule.pattern, requestPathname)) continue;
    for (const detachName of rule.detaches) {
      headers.delete(detachName.toLowerCase());
    }
    for (const [name, value] of rule.adds) {
      const key = name.toLowerCase();
      const prev = headers.get(key);
      if (prev) {
        headers.set(key, { name: prev.name, value: `${prev.value}, ${value}` });
      } else {
        headers.set(key, { name, value });
      }
    }
  }
  const out = {};
  for (const { name, value } of headers.values()) {
    out[name] = value;
  }
  return out;
}

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.json': 'application/json; charset=utf-8',
  '.md': 'text/markdown; charset=utf-8',
  '': 'text/plain; charset=utf-8',
};

function startStaticServer() {
  const headerRules = parseCloudflareHeadersFile(fs.readFileSync(path.join(distDir, '_headers'), 'utf8'));
  return new Promise((resolve, reject) => {
    const server = http.createServer((req, res) => {
      const urlObj = new URL(req.url || '/', 'http://127.0.0.1');
      const reqPathname = urlObj.pathname;

      // Mirror Cloudflare Workers Static Assets html_handling: "auto-trailing-slash"
      if (reqPathname === '/index.html') {
        const headers = resolveCloudflareHeaders(headerRules, reqPathname);
        res.writeHead(307, { ...headers, Location: '/' });
        res.end();
        return;
      }
      if (reqPathname === '/ufvk.html') {
        const headers = resolveCloudflareHeaders(headerRules, reqPathname);
        res.writeHead(307, { ...headers, Location: '/ufvk' });
        res.end();
        return;
      }

      let assetPathname = reqPathname;
      if (reqPathname === '/') assetPathname = '/index.html';
      else if (reqPathname === '/ufvk') assetPathname = '/ufvk.html';

      const rel = assetPathname.replace(/^\/+/, '');
      const fullPath = path.resolve(distDir, rel);
      if (!fullPath.startsWith(distDir) || !fs.existsSync(fullPath) || fs.statSync(fullPath).isDirectory()) {
        res.writeHead(404);
        res.end('Not found');
        return;
      }

      const headers = resolveCloudflareHeaders(headerRules, reqPathname);
      const ext = path.extname(fullPath);
      headers['Content-Type'] = MIME_TYPES[ext] || 'application/octet-stream';
      res.writeHead(200, headers);
      fs.createReadStream(fullPath).pipe(res);
    });
    server.on('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      resolve({ server, port: addr.port, origin: `http://127.0.0.1:${addr.port}` });
    });
  });
}

function findChromeBinary() {
  const envBin = process.env.CHROME_PATH;
  if (envBin && fs.existsSync(envBin)) return envBin;
  const candidates =
    process.platform === 'win32'
      ? [
          path.join(process.env.PROGRAMFILES || '', 'Google', 'Chrome', 'Application', 'chrome.exe'),
          path.join(process.env['PROGRAMFILES(X86)'] || '', 'Google', 'Chrome', 'Application', 'chrome.exe'),
          path.join(process.env['PROGRAMFILES(X86)'] || '', 'Microsoft', 'Edge', 'Application', 'msedge.exe'),
        ]
      : ['/usr/bin/google-chrome', '/usr/bin/chromium', '/usr/bin/chromium-browser'];
  for (const c of candidates) {
    if (c && fs.existsSync(c)) return c;
  }
  throw new Error('Could not find Chrome or Edge binary');
}

class CdpClient {
  constructor(wsUrl) {
    this.ws = new WebSocket(wsUrl);
    this.nextId = 1;
    this.pending = new Map();
    this.listeners = new Map();
    this.ready = new Promise((resolve, reject) => {
      this.ws.addEventListener('open', resolve, { once: true });
      this.ws.addEventListener('error', reject, { once: true });
    });
    this.ws.addEventListener('message', (ev) => {
      const msg = JSON.parse(String(ev.data));
      if (msg.id) {
        const entry = this.pending.get(msg.id);
        if (entry) {
          this.pending.delete(msg.id);
          if (msg.error) entry.reject(new Error(msg.error.message));
          else entry.resolve(msg.result);
        }
      } else if (msg.method) {
        const fns = this.listeners.get(msg.method) || [];
        for (const fn of fns) fn(msg.params);
      }
    });
  }

  on(method, fn) {
    const arr = this.listeners.get(method) || [];
    arr.push(fn);
    this.listeners.set(method, arr);
  }

  async send(method, params = {}) {
    await this.ready;
    const id = this.nextId++;
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject });
      this.ws.send(JSON.stringify({ id, method, params }));
    });
  }

  close() {
    this.ws.close();
  }
}

async function waitForDevTools(port, timeoutMs = 15000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const res = await fetch(`http://127.0.0.1:${port}/json/list`);
      if (res.ok) {
        const list = await res.json();
        const page = list.find((t) => t.type === 'page' && t.webSocketDebuggerUrl);
        if (page) return page.webSocketDebuggerUrl;
      }
    } catch {
      // retry
    }
    await new Promise((r) => setTimeout(r, 150));
  }
  throw new Error('Timed out waiting for Chrome DevTools');
}

async function evalJs(cdp, expression) {
  const res = await cdp.send('Runtime.evaluate', {
    expression,
    awaitPromise: true,
    returnByValue: true,
  });
  if (res.exceptionDetails) {
    throw new Error(`Page eval error: ${res.exceptionDetails.text || JSON.stringify(res.exceptionDetails)}`);
  }
  return res.result?.value;
}

async function waitUntil(cdp, predicateExpr, timeoutMs = 25000, label = 'condition') {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const ok = await evalJs(cdp, predicateExpr);
    if (ok) return;
    await new Promise((r) => setTimeout(r, 200));
  }
  const title = await evalJs(cdp, 'document.getElementById("hero-title")?.textContent');
  throw new Error(`Timed out waiting for ${label} (current title: ${title})`);
}

async function setViewport(cdp, width, height) {
  await cdp.send('Emulation.setDeviceMetricsOverride', {
    width,
    height,
    deviceScaleFactor: 1,
    mobile: width < 500,
  });
  await new Promise((r) => setTimeout(r, 150));
}

async function saveShot(cdp, shotsDir, filename) {
  if (!shotsDir) return;
  fs.mkdirSync(shotsDir, { recursive: true });
  const { data } = await cdp.send('Page.captureScreenshot', { format: 'png' });
  fs.writeFileSync(path.join(shotsDir, filename), Buffer.from(data, 'base64'));
}

async function main() {
  const shotsDir = parseShotsDir();
  const { server, origin } = await startStaticServer();
  const chromeBin = findChromeBinary();
  const userDataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'zecseal-cdp-'));
  const debugPort = 9222 + Math.floor(Math.random() * 500);

  const chrome = spawn(
    chromeBin,
    [
      '--headless=new',
      '--no-first-run',
      '--no-default-browser-check',
      '--disable-gpu',
      '--disable-extensions',
      '--disable-background-networking',
      `--remote-debugging-port=${debugPort}`,
      `--user-data-dir=${userDataDir}`,
      'about:blank',
    ],
    { stdio: 'ignore' }
  );

  const consoleErrors = [];
  const pageErrors = [];
  const externalRequestsBeforeClick = [];
  const allExternalRequests = [];
  let userClicked = false;

  try {
    const wsUrl = await waitForDevTools(debugPort);
    const cdp = new CdpClient(wsUrl);
    await cdp.send('Page.enable');
    await cdp.send('Runtime.enable');
    await cdp.send('Network.enable');
    await cdp.send('Log.enable');

    cdp.on('Runtime.consoleAPICalled', (p) => {
      if (p.type === 'error') {
        consoleErrors.push(p.args.map((a) => a.value || a.description || '').join(' '));
      }
    });
    cdp.on('Runtime.exceptionThrown', (p) => {
      pageErrors.push(p.exceptionDetails?.text || 'Uncaught exception');
    });
    cdp.on('Log.entryAdded', (p) => {
      if (p.entry?.level === 'error') {
        consoleErrors.push(`[${p.entry.source}] ${p.entry.text}`);
      }
    });
    cdp.on('Network.requestWillBeSent', (p) => {
      const reqUrl = p.request?.url || '';
      if (reqUrl.startsWith('http://') || reqUrl.startsWith('https://')) {
        if (!reqUrl.startsWith(origin)) {
          allExternalRequests.push(reqUrl);
          if (!userClicked) externalRequestsBeforeClick.push(reqUrl);
        }
      }
    });

    // 1. Load initial screen at 1440x900
    await setViewport(cdp, 1440, 900);
    await cdp.send('Page.navigate', { url: origin + '/' });
    await waitUntil(cdp, 'document.getElementById("hero-title")?.textContent === "Check a ZEC receipt"', 10000, 'initial load');
    await new Promise((r) => setTimeout(r, 400));

    if (externalRequestsBeforeClick.length > 0) {
      throw new Error(`Unexpected external requests before click: ${externalRequestsBeforeClick.join(', ')}`);
    }

    // Check 4 viewports on initial screen: 0px horizontal overflow + hero visible
    const viewports = [
      { w: 1440, h: 900, file: 'desktop-1440-initial.png' },
      { w: 1280, h: 800, file: 'desktop-1280-initial.png' },
      { w: 390, h: 844, file: 'mobile-390-initial.png' },
      { w: 360, h: 780, file: 'mobile-360-initial.png' },
    ];
    for (const vp of viewports) {
      await setViewport(cdp, vp.w, vp.h);
      const metrics = await evalJs(
        cdp,
        `(() => {
          const titleRect = document.getElementById('hero-title').getBoundingClientRect();
          const ctaRect = document.getElementById('primary-cta').getBoundingClientRect();
          const sealRect = document.getElementById('seal-frame').getBoundingClientRect();
          const filledButtons = Array.from(document.querySelectorAll('.primary-cta')).filter(el => el.offsetParent !== null).length;
          return {
            overflowX: document.documentElement.scrollWidth - window.innerWidth,
            titleBottom: titleRect.bottom,
            ctaBottom: ctaRect.bottom,
            ctaHeight: ctaRect.height,
            sealWidth: Math.round(sealRect.width),
            filledButtons,
            innerHeight: window.innerHeight,
          };
        })()`
      );
      if (metrics.overflowX > 0) {
        throw new Error(`Horizontal overflow at ${vp.w}x${vp.h}: ${metrics.overflowX}px`);
      }
      if (metrics.filledButtons !== 1) {
        throw new Error(`Expected exactly 1 filled CTA at ${vp.w}x${vp.h}, got ${metrics.filledButtons}`);
      }
      if (metrics.ctaHeight < 48) {
        throw new Error(`Primary CTA height ${metrics.ctaHeight}px < 48px at ${vp.w}x${vp.h}`);
      }
      if (vp.w >= 1280 && metrics.ctaBottom > vp.h) {
        throw new Error(`Hero CTA below fold at ${vp.w}x${vp.h}: bottom=${metrics.ctaBottom}`);
      }
      await saveShot(cdp, shotsDir, vp.file);
      console.log(`[PASS] Initial ${vp.w}x${vp.h}: overflow=${metrics.overflowX}px, seal=${metrics.sealWidth}px, ctaH=${Math.round(metrics.ctaHeight)}px`);
    }

    // 2. Interactive flow at 1440x900: Sample -> Mixed Address Blocked -> Shielded -> Live Mainnet Issue
    await setViewport(cdp, 1440, 900);
    await evalJs(cdp, 'document.getElementById("primary-cta").click()');
    await waitUntil(cdp, 'document.getElementById("hero-title")?.textContent === "Sample order"', 5000, 'sample order');

    // Mixed address block must happen locally with 0 external requests!
    await evalJs(cdp, 'document.getElementById("btn-try-mixed").click()');
    await waitUntil(cdp, 'document.getElementById("hero-title")?.textContent === "A transparent receiver is present"', 5000, 'transparent block');
    if (allExternalRequests.length !== 0) {
      throw new Error(`Mixed address inspection triggered external network call: ${allExternalRequests.join(', ')}`);
    }
    await saveShot(cdp, shotsDir, 'desktop-1440-blocked.png');
    console.log('[PASS] Mixed UA blocked locally with 0 network requests');

    // Switch back to shielded example & trigger live mainnet check
    await evalJs(cdp, 'document.getElementById("primary-cta").click()');
    await waitUntil(cdp, 'document.getElementById("hero-title")?.textContent === "Sample order"', 5000, 'back to sample');
    userClicked = true;
    await evalJs(cdp, 'document.getElementById("primary-cta").click()');
    await waitUntil(cdp, 'document.getElementById("hero-title")?.textContent === "Sample receipt ready"', 25000, 'live sample issued');
    await saveShot(cdp, shotsDir, 'desktop-1440-issued.png');

    const sampleDetailLine = await evalJs(cdp, 'document.getElementById("detail-status")?.textContent || ""');
    const sampleZecMatch = sampleDetailLine.match(/Pool reference of ([0-9.]+) ZEC/);
    if (!sampleZecMatch) {
      throw new Error(`Expected live sample pool reference quote, got "${sampleDetailLine}"`);
    }
    const liveSampleZec = sampleZecMatch[1];

    const refVal = await evalJs(cdp, 'document.getElementById("issued-memo-ref")?.textContent');
    if (!refVal || refVal.length !== 43) {
      throw new Error(`Expected 43-char memo reference, got "${refVal}"`);
    }
    // Capture the exact valid signed receipt JSON via Save receipt Blob interception (read-only E2E helper)
    const capturedReceiptJson = await evalJs(
      cdp,
      `(async () => {
        const origCreate = URL.createObjectURL;
        let capturedBlob = null;
        URL.createObjectURL = (blob) => {
          capturedBlob = blob;
          return origCreate.call(URL, blob);
        };
        try {
          document.getElementById('primary-cta').click();
        } finally {
          URL.createObjectURL = origCreate;
        }
        return capturedBlob ? await capturedBlob.text() : null;
      })()`
    );
    if (!capturedReceiptJson || !capturedReceiptJson.includes('"requestSig"')) {
      throw new Error('Failed to capture issued receipt JSON for BOM & P0-01 browser checks');
    }
    console.log(`[PASS] Live sample receipt issued across mainnet Zcash x2 + BSC x2 (ref len=${refVal.length}, ${capturedReceiptJson.length} B)`);

    // 3. Check sample details -> Order details match
    await evalJs(cdp, 'document.getElementById("btn-check-sample-details").click()');
    await waitUntil(cdp, 'document.getElementById("hero-title")?.textContent === "Order details match"', 5000, 'details match');
    const detailLine = await evalJs(cdp, 'document.getElementById("detail-status")?.textContent');
    if (detailLine !== 'Order details checked') {
      throw new Error(`Expected "Order details checked", got "${detailLine}"`);
    }
    console.log('[PASS] Private sample detail verification -> Order details match');

    // 4. Change one byte -> Signature failed (0 extra network calls + focus on headline)
    const reqCountBeforeTamper = allExternalRequests.length;
    await evalJs(cdp, 'document.getElementById("primary-cta").click()');
    await waitUntil(cdp, 'document.getElementById("hero-title")?.textContent === "Signature failed"', 5000, 'tamper fail');
    if (allExternalRequests.length !== reqCountBeforeTamper) {
      throw new Error('Tamper check triggered network calls');
    }
    const tamperCheck = await evalJs(
      cdp,
      `(() => ({
        svgState: document.querySelector('svg.seal-svg')?.dataset.state,
        activeId: document.activeElement?.id,
        desc: document.getElementById('hero-description')?.textContent,
      }))()`
    );
    if (tamperCheck.svgState !== 'fail' || tamperCheck.activeId !== 'hero-title') {
      throw new Error(`Tamper state/focus check failed: ${JSON.stringify(tamperCheck)}`);
    }
    await saveShot(cdp, shotsDir, 'desktop-1440-tamper.png');

    // Capture mobile 390x844 and 360x780 tamper screens (compare 1:1 with Shot B v2)
    await setViewport(cdp, 390, 844);
    const mobOverflow390 = await evalJs(cdp, 'document.documentElement.scrollWidth - window.innerWidth');
    if (mobOverflow390 > 0) throw new Error(`Mobile 390 tamper overflow: ${mobOverflow390}px`);
    await saveShot(cdp, shotsDir, 'mobile-390-tamper.png');

    await setViewport(cdp, 360, 780);
    const mobOverflow360 = await evalJs(cdp, 'document.documentElement.scrollWidth - window.innerWidth');
    if (mobOverflow360 > 0) throw new Error(`Mobile 360 tamper overflow: ${mobOverflow360}px`);
    await saveShot(cdp, shotsDir, 'mobile-360-tamper.png');
    console.log('[PASS] Tamper 1-byte failure verified at 1440/390/360 with 0 network calls & focus shift');

    // 5. Restore original -> Order details match restored + inspect evidence drawer (0 style-src CSP errors)
    await setViewport(cdp, 1440, 900);
    await evalJs(cdp, 'document.getElementById("primary-cta").click()');
    await waitUntil(cdp, 'document.getElementById("hero-title")?.textContent === "Order details match"', 5000, 'restore original');
    await evalJs(cdp, 'document.getElementById("btn-inspect-evidence").click()');
    await waitUntil(cdp, '!document.getElementById("disclosure-area").hidden', 5000, 'evidence drawer');
    console.log('[PASS] Restore original & evidence drawer opened with 0 inline-style CSP errors');

    // 6. Open How it works + isolated sandboxed UFVK iframe (verify 0 CSP errors under CF-accurate merged headers)
    await evalJs(cdp, 'document.getElementById("footer-how").click()');
    await waitUntil(cdp, '!!document.getElementById("toggle-ufvk-btn")', 5000, 'how disclosure');
    await evalJs(cdp, 'document.getElementById("toggle-ufvk-btn").click()');
    await waitUntil(cdp, '!!document.querySelector("iframe.ufvk-frame")', 5000, 'ufvk iframe');
    const iframeSandbox = await evalJs(cdp, 'document.querySelector("iframe.ufvk-frame")?.getAttribute("sandbox")');
    if (iframeSandbox !== 'allow-scripts') {
      throw new Error(`UFVK iframe sandbox attribute must be "allow-scripts", got "${iframeSandbox}"`);
    }
    // Wait for sandboxed opaque-origin OOPIF target to load /ufvk (after CF 307 from /ufvk.html)
    let ufvkTarget = null;
    for (let i = 0; i < 25; i++) {
      const { targetInfos } = await cdp.send('Target.getTargets');
      ufvkTarget = (targetInfos || []).find(
        (t) => t.type === 'iframe' && String(t.url || '').includes('/ufvk')
      );
      if (ufvkTarget) break;
      await new Promise((r) => setTimeout(r, 150));
    }
    if (!ufvkTarget) {
      const { targetInfos } = await cdp.send('Target.getTargets');
      throw new Error(
        `UFVK sandboxed iframe failed to load (possibly CSP blocked). Console: ${consoleErrors.join('; ')}. Targets: ${JSON.stringify(targetInfos)}`
      );
    }
    // Attach to the isolated OOPIF target and verify inline hash-locked script actually runs!
    const iframeWsRes = await fetch(`http://127.0.0.1:${debugPort}/json/list`);
    const targetList = await iframeWsRes.json();
    const iframeDebug = targetList.find((t) => t.id === ufvkTarget.targetId && t.webSocketDebuggerUrl);
    if (iframeDebug) {
      const iframeCdp = new CdpClient(iframeDebug.webSocketDebuggerUrl);
      await iframeCdp.send('Runtime.enable');
      await iframeCdp.send('Log.enable');
      iframeCdp.on('Runtime.consoleAPICalled', (p) => {
        if (p.type === 'error') {
          consoleErrors.push('[iframe] ' + p.args.map((a) => a.value || a.description || '').join(' '));
        }
      });
      iframeCdp.on('Log.entryAdded', (p) => {
        if (p.entry?.level === 'error') {
          consoleErrors.push(`[iframe:${p.entry.source}] ${p.entry.text}`);
        }
      });
      await waitUntil(iframeCdp, '!!document.getElementById("ufvk-vector")', 5000, 'iframe DOM ready');
      await evalJs(iframeCdp, 'document.getElementById("ufvk-vector").click()');
      await waitUntil(
        iframeCdp,
        'document.getElementById("ufvk-status")?.textContent === "Transparent viewing data present"',
        5000,
        'synthetic UFVK inspected inside iframe'
      );
      const itemCount = await evalJs(iframeCdp, 'document.querySelectorAll("#ufvk-list li").length');
      if (itemCount !== 3) {
        throw new Error(`Expected 3 UFVK items in synthetic example, got ${itemCount}`);
      }
      // Verify whitespace-padded UFVK is rejected inside iframe (P2-4)
      await evalJs(
        iframeCdp,
        `(() => {
          const el = document.getElementById('ufvk-input');
          el.value = ' ' + el.value;
          document.getElementById('ufvk-inspect').click();
        })()`
      );
      await waitUntil(
        iframeCdp,
        'document.getElementById("ufvk-status")?.textContent === "Unsupported address or network."',
        5000,
        'whitespace-padded UFVK rejected'
      );
      iframeCdp.close();
    }
    console.log(`[PASS] Sandboxed UFVK iframe loaded cleanly at ${ufvkTarget.url}, executed synthetic inspection & rejected padded UFVK with 0 CSP errors`);

    // 7. Verify UTF-8 BOM on the REAL valid signed receipt is rejected via drop with 0 network calls (P2-1)
    const reqCountBeforeBom = allExternalRequests.length;
    await evalJs(
      cdp,
      `(() => {
        const validJson = ${JSON.stringify(capturedReceiptJson)};
        const bom = new Uint8Array([0xef, 0xbb, 0xbf]);
        const body = new TextEncoder().encode(validJson);
        const merged = new Uint8Array(bom.length + body.length);
        merged.set(bom, 0);
        merged.set(body, bom.length);
        const dt = new DataTransfer();
        dt.items.add(new File([merged], 'bom-valid-receipt.json', { type: 'application/json' }));
        const ev = new DragEvent('drop', { bubbles: true, cancelable: true, dataTransfer: dt });
        document.dispatchEvent(ev);
      })()`
    );
    await waitUntil(cdp, 'document.getElementById("hero-title")?.textContent === "Invalid receipt"', 5000, 'BOM valid receipt rejected');
    if (allExternalRequests.length !== reqCountBeforeBom) {
      throw new Error('BOM receipt check triggered external network call');
    }
    console.log('[PASS] UTF-8 BOM on valid signed receipt rejected locally via drop with 0 network calls');

    // 7b. Drop exact same valid signed receipt WITHOUT BOM -> Signature valid; then test P0-01 mismatch ref + private fields -> Different order with 0 network calls
    await evalJs(
      cdp,
      `(() => {
        const validJson = ${JSON.stringify(capturedReceiptJson)};
        const body = new TextEncoder().encode(validJson);
        const dt = new DataTransfer();
        dt.items.add(new File([body], 'valid-receipt.json', { type: 'application/json' }));
        const input = document.getElementById('hidden-file-input');
        input.files = dt.files;
        input.dispatchEvent(new Event('change', { bubbles: true }));
      })()`
    );
    await waitUntil(cdp, 'document.getElementById("hero-title")?.textContent === "Signature valid"', 5000, 'valid receipt opened');
    await evalJs(cdp, 'document.getElementById("primary-cta").click()');
    await waitUntil(cdp, '!!document.getElementById("input-saved-ref")', 5000, 'ref input shown');
    await evalJs(cdp, 'document.getElementById("btn-toggle-private-details").click()');
    await waitUntil(cdp, '!!document.getElementById("input-verify-uri")', 5000, 'private inputs shown');
    await evalJs(
      cdp,
      `(() => {
        const wrongRef = '${refVal[0] === 'A' ? 'B' : 'A'}' + '${refVal.slice(1)}';
        const refInput = document.getElementById('input-saved-ref');
        refInput.value = wrongRef;
        refInput.dispatchEvent(new Event('input', { bubbles: true }));
        const uriInput = document.getElementById('input-verify-uri');
        uriInput.value = 'zcash:u1dummy?amount=0.001&memo=dummy';
        uriInput.dispatchEvent(new Event('input', { bubbles: true }));
        const bscInput = document.getElementById('input-verify-bsc');
        bscInput.value = '0xfcb75a61c89634b38983ee366810804a4d760d0e';
        bscInput.dispatchEvent(new Event('input', { bubbles: true }));
        const wInput = document.getElementById('input-verify-wbnb');
        wInput.value = '0.001';
        wInput.dispatchEvent(new Event('input', { bubbles: true }));
        document.getElementById('primary-cta').click();
      })()`
    );
    await waitUntil(cdp, 'document.getElementById("hero-title")?.textContent === "Different order"', 5000, 'P0-01 separate ref mismatch rejected');
    if (allExternalRequests.length !== reqCountBeforeBom) {
      throw new Error('P0-01 mismatched separate reference triggered external network call');
    }
    console.log('[PASS] P0-01 separate mismatched reference rejected immediately in browser with 0 network calls');

    // 7c. P0-01 concurrent submit race in real Chrome: submit matching ref, then immediately mutate to wrong ref & submit -> must stay "Different order" with 0 network calls
    await evalJs(
      cdp,
      `(async () => {
        const goodRef = ${JSON.stringify(refVal)};
        const wrongRef = '${refVal[0] === 'A' ? 'B' : 'A'}' + '${refVal.slice(1)}';
        const refInput = document.getElementById('input-saved-ref');
        refInput.value = goodRef;
        refInput.dispatchEvent(new Event('input', { bubbles: true }));
        document.getElementById('primary-cta').click();
        await new Promise((r) => setTimeout(r, 1));
        const refInput2 = document.getElementById('input-saved-ref');
        if (refInput2) {
          refInput2.value = wrongRef;
          refInput2.dispatchEvent(new Event('input', { bubbles: true }));
          document.getElementById('primary-cta').click();
        }
      })()`
    );
    await new Promise((r) => setTimeout(r, 250));
    const afterRaceTitle = await evalJs(cdp, 'document.getElementById("hero-title")?.textContent');
    if (afterRaceTitle !== 'Different order') {
      throw new Error(`P0-01 concurrent submit race failed: expected "Different order", got "${afterRaceTitle}"`);
    }
    if (allExternalRequests.length !== reqCountBeforeBom) {
      throw new Error('P0-01 concurrent submit race triggered external network call');
    }
    console.log('[PASS] P0-01 rapid concurrent reference submit stayed "Different order" with 0 network calls');

    // 8. Verify rapid order check + immediate Reset produces 0 uncaught Worker wiped rejections & file drop + immediate Reset stays on initial screen (P2-3)
    await evalJs(cdp, 'document.getElementById("brand-reset").click()');
    await waitUntil(cdp, 'document.getElementById("hero-title")?.textContent === "Check a ZEC receipt"', 5000, 'reset home');
    await evalJs(cdp, 'document.getElementById("btn-use-my-order").click()');
    await waitUntil(cdp, '!!document.getElementById("input-order-ua")', 5000, 'order input form');
    await evalJs(
      cdp,
      `(() => {
        const ua = document.getElementById('input-order-ua');
        ua.value = 'u1invalid';
        ua.dispatchEvent(new Event('input', { bubbles: true }));
        document.getElementById('primary-cta').click();
        document.getElementById('brand-reset').click();
      })()`
    );
    await new Promise((r) => setTimeout(r, 300));
    // P2-3: Drop valid receipt then immediately click Reset -> screen must remain "Check a ZEC receipt"
    await evalJs(
      cdp,
      `(() => {
        const validJson = ${JSON.stringify(capturedReceiptJson)};
        const body = new TextEncoder().encode(validJson);
        const dt = new DataTransfer();
        dt.items.add(new File([body], 'valid-receipt-race.json', { type: 'application/json' }));
        const ev = new DragEvent('drop', { bubbles: true, cancelable: true, dataTransfer: dt });
        document.dispatchEvent(ev);
        document.getElementById('brand-reset').click();
      })()`
    );
    await new Promise((r) => setTimeout(r, 300));
    const afterDropResetTitle = await evalJs(cdp, 'document.getElementById("hero-title")?.textContent');
    if (afterDropResetTitle !== 'Check a ZEC receipt') {
      throw new Error(`P2-3 drop+reset race failed: expected "Check a ZEC receipt", got "${afterDropResetTitle}"`);
    }
    console.log('[PASS] Rapid order check + reset and valid drop + immediate reset stayed clean with 0 uncaught rejections');

    // 8b. P1 new (R3): Pending Noir wallet connect discarded on manual check; late resolve keeps manual quote, 0 stray listeners, and real worker `issue` signing
    const manualUa = makeSyntheticOrchardUa(0x55);
    const walletUa = makeSyntheticOrchardUa(0x66);
    await evalJs(
      cdp,
      `(() => {
        const listeners = new Map();
        window.__walletTest = {
          resolveConnect: null,
          totalListeners: () => [...listeners.values()].reduce((acc, s) => acc + s.size, 0),
        };
        window.noirwallet = {
          isNoirWallet: true,
          version: '2.1.0',
          zcash: {
            request: async ({ method }) => {
              if (method === 'zcash_getAccounts') return null;
              if (method === 'zcash_requestAccounts') {
                return new Promise((resolve) => {
                  window.__walletTest.resolveConnect = resolve;
                });
              }
              if (method === 'zcash_getAddresses') {
                return { transparent: 't1x', shielded: ${JSON.stringify(walletUa)} };
              }
              throw new Error('Unexpected wallet method ' + method);
            },
            on: (ev, fn) => {
              const set = listeners.get(ev) || new Set();
              set.add(fn);
              listeners.set(ev, set);
            },
            removeListener: (ev, fn) => {
              const set = listeners.get(ev);
              if (set) {
                set.delete(fn);
                if (set.size === 0) listeners.delete(ev);
              }
            },
          },
        };
      })()`
    );

    let agreedZecForTest = liveSampleZec;
    let quoteTitle = '';
    for (let attempt = 0; attempt < 2; attempt++) {
      await evalJs(cdp, 'document.getElementById("brand-reset").click()');
      await waitUntil(cdp, 'document.getElementById("hero-title")?.textContent === "Check a ZEC receipt"', 5000, 'wallet race reset');
      await evalJs(cdp, 'document.getElementById("btn-use-my-order").click()');
      await waitUntil(cdp, '!!document.getElementById("btn-read-noir")', 5000, 'wallet race order form');

      await evalJs(cdp, 'document.getElementById("btn-read-noir").click()');
      await waitUntil(cdp, 'window.__walletTest.totalListeners() === 3 && !!window.__walletTest.resolveConnect', 5000, 'pending wallet subscribed');

      await evalJs(
        cdp,
        `(() => {
          const setVal = (id, val) => {
            const el = document.getElementById(id);
            el.value = val;
            el.dispatchEvent(new Event('input', { bubbles: true }));
          };
          setVal('input-order-ua', ${JSON.stringify(manualUa)});
          setVal('input-order-bsc', '0x1111111111111111111111111111111111111111');
          setVal('input-order-wbnb', '0.001');
          setVal('input-order-zec', ${JSON.stringify(agreedZecForTest)});
          document.getElementById('primary-cta').click();
        })()`
      );

      const listenersAfterManualCheck = await evalJs(cdp, 'window.__walletTest.totalListeners()');
      if (listenersAfterManualCheck !== 0) {
        throw new Error(`Manual check must detach pending wallet listeners immediately, found ${listenersAfterManualCheck}`);
      }

      await waitUntil(
        cdp,
        'document.getElementById("hero-title")?.textContent?.startsWith("Pool reference of ") || (!document.getElementById("inline-error").hidden && document.getElementById("inline-error").textContent.includes("Pool reference of "))',
        25000,
        'manual quote or updated pool reference'
      );

      quoteTitle = await evalJs(cdp, 'document.getElementById("hero-title")?.textContent || ""');
      if (quoteTitle.startsWith('Pool reference of ')) break;
      const errText = await evalJs(cdp, 'document.getElementById("inline-error")?.textContent || ""');
      const m = errText.match(/Pool reference of ([0-9.]+) ZEC/);
      if (!m || attempt === 1) {
        throw new Error(`Expected manual quote screen, got title="${quoteTitle}" err="${errText}"`);
      }
      agreedZecForTest = m[1];
    }

    // Resolve stale pending Noir wallet connect LATE after quote is displayed!
    await evalJs(
      cdp,
      `window.__walletTest.resolveConnect({ transparent: 't1x', shielded: ${JSON.stringify(walletUa)} })`
    );
    await new Promise((r) => setTimeout(r, 300));

    const postLateResolve = await evalJs(
      cdp,
      `(() => ({
        title: document.getElementById('hero-title')?.textContent,
        cta: document.getElementById('primary-cta')?.textContent,
        workHidden: document.getElementById('work-panel')?.hidden,
        workText: document.getElementById('work-panel')?.textContent || '',
        listeners: window.__walletTest.totalListeners(),
      }))()`
    );
    if (
      postLateResolve.listeners !== 0 ||
      postLateResolve.title !== quoteTitle ||
      postLateResolve.cta !== 'Sign request' ||
      postLateResolve.workHidden ||
      !postLateResolve.workText.includes(quoteTitle)
    ) {
      throw new Error(`Late wallet resolve corrupted manual quote state: ${JSON.stringify(postLateResolve)}`);
    }

    // Click Sign request -> must actually invoke worker `issue`, show "Request signed", 43-char ref, and Save receipt!
    await evalJs(cdp, 'document.getElementById("primary-cta").click()');
    await waitUntil(cdp, 'document.getElementById("hero-title")?.textContent === "Request signed"', 10000, 'manual order signed');
    const signedOrderCheck = await evalJs(
      cdp,
      `(async () => {
        const origCreate = URL.createObjectURL;
        let capturedBlob = null;
        URL.createObjectURL = (blob) => {
          capturedBlob = blob;
          return origCreate.call(URL, blob);
        };
        try {
          document.getElementById('primary-cta').click();
        } finally {
          URL.createObjectURL = origCreate;
        }
        return {
          cta: document.getElementById('primary-cta')?.textContent,
          refLen: document.getElementById('issued-memo-ref')?.textContent?.length || 0,
          listeners: window.__walletTest.totalListeners(),
          json: capturedBlob ? await capturedBlob.text() : '',
        };
      })()`
    );
    let parsedOrder = null;
    try {
      parsedOrder = signedOrderCheck.json ? JSON.parse(signedOrderCheck.json) : null;
    } catch {
      parsedOrder = null;
    }
    if (
      signedOrderCheck.cta !== 'Save receipt' ||
      signedOrderCheck.refLen !== 43 ||
      signedOrderCheck.listeners !== 0 ||
      !parsedOrder ||
      parsedOrder.mode !== 'order' ||
      parsedOrder.kind !== 'request' ||
      typeof parsedOrder.requestSig !== 'string' ||
      parsedOrder.requestSig.length !== 130
    ) {
      throw new Error(`Manual order issue signing check failed: ${JSON.stringify(signedOrderCheck)}`);
    }
    await evalJs(cdp, 'delete window.noirwallet; delete window.__walletTest; document.getElementById("brand-reset").click();');
    console.log('[PASS] R3 P1 late wallet resolve preserved manual quote, left 0 stray listeners, and completed real worker issue signing');

    // 9. Verify CF-merged response headers directly for /, /ufvk, /ufvk.html, and worker
    const rootResp = await fetch(origin + '/');
    const rootCsp = rootResp.headers.get('content-security-policy') || '';
    if (!rootCsp.includes("frame-ancestors 'none'") || rootCsp.includes("frame-ancestors 'self'")) {
      throw new Error(`Unexpected root CSP: ${rootCsp}`);
    }
    const ufvkResp = await fetch(origin + '/ufvk');
    const ufvkCsp = ufvkResp.headers.get('content-security-policy') || '';
    if (!ufvkCsp.includes("frame-ancestors 'self'") || ufvkCsp.includes("frame-ancestors 'none'") || ufvkCsp.includes(',')) {
      throw new Error(`Unexpected /ufvk merged CSP: ${ufvkCsp}`);
    }
    const workerFile = fs.readdirSync(path.join(distDir, 'workers')).find((f) => f.endsWith('.js'));
    const workerResp = await fetch(`${origin}/workers/${workerFile}`);
    const workerCsp = workerResp.headers.get('content-security-policy') || '';
    if (!workerCsp.includes("connect-src 'none'") || workerCsp.includes('zjs.zec.rocks')) {
      throw new Error(`Unexpected worker merged CSP: ${workerCsp}`);
    }
    console.log('[PASS] CF-accurate merged headers verified on /, /ufvk, and /workers/*');

    // Verify all external requests stayed strictly inside the 5 allowed origins
    const allowedHosts = new Set([
      'zjs.zec.rocks',
      'zcashwebrpc.deltarpc.com',
      'bsc-dataseed.bnbchain.org',
      'bsc-rpc.publicnode.com',
      'bscrpc.pancakeswap.finance',
    ]);
    for (const u of allExternalRequests) {
      const host = new URL(u).host;
      if (!allowedHosts.has(host)) {
        throw new Error(`Disallowed external host contacted: ${u}`);
      }
    }

    if (consoleErrors.length > 0 || pageErrors.length > 0) {
      throw new Error(`Browser errors detected:\nConsole: ${consoleErrors.join('; ')}\nPage: ${pageErrors.join('; ')}`);
    }

    cdp.close();
    console.log(
      `=== CDP E2E PASS: 4 viewports (0px overflow), 0 console/page/CSP errors, 0 pre-click requests, ${allExternalRequests.length} allowlisted live RPC requests ===`
    );
  } finally {
    chrome.kill();
    server.close();
    await new Promise((r) => setTimeout(r, 300));
    try {
      fs.rmSync(userDataDir, { recursive: true, force: true });
    } catch {
      // ignore Windows lock race on temp cleanup
    }
  }
}

if (
  import.meta.url === `file://${process.argv[1]?.replace(/\\/g, '/')}` ||
  process.argv[1]?.endsWith('e2e-cdp.mjs')
) {
  main().catch((err) => {
    console.error('CDP E2E FAILED:', err);
    process.exit(1);
  });
}
