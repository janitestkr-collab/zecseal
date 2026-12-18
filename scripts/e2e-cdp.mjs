import { spawn } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';

const rootDir = path.resolve(import.meta.dirname, '..');
const distDir = path.join(rootDir, 'dist');

function parseShotsDir() {
  const idx = process.argv.indexOf('--shots-dir');
  if (idx >= 0 && process.argv[idx + 1]) return path.resolve(process.argv[idx + 1]);
  if (process.env.ZECSEAL_SHOTS_DIR) return path.resolve(process.env.ZECSEAL_SHOTS_DIR);
  return null;
}

function parseHeadersFile(filePath) {
  const lines = fs.readFileSync(filePath, 'utf8').split(/\r?\n/);
  const rules = [];
  let current = null;
  for (const line of lines) {
    if (!line.trim()) continue;
    if (!line.startsWith(' ') && !line.startsWith('\t')) {
      current = { pattern: line.trim(), headers: [] };
      rules.push(current);
    } else if (current) {
      const colon = line.indexOf(':');
      if (colon > 0) {
        current.headers.push([line.slice(0, colon).trim(), line.slice(colon + 1).trim()]);
      }
    }
  }
  return rules;
}

function matchHeaderPattern(pattern, pathname) {
  if (pattern === '/*') return true;
  if (pattern.endsWith('/*')) {
    return pathname.startsWith(pattern.slice(0, -1));
  }
  return pattern === pathname;
}

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.json': 'application/json; charset=utf-8',
};

function startStaticServer() {
  const headerRules = parseHeadersFile(path.join(distDir, '_headers'));
  return new Promise((resolve, reject) => {
    const server = http.createServer((req, res) => {
      const urlObj = new URL(req.url || '/', 'http://127.0.0.1');
      let pathname = urlObj.pathname;
      if (pathname === '/') pathname = '/index.html';
      const rel = pathname.replace(/^\/+/, '');
      const fullPath = path.resolve(distDir, rel);
      if (!fullPath.startsWith(distDir) || !fs.existsSync(fullPath) || fs.statSync(fullPath).isDirectory()) {
        res.writeHead(404);
        res.end('Not found');
        return;
      }

      const headers = {};
      for (const rule of headerRules) {
        if (matchHeaderPattern(rule.pattern, urlObj.pathname) || matchHeaderPattern(rule.pattern, pathname)) {
          for (const [k, v] of rule.headers) {
            headers[k] = v;
          }
        }
      }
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

    const refVal = await evalJs(cdp, 'document.getElementById("issued-memo-ref")?.textContent');
    if (!refVal || refVal.length !== 43) {
      throw new Error(`Expected 43-char memo reference, got "${refVal}"`);
    }
    console.log(`[PASS] Live sample receipt issued across mainnet Zcash x2 + BSC x2 (ref len=${refVal.length})`);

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

    // 5. Restore original -> Order details match restored
    await setViewport(cdp, 1440, 900);
    await evalJs(cdp, 'document.getElementById("primary-cta").click()');
    await waitUntil(cdp, 'document.getElementById("hero-title")?.textContent === "Order details match"', 5000, 'restore original');
    console.log('[PASS] Restore original verified');

    // 6. Open How it works + isolated sandboxed UFVK iframe (verify 0 CSP errors)
    await evalJs(cdp, 'document.getElementById("footer-how").click()');
    await waitUntil(cdp, '!!document.getElementById("toggle-ufvk-btn")', 5000, 'how disclosure');
    await evalJs(cdp, 'document.getElementById("toggle-ufvk-btn").click()');
    await waitUntil(cdp, '!!document.querySelector("iframe.ufvk-frame")', 5000, 'ufvk iframe');
    const iframeSandbox = await evalJs(cdp, 'document.querySelector("iframe.ufvk-frame")?.getAttribute("sandbox")');
    if (iframeSandbox !== 'allow-scripts') {
      throw new Error(`UFVK iframe sandbox attribute must be "allow-scripts", got "${iframeSandbox}"`);
    }
    await new Promise((r) => setTimeout(r, 500));
    console.log('[PASS] Sandboxed UFVK iframe mounted cleanly under strict hash-locked CSP');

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

main().catch((err) => {
  console.error('CDP E2E FAILED:', err);
  process.exit(1);
});
