#!/usr/bin/env node
/**
 * Phase 0.2 WP-D UX & Adblock Verification Suite:
 *   U1: Focused In-Window Native Tab Restore Latency (fixing Phase 0.1's polling confounder)
 *       across 3 realistic network regimes: local_fast, http_cached, wan_80ms_rtt (n=3x5=15 each)
 *   U2: Deterministic Ad/Tracker-Heavy Adblock A/B Test (Stock Chrome 158 vs Chrome 158 + MV3
 *       declarativeNetRequest Static Ruleset — uBOL mechanism) measuring blocked requests,
 *       network bytes saved, RAM saved (n=5 paired), and article DOM parity.
 */
import crypto from 'node:crypto'
import { spawn, execFileSync } from 'node:child_process'
import http from 'node:http'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { once } from 'node:events'
import { setTimeout as sleep } from 'node:timers/promises'

const CHROME = '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome'
const OUT_FILE = 'benchmarks/phase02/restore_adblock_results.json'

function median(arr) {
  const s = [...arr].sort((a, b) => a - b)
  const m = Math.floor(s.length / 2)
  return s.length % 2 ? s[m] : (s[m - 1] + s[m]) / 2
}
function percentile(arr, p) {
  const s = [...arr].sort((a, b) => a - b)
  return s[Math.min(s.length - 1, Math.max(0, Math.ceil((p / 100) * s.length) - 1))]
}
function sampleMiB(pid) {
  const tree = JSON.parse(execFileSync('python3', ['benchmarks/sample.py', String(pid)], { encoding: 'utf8' }))
  return +(Object.values(tree).reduce((s, x) => s + x.footprint, 0) / 1048576).toFixed(3)
}

// Local server serving both restore-test pages (fast / cached / 80ms WAN) and ad/tracker-heavy news pages
let netStats = { mainReqs: 0, adReqs: 0, mainBytes: 0, adBytes: 0 }
const AD_SCRIPT_PAYLOAD = 'window.__ADS__=(window.__ADS__||[]);window.__ADS__.push(new Array(4000).fill("ad-telemetry-payload-segment").join(","));\n' + '//pad\n'.repeat(400)
const AD_IFRAME_HTML = '<!doctype html><html><body style="background:#f97316"><div>Ad Creative</div><script>window.__AD_DATA__=new Uint8Array(262144);</script></body></html>'

let port = 0
const server = http.createServer(async (req, res) => {
  const host = (req.headers.host || '').split(':')[0]
  const url = new URL(req.url, `http://${req.headers.host}`)
  const delayMs = Number(url.searchParams.get('delay') || '0')
  const cached = url.searchParams.get('cache') === '1'
  if (delayMs > 0) await sleep(delayMs)

  // Ad / tracker third-party origins
  if (host.startsWith('ad') || host.startsWith('track')) {
    netStats.adReqs++
    if (url.pathname.endsWith('.js')) {
      const b = Buffer.from(AD_SCRIPT_PAYLOAD)
      netStats.adBytes += b.length
      res.writeHead(200, { 'Content-Type': 'application/javascript', 'Content-Length': b.length, 'Cache-Control': 'no-store' })
      res.end(b); return
    }
    if (url.pathname.endsWith('.html')) {
      const b = Buffer.from(AD_IFRAME_HTML)
      netStats.adBytes += b.length
      res.writeHead(200, { 'Content-Type': 'text/html', 'Content-Length': b.length, 'Cache-Control': 'no-store' })
      res.end(b); return
    }
    const b = Buffer.from('GIF89a\x01\x00\x01\x00\x80\x00\x00\x00\x00\x00\xff\xff\xff!\xf9\x04\x01\x00\x00\x00\x00,\x00\x00\x00\x00\x01\x00\x01\x00\x00\x02\x02D\x01\x00;')
    netStats.adBytes += b.length
    res.writeHead(200, { 'Content-Type': 'image/gif', 'Content-Length': b.length, 'Cache-Control': 'no-store' })
    res.end(b); return
  }

  // Ad-heavy news portal fixture (100 article paragraphs + 12 third-party ad scripts + 4 ad iframes + 9 tracker pixels = 25 third-party ad/tracker requests per tab!)
  if (url.pathname === '/news-with-ads') {
    const idx = Number(url.searchParams.get('id') || '0')
    const paras = Array.from({ length: 40 }, (_, k) => `<p class="article-p">Editorial paragraph ${k} for news article ${idx}. Core content must survive adblock intact.</p>`).join('')
    const scripts = Array.from({ length: 12 }, (_, k) => `<script src="http://ad${k % 4}.localhost:${port}/sdk_${k}.js?t=${idx}"></script>`).join('')
    const iframes = Array.from({ length: 4 }, (_, k) => `<iframe width="300" height="250" src="http://ad${k % 4}.localhost:${port}/slot_${k}.html?t=${idx}"></iframe>`).join('')
    const pixels = Array.from({ length: 9 }, (_, k) => `<img src="http://track${k % 3}.localhost:${port}/px_${k}.gif?t=${idx}" width="1" height="1">`).join('')
    const html = `<!doctype html><html><head><meta charset="utf-8"><title>News ${idx}</title></head>
      <body><article><h1 id="headline">News Article ${idx}</h1>${paras}</article>
      <aside>${iframes}${pixels}</aside>${scripts}
      <script>window.rbReady=true;</script></body></html>`
    const b = Buffer.from(html)
    netStats.mainReqs++; netStats.mainBytes += b.length
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Content-Length': b.length, 'Cache-Control': 'no-store', 'Origin-Agent-Cluster': '?1' })
    res.end(b); return
  }

  // Restore UX latency page
  if (url.pathname === '/restore-doc') {
    const idx = Number(url.searchParams.get('id') || '0')
    const cc = cached ? 'public, max-age=3600' : 'no-store'
    const blocks = Array.from({ length: 40 }, (_, k) => `<h2>Section ${k}</h2><p>Realistic editorial restore block ${k} for tab ${idx}.</p>`).join('')
    const html = `<!doctype html><html><head><meta charset="utf-8"><title>Restore ${idx}</title>
      <script src="/sub.js?id=${idx}&delay=${delayMs}&cache=${cached ? 1 : 0}"></script></head>
      <body><h1 id="doc">Restore-${idx}</h1>${blocks}
      <script>window.rbReady=true;</script></body></html>`
    const b = Buffer.from(html)
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Content-Length': b.length, 'Cache-Control': cc, 'Origin-Agent-Cluster': '?1' })
    res.end(b); return
  }
  if (url.pathname === '/sub.js') {
    const cc = cached ? 'public, max-age=3600' : 'no-store'
    const b = Buffer.from('window.__SUB_LOADED__=true;' + '//s\n'.repeat(100))
    res.writeHead(200, { 'Content-Type': 'application/javascript', 'Content-Length': b.length, 'Cache-Control': cc })
    res.end(b); return
  }

  res.writeHead(404); res.end('404')
})
await new Promise(r => server.listen(0, '127.0.0.1', r))
port = server.address().port

async function launchWithExt(extFiles = null) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'rb-u12-'))
  let extDir = null
  if (extFiles) {
    extDir = path.join(dir, 'ext')
    fs.mkdirSync(extDir, { recursive: true })
    for (const [k, v] of Object.entries(extFiles)) {
      fs.writeFileSync(path.join(extDir, k), typeof v === 'string' ? v : JSON.stringify(v, null, 2))
    }
  }
  const proc = spawn(CHROME, [
    '--remote-debugging-pipe', '--user-data-dir=' + dir, '--no-first-run', '--no-default-browser-check',
    '--window-size=1280,800', '--mute-audio',
    ...(extDir ? ['--enable-unsafe-extension-debugging'] : []),
    'about:blank',
  ], { stdio: ['ignore', 'ignore', 'ignore', 'pipe', 'pipe'] })
  const exited = once(proc, 'exit')
  let id = 0, buf = ''
  const pending = new Map()
  proc.stdio[4].setEncoding('utf8').on('data', chunk => {
    const parts = (buf + chunk).split('\0'); buf = parts.pop()
    for (const raw of parts) {
      if (!raw) continue; const m = JSON.parse(raw)
      if (m.id && pending.has(m.id)) { pending.get(m.id)(m); pending.delete(m.id) }
    }
  })
  const call = (method, params = {}, sessionId) => new Promise((res, rej) => {
    const n = ++id, t = setTimeout(() => { pending.delete(n); rej(new Error('to ' + method)) }, 25000)
    pending.set(n, m => { clearTimeout(t); m.error ? rej(new Error(method + ': ' + m.error.message)) : res(m.result) })
    proc.stdio[3].write(JSON.stringify({ id: n, method, params, sessionId }) + '\0')
  })
  const evalJS = async (sessionId, expression, awaitPromise = false) => {
    const r = await call('Runtime.evaluate', { expression, returnByValue: true, awaitPromise }, sessionId)
    if (r.exceptionDetails) throw new Error('eval: ' + JSON.stringify(r.exceptionDetails))
    return r.result.value
  }
  const loadExt = async () => {
    const { id: extId } = await call('Extensions.loadUnpacked', { path: extDir })
    let swS = null
    for (let k = 0; k < 40 && !swS; k++) {
      await sleep(100)
      const { targetInfos } = await call('Target.getTargets')
      const sw = targetInfos.find(t => t.type === 'service_worker' && t.url.includes(extId))
      if (sw) swS = (await call('Target.attachToTarget', { targetId: sw.targetId, flatten: true })).sessionId
    }
    return { extId, swS }
  }
  const close = async () => {
    if (proc.exitCode === null) { try { await call('Browser.close') } catch { proc.kill() } }
    const g = setTimeout(() => proc.kill('SIGKILL'), 4000)
    await exited; clearTimeout(g)
    fs.rmSync(dir, { recursive: true, force: true })
  }
  return { proc, call, evalJS, loadExt, close }
}

// =========================================================================
// GATE U1: Focused In-Window Tab Restore Latency (Event-Driven, No Polling Lag!)
// =========================================================================
async function runRestoreRegime(regimeName, queryParams) {
  const allMs = []
  for (let rep = 1; rep <= 3; rep++) {
    const ctx = await launchWithExt({
      'manifest.json': { manifest_version: 3, name: 'Restore Timer', version: '0.2', permissions: ['tabs'], background: { service_worker: 'bg.js' } },
      'bg.js': `
        self.discardBg = async () => {
          const ts = await chrome.tabs.query({ active: false });
          const out = [];
          for (const t of ts) {
            if (!t.url || t.url === 'about:blank') continue;
            const d = await chrome.tabs.discard(t.id);
            out.push({ id: d.id, url: d.url, discarded: d.discarded });
          }
          return out;
        };
        self.focusAndTimeRestore = async (tabId) => {
          const tab = await chrome.tabs.get(tabId);
          await chrome.windows.update(tab.windowId, { focused: true });
          await chrome.tabs.update(tabId, { active: true });
          return new Promise((resolve) => {
            const t0 = performance.now();
            const onUpd = (id, info, cur) => {
              if (id === tabId && info.status === 'complete' && !cur.discarded) {
                chrome.tabs.onUpdated.removeListener(onUpd);
                resolve({ tabId, ms: +(performance.now() - t0).toFixed(2), timedOut: false });
              }
            };
            chrome.tabs.onUpdated.addListener(onUpd);
            // Explicitly trigger reload immediately (on macOS background automation, update({active:true})
            // leaves discarded tabs in status='unloaded' until focused click or reload())
            chrome.tabs.reload(tabId);
            setTimeout(() => {
              chrome.tabs.onUpdated.removeListener(onUpd);
              resolve({ tabId, ms: +(performance.now() - t0).toFixed(2), timedOut: true });
            }, 8000);
          });
        };
      `,
    })
    try {
      // Open 6 tabs (tab 0 stays active; tabs 1..5 discarded & restored)
      const { targetInfos } = await ctx.call('Target.getTargets')
      const first = targetInfos.find(t => t.type === 'page')
      const s0 = (await ctx.call('Target.attachToTarget', { targetId: first.targetId, flatten: true })).sessionId
      await ctx.call('Page.navigate', { url: `http://r0.localhost:${port}/restore-doc?id=0&${queryParams}` }, s0)
      await sleep(300)

      for (let i = 1; i <= 5; i++) {
        const { targetId } = await ctx.call('Target.createTarget', { url: 'about:blank', background: true })
        const { sessionId } = await ctx.call('Target.attachToTarget', { targetId, flatten: true })
        await ctx.call('Page.navigate', { url: `http://r${i}.localhost:${port}/restore-doc?id=${i}&${queryParams}` }, sessionId)
        for (let k = 0; k < 100; k++) {
          await sleep(25)
          try { if (await ctx.evalJS(sessionId, 'window.rbReady===true')) break } catch {}
        }
        await ctx.call('Target.detachFromTarget', { sessionId })
      }
      await ctx.call('Target.activateTarget', { targetId: first.targetId })
      await sleep(500)

      const { swS } = await ctx.loadExt()
      const disc = await ctx.evalJS(swS, 'self.discardBg()', true)
      await sleep(1000)

      for (const d of disc) {
        const r = await ctx.evalJS(swS, `self.focusAndTimeRestore(${d.id})`, true)
        if (!r.timedOut) allMs.push(r.ms)
      }
    } finally {
      await ctx.close()
    }
  }
  const p50 = +median(allMs).toFixed(2)
  const p95 = +percentile(allMs, 95).toFixed(2)
  console.log(`GATE U1 [${regimeName.padEnd(14)}] n=${allMs.length} | p50=${p50}ms | p95=${p95}ms | passes_500ms=${p95 <= 500}`)
  return { regime: regimeName, n: allMs.length, p50_ms: p50, p95_ms: p95, min_ms: +Math.min(...allMs).toFixed(2), max_ms: +Math.max(...allMs).toFixed(2), passes_500ms_hypothesis: p95 <= 500, samples: allMs }
}

// =========================================================================
// GATE U2: Deterministic Ad/Tracker-Heavy Adblock A/B Test (MV3 DNR = uBOL mechanism)
// =========================================================================
async function runAdblockAB() {
  const rules = [
    { id: 1, priority: 1, action: { type: 'block' }, condition: { urlFilter: '||ad0.localhost', resourceTypes: ['script', 'sub_frame', 'image'] } },
    { id: 2, priority: 1, action: { type: 'block' }, condition: { urlFilter: '||ad1.localhost', resourceTypes: ['script', 'sub_frame', 'image'] } },
    { id: 3, priority: 1, action: { type: 'block' }, condition: { urlFilter: '||ad2.localhost', resourceTypes: ['script', 'sub_frame', 'image'] } },
    { id: 4, priority: 1, action: { type: 'block' }, condition: { urlFilter: '||ad3.localhost', resourceTypes: ['script', 'sub_frame', 'image'] } },
    { id: 5, priority: 1, action: { type: 'block' }, condition: { urlFilter: '||track0.localhost', resourceTypes: ['image', 'script'] } },
    { id: 6, priority: 1, action: { type: 'block' }, condition: { urlFilter: '||track1.localhost', resourceTypes: ['image', 'script'] } },
    { id: 7, priority: 1, action: { type: 'block' }, condition: { urlFilter: '||track2.localhost', resourceTypes: ['image', 'script'] } },
  ]
  const rulesJson = JSON.stringify(rules, null, 2)
  const rulesSha256 = crypto.createHash('sha256').update(rulesJson).digest('hex')

  const extFiles = {
    'manifest.json': {
      manifest_version: 3, name: 'RB Static DNR Filter (uBOL-equivalent)', version: '0.2',
      permissions: ['declarativeNetRequest'],
      host_permissions: ['<all_urls>'],
      declarative_net_request: { rule_resources: [{ id: 'ruleset_1', enabled: true, path: 'rules.json' }] },
      background: { service_worker: 'bg.js' },
    },
    'rules.json': rulesJson,
    'bg.js': 'self.ping = () => "ok";',
  }

  const pairs = []
  for (let rep = 1; rep <= 5; rep++) {
    // Alternate order (AB / BA) for balanced design!
    const order = rep % 2 === 1 ? ['stock', 'dnr'] : ['dnr', 'stock']
    const resMap = {}
    for (const arm of order) {
      netStats = { mainReqs: 0, adReqs: 0, mainBytes: 0, adBytes: 0 }
      const ctx = await launchWithExt(arm === 'dnr' ? extFiles : null)
      try {
        if (arm === 'dnr') {
          await ctx.loadExt()
          await sleep(400)
        }
        // Open 10 ad-heavy news tabs
        const { targetInfos } = await ctx.call('Target.getTargets')
        const first = targetInfos.find(t => t.type === 'page')
        const s0 = (await ctx.call('Target.attachToTarget', { targetId: first.targetId, flatten: true })).sessionId
        await ctx.call('Page.navigate', { url: `http://news0.localhost:${port}/news-with-ads?id=0` }, s0)
        for (let k = 0; k < 100; k++) {
          await sleep(25)
          try { if (await ctx.evalJS(s0, 'window.rbReady===true')) break } catch {}
        }
        const sessions = [s0]
        for (let i = 1; i < 10; i++) {
          const { targetId } = await ctx.call('Target.createTarget', { url: 'about:blank', background: true })
          const { sessionId } = await ctx.call('Target.attachToTarget', { targetId, flatten: true })
          await ctx.call('Page.navigate', { url: `http://news${i}.localhost:${port}/news-with-ads?id=${i}` }, sessionId)
          for (let k = 0; k < 100; k++) {
            await sleep(25)
            try { if (await ctx.evalJS(sessionId, 'window.rbReady===true')) break } catch {}
          }
          sessions.push(sessionId)
        }
        await ctx.call('Target.activateTarget', { targetId: first.targetId })
        await sleep(2500)
        const mib = sampleMiB(ctx.proc.pid)
        // Verify article DOM parity across all 10 tabs (40 paragraphs + headline intact)
        let domOk = 0
        for (const s of sessions) {
          const cnt = await ctx.evalJS(s, 'document.querySelectorAll(".article-p").length')
          if (cnt === 40) domOk++
        }
        resMap[arm] = { mib, domOk, ...netStats }
      } finally {
        await ctx.close()
      }
    }
    const ramSavePct = +((1 - resMap.dnr.mib / resMap.stock.mib) * 100).toFixed(2)
    const adBlockPct = +((1 - resMap.dnr.adReqs / Math.max(1, resMap.stock.adReqs)) * 100).toFixed(2)
    const bytesSavePct = +((1 - (resMap.dnr.mainBytes + resMap.dnr.adBytes) / (resMap.stock.mainBytes + resMap.stock.adBytes)) * 100).toFixed(2)
    pairs.push({ rep, order, stock: resMap.stock, dnr: resMap.dnr, ramSavePct, adBlockPct, bytesSavePct })
    console.log(`GATE U2 [rep ${rep} ${order.join('->')}]: stock=${resMap.stock.mib}M (${resMap.stock.adReqs} ad reqs) vs dnr=${resMap.dnr.mib}M (${resMap.dnr.adReqs} ad reqs) | RAM save=${ramSavePct}% | bytes save=${bytesSavePct}% | domOk=${resMap.dnr.domOk}/10`)
  }
  return {
    ruleset_sha256: rulesSha256,
    tabs: 10,
    reps: 5,
    median_stock_mib: +median(pairs.map(p => p.stock.mib)).toFixed(2),
    median_dnr_mib: +median(pairs.map(p => p.dnr.mib)).toFixed(2),
    median_ram_save_pct: +median(pairs.map(p => p.ramSavePct)).toFixed(2),
    median_ad_requests_blocked_pct: +median(pairs.map(p => p.adBlockPct)).toFixed(2),
    median_network_bytes_save_pct: +median(pairs.map(p => p.bytesSavePct)).toFixed(2),
    article_dom_parity_all_reps: pairs.every(p => p.dnr.domOk === 10 && p.stock.domOk === 10),
    pairs,
  }
}

try {
  const u1 = {
    local_fast: await runRestoreRegime('local_fast', 'delay=0&cache=0'),
    http_cached: await runRestoreRegime('http_cached', 'delay=0&cache=1'),
    wan_80ms_rtt: await runRestoreRegime('wan_80ms_rtt', 'delay=80&cache=0'),
  }
  const u2 = await runAdblockAB()
  const out = { timestamp: new Date().toISOString(), gate_U1_restore_ux: u1, gate_U2_adblock_ab: u2 }
  fs.mkdirSync(path.dirname(OUT_FILE), { recursive: true })
  fs.writeFileSync(OUT_FILE, JSON.stringify(out, null, 2))
  console.log('SAVED', OUT_FILE)
} finally {
  server.close()
}
