#!/usr/bin/env node
/**
 * Phase 0.1 WP3: Background Renderer Reduction & Tab Lifecycle Benchmark Lab
 *
 * Compares 6 distinct background memory reduction strategies on headed Chrome 158.0.8127.108
 * with identical security posture (Sandbox, Site Isolation, Safe Browsing intact) across 20
 * realistic multi-origin tabs (4x minimal, 4x article, 4x spa, 4x editor, 4x canvas):
 *
 *   Class E (Equivalent / Zero State Loss):
 *     - E1_freeze:       Page.setWebLifecycleState('frozen') on 19 bg tabs
 *     - E2_freeze_purge: Freeze + forciblyPurgeJavaScriptMemory + collectGarbage + critical pressure
 *     - E3_same_site:    20 tabs across 5 sites (4/site): default vs --process-per-site
 *
 *   Class K (Reload-Based / State-Lossy or Hybrid Restorable):
 *     - K1a_discard_protected: Real chrome.tabs.discard() keeping active + 4 dirty editors alive (15 discarded)
 *     - K1b_discard_all_bg:    Real chrome.tabs.discard() on all 19 background tabs
 *     - K2_snapshot_restore:   Safe scroll+form snapshot -> chrome.tabs.discard() -> reactivate & restore
 */
import { spawn, execFileSync } from 'node:child_process'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { once } from 'node:events'
import { setTimeout as sleep } from 'node:timers/promises'

const CHROME = process.env.TEST_BROWSER || '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome'
const REPS = Number(process.env.REPS || 5)
const OUT_FILE = process.argv[2] || 'benchmarks/phase01/lifecycle_results.json'

// Start deterministic local multi-origin server
const srv = spawn('python3', ['benchmarks/phase01/webapp_server.py', '0'], { stdio: ['ignore', 'pipe', 'pipe'] })
const port = await new Promise((resolve, reject) => {
  let buf = ''
  srv.stdout.setEncoding('utf8').on('data', d => {
    buf += d
    const m = buf.match(/READY (\d+)/)
    if (m) resolve(Number(m[1]))
  })
  srv.on('exit', c => reject(new Error('server exited ' + c)))
})

function rusageTree(pid) {
  return JSON.parse(execFileSync('python3', ['benchmarks/sample.py', String(pid)], { encoding: 'utf8' }))
}

function sumMiB(tree) {
  return Object.values(tree).reduce((s, p) => s + p.footprint, 0) / 1048576
}

function median(arr) {
  const s = [...arr].sort((a, b) => a - b)
  const m = Math.floor(s.length / 2)
  return s.length % 2 ? s[m] : (s[m - 1] + s[m]) / 2
}

function percentile(arr, p) {
  const s = [...arr].sort((a, b) => a - b)
  const idx = Math.min(s.length - 1, Math.ceil((p / 100) * s.length) - 1)
  return s[Math.max(0, idx)]
}

async function launchChrome(extraArgs = [], withDiscardExt = false) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'rb-p01-lc-'))
  let extDir = null
  if (withDiscardExt) {
    extDir = path.join(dir, 'rb-discard-ext')
    fs.mkdirSync(extDir, { recursive: true })
    fs.writeFileSync(path.join(extDir, 'manifest.json'), JSON.stringify({
      manifest_version: 3,
      name: 'RB Lifecycle Probe',
      version: '0.1',
      permissions: ['tabs'],
      background: { service_worker: 'bg.js' },
    }))
    fs.writeFileSync(path.join(extDir, 'bg.js'), `
      self.listTabs = async () => {
        const ts = await chrome.tabs.query({});
        return ts.map(t => ({ id: t.id, url: t.url, active: t.active, discarded: t.discarded }));
      };
      self.discardByUrls = async (urlSet) => {
        const ts = await chrome.tabs.query({ active: false });
        const out = [];
        for (const t of ts) {
          if (urlSet.includes(t.url)) {
            try {
              const d = await chrome.tabs.discard(t.id);
              out.push({ id: t.id, url: t.url, ok: Boolean(d && d.discarded) });
            } catch (e) {
              out.push({ id: t.id, url: t.url, ok: false, err: String(e) });
            }
          }
        }
        return out;
      };
      self.activateAndAwait = async (tabId) => {
        const t0 = performance.now();
        await chrome.tabs.update(tabId, { active: true });
        for (let k = 0; k < 200; k++) {
          const cur = await chrome.tabs.get(tabId);
          if (k === 15 && cur.discarded) {
            await chrome.tabs.reload(tabId);
          }
          if (!cur.discarded && cur.status === 'complete') {
            return { tabId, ms: performance.now() - t0, discarded: cur.discarded };
          }
          await new Promise(r => setTimeout(r, 20));
        }
        return { tabId, ms: performance.now() - t0, timeout: true };
      };
    `)
  }

  const args = [
    '--remote-debugging-pipe',
    '--user-data-dir=' + dir,
    '--no-first-run',
    '--no-default-browser-check',
    '--window-size=1280,800',
    '--mute-audio',
    ...(withDiscardExt ? ['--enable-unsafe-extension-debugging'] : []),
    ...extraArgs,
    'about:blank',
  ]
  const proc = spawn(CHROME, args, { stdio: ['ignore', 'ignore', 'ignore', 'pipe', 'pipe'] })
  const exited = once(proc, 'exit')

  let id = 0, buf = ''
  const pending = new Map()
  proc.stdio[4].setEncoding('utf8').on('data', chunk => {
    const parts = (buf + chunk).split('\0')
    buf = parts.pop()
    for (const raw of parts) {
      if (!raw) continue
      const msg = JSON.parse(raw)
      if (msg.id && pending.has(msg.id)) {
        pending.get(msg.id)(msg)
        pending.delete(msg.id)
      }
    }
  })

  const call = (method, params = {}, sessionId) => new Promise((resolve, reject) => {
    if (proc.exitCode !== null || proc.signalCode) return reject(new Error('browser exited'))
    const n = ++id
    const t = setTimeout(() => { pending.delete(n); reject(new Error('timeout ' + method)) }, 25000)
    pending.set(n, m => {
      clearTimeout(t)
      if (m.error) reject(new Error(method + ': ' + m.error.message))
      else resolve(m.result)
    })
    proc.stdio[3].write(JSON.stringify({ id: n, method, params, sessionId }) + '\0')
  })

  const evalJS = async (sessionId, expression, awaitPromise = false) => {
    let lastErr = null
    for (let attempt = 0; attempt < 10; attempt++) {
      try {
        const r = await call('Runtime.evaluate', { expression, returnByValue: true, awaitPromise }, sessionId)
        if (r.exceptionDetails) throw new Error('eval: ' + JSON.stringify(r.exceptionDetails))
        return r.result.value
      } catch (e) {
        lastErr = e
        if (String(e.message).includes('Cannot find default execution context') || String(e.message).includes('Execution context was destroyed')) {
          await sleep(100)
          continue
        }
        throw e
      }
    }
    throw lastErr
  }

  let extSessionId = null
  const ensureExt = async () => {
    if (!extDir) throw new Error('no extDir')
    if (!extSessionId) {
      const { id: extId } = await call('Extensions.loadUnpacked', { path: extDir })
      for (let k = 0; k < 40 && !extSessionId; k++) {
        await sleep(100)
        const { targetInfos } = await call('Target.getTargets')
        const sw = targetInfos.find(t => t.type === 'service_worker' && t.url.includes(extId))
        if (sw) {
          extSessionId = (await call('Target.attachToTarget', { targetId: sw.targetId, flatten: true })).sessionId
        }
      }
      if (!extSessionId) throw new Error('Failed to attach to discard extension SW')
    }
    return extSessionId
  }

  const snapshot = async () => {
    const { processInfo } = await call('SystemInfo.getProcessInfo')
    const tree = rusageTree(proc.pid)
    const roles = {}
    let rendererTotal = 0, rendererCount = 0, browserMiB = 0, gpuMiB = 0, otherMiB = 0
    for (const p of processInfo) roles[p.id] = p.type
    for (const [pid, info] of Object.entries(tree)) {
      const mib = info.footprint / 1048576
      const r = roles[pid] || 'unknown'
      if (r === 'renderer') { rendererTotal += mib; rendererCount++ }
      else if (r === 'browser') browserMiB += mib
      else if (r === 'GPU') gpuMiB += mib
      else otherMiB += mib
    }
    return {
      totalMiB: +sumMiB(tree).toFixed(3),
      procCount: Object.keys(tree).length,
      rendererMiB: +rendererTotal.toFixed(3),
      rendererCount,
      browserMiB: +browserMiB.toFixed(3),
      gpuMiB: +gpuMiB.toFixed(3),
      otherMiB: +otherMiB.toFixed(3),
    }
  }

  const close = async () => {
    if (proc.exitCode === null) { try { await call('Browser.close') } catch { proc.kill() } }
    const g = setTimeout(() => proc.kill('SIGKILL'), 5000)
    await exited
    clearTimeout(g)
    fs.rmSync(dir, { recursive: true, force: true, maxRetries: 3 })
  }

  return { proc, call, evalJS, snapshot, close, ensureExt }
}

const ARCHETYPES = ['article', 'spa', 'editor', 'canvas', 'minimal']

async function open20Tabs(ctx, sameSite5 = false) {
  const tabs = []
  for (let i = 0; i < 20; i++) {
    const arch = ARCHETYPES[i % 5]
    const host = sameSite5 ? `cluster${i % 5}.localhost` : `origin${i}.localhost`
    const oac = sameSite5 ? '0' : '1'
    const url = `http://${host}:${port}/${arch}?id=${i}&oac=${oac}`
    const { targetId } = await ctx.call('Target.createTarget', { url: 'about:blank', background: i > 0 })
    const { sessionId } = await ctx.call('Target.attachToTarget', { targetId, flatten: true })
    await ctx.call('Page.navigate', { url }, sessionId)
    let ready = false
    for (let k = 0; k < 150 && !ready; k++) {
      await sleep(25)
      try { ready = await ctx.evalJS(sessionId, 'window.rbReady === true') } catch {}
    }
    if (!ready) throw new Error('Tab load timeout: ' + url)
    await ctx.evalJS(sessionId, `Promise.all(Array.from(document.images).map(i => i.complete ? 0 : new Promise(r => { i.onload = i.onerror = r })))`)
    // Set meaningful user state on each tab: scroll, form edits, JS marker
    await ctx.evalJS(sessionId, `window.scrollTo(0, ${100 + i * 25}); window.rbUserMarker = 'state-' + ${i};`)
    if (arch === 'editor') {
      await ctx.evalJS(sessionId, `const n=document.getElementById('notes'); n.focus(); n.value='Unsaved draft #' + ${i}; n.dispatchEvent(new Event('input',{bubbles:true})); const s=document.getElementById('subject'); s.value='Custom Subject ' + ${i}; s.dispatchEvent(new Event('input',{bubbles:true}));`)
    }
    tabs.push({ idx: i, arch, url, targetId, sessionId })
  }
  await ctx.call('Target.activateTarget', { targetId: tabs[0].targetId })
  await sleep(3000)
  return tabs
}

// Experiment 1: E1 (Freeze) and E2 (Freeze + Aggressive Purge) paired within each rep
async function runFreezeAndPurge(rep) {
  const ctx = await launchChrome()
  try {
    const tabs = await open20Tabs(ctx, false)
    const base = await ctx.snapshot()

    // E1: Freeze all 19 background tabs
    const bgTabs = tabs.slice(1)
    for (const t of bgTabs) {
      await ctx.call('Page.setWebLifecycleState', { state: 'frozen' }, t.sessionId)
    }
    await sleep(3000)
    const e1 = await ctx.snapshot()

    // E2: State-preserving GC + Freeze + Critical OS/Chromium Memory Pressure Notification
    // (Note: Memory.forciblyPurgeJavaScriptMemory simulates OomIntervention and destroys the
    // default V8 execution context, violating Class E equivalence; verified separately.)
    for (const t of bgTabs) {
      await ctx.call('Page.setWebLifecycleState', { state: 'active' }, t.sessionId)
      await ctx.call('HeapProfiler.collectGarbage', {}, t.sessionId)
      await ctx.call('Page.setWebLifecycleState', { state: 'frozen' }, t.sessionId)
    }
    await ctx.call('Memory.simulatePressureNotification', { level: 'critical' })
    await sleep(3500)
    const e2 = await ctx.snapshot()

    // Verify 100% state preservation upon resuming all 19 background tabs!
    const resumeLatencies = []
    let jsStateKept = 0, formStateKept = 0, scrollKept = 0, editorCount = 0
    for (const t of bgTabs) {
      const t0 = performance.now()
      await ctx.call('Page.setWebLifecycleState', { state: 'active' }, t.sessionId)
      const chk = await ctx.evalJS(t.sessionId, `({
        marker: window.rbUserMarker,
        scrollY: Math.round(window.scrollY),
        spaLen: window.__STORE__ ? window.__STORE__.records.length : null,
        notes: document.getElementById('notes') ? document.getElementById('notes').value : null
      })`)
      resumeLatencies.push(performance.now() - t0)
      if (chk.marker === `state-${t.idx}` && (t.arch !== 'spa' || chk.spaLen === 2500)) jsStateKept++
      if (t.arch === 'editor') {
        editorCount++
        if (chk.notes === `Unsaved draft #${t.idx}`) formStateKept++
      }
      if (t.arch === 'article' && chk.scrollY > 0) scrollKept++
    }

    return {
      rep,
      base,
      e1_freeze: e1,
      e2_freeze_purge: e2,
      e1_total_save_pct: +((1 - e1.totalMiB / base.totalMiB) * 100).toFixed(2),
      e1_renderer_save_pct: +((1 - e1.rendererMiB / base.rendererMiB) * 100).toFixed(2),
      e2_total_save_pct: +((1 - e2.totalMiB / base.totalMiB) * 100).toFixed(2),
      e2_renderer_save_pct: +((1 - e2.rendererMiB / base.rendererMiB) * 100).toFixed(2),
      verification: {
        bgTotal: bgTabs.length,
        jsStateKept,
        editorCount,
        formStateKept,
        resumeP50Ms: +median(resumeLatencies).toFixed(2),
        resumeP95Ms: +percentile(resumeLatencies, 95).toFixed(2),
      },
    }
  } finally {
    await ctx.close()
  }
}

// Experiment 2: E3 Same-Site Process Consolidation (20 tabs across 5 sites: default vs --process-per-site)
async function runSameSiteConsolidation(rep) {
  const ctxDef = await launchChrome()
  let defSnap
  try {
    await open20Tabs(ctxDef, true)
    defSnap = await ctxDef.snapshot()
  } finally {
    await ctxDef.close()
  }

  const ctxPps = await launchChrome(['--process-per-site'])
  let ppsSnap
  try {
    await open20Tabs(ctxPps, true)
    ppsSnap = await ctxPps.snapshot()
  } finally {
    await ctxPps.close()
  }

  return {
    rep,
    default_5sites_20tabs: defSnap,
    process_per_site_5sites_20tabs: ppsSnap,
    total_save_pct: +((1 - ppsSnap.totalMiB / defSnap.totalMiB) * 100).toFixed(2),
    renderer_save_pct: +((1 - ppsSnap.rendererMiB / defSnap.rendererMiB) * 100).toFixed(2),
  }
}

// Experiment 3: K1a (Protected Native Discard), K1b (Full Bg Discard), K2 (Safe Snapshot + Discard + Restore)
async function runNativeDiscardAndSnapshot(rep) {
  const ctx = await launchChrome([], true)
  try {
    const tabs = await open20Tabs(ctx, false)
    const base = await ctx.snapshot()

    // Extract safe serializable snapshot BEFORE detaching (URL, scroll, non-password forms — NO credentials/passwords)
    const snapshots = new Map()
    let totalSnapshotBytes = 0
    for (const t of tabs.slice(1)) {
      const snap = await ctx.evalJS(t.sessionId, `(() => {
        const forms = [];
        for (const el of document.querySelectorAll('input, textarea, [contenteditable="true"]')) {
          if (el.tagName === 'INPUT' && (el.type === 'password' || el.type === 'hidden')) continue;
          if (!el.id) continue;
          forms.push({ id: el.id, isCE: el.isContentEditable, val: el.isContentEditable ? el.textContent : el.value });
        }
        return { url: location.href, scrollY: window.scrollY, title: document.title, forms };
      })()`)
      const jsonStr = JSON.stringify(snap)
      totalSnapshotBytes += Buffer.byteLength(jsonStr, 'utf8')
      snapshots.set(t.url, snap)
    }

    // Detach CDP target sessions from all background tabs so kDevToolsOpen does NOT block discard
    for (const t of tabs.slice(1)) {
      await ctx.call('Target.detachFromTarget', { sessionId: t.sessionId })
    }
    await sleep(500)

    // Load extension SW right now (stays awake during discard & restore)
    const extS = await ctx.ensureExt()

    // K1a: Protected discard (exclude active tab 0 AND 4 dirty editor tabs -> 15 background tabs discarded)
    const protectedUrls = tabs.slice(1).filter(t => t.arch !== 'editor').map(t => t.url)
    const discA = await ctx.evalJS(extS, `self.discardByUrls(${JSON.stringify(protectedUrls)})`, true)
    await sleep(3000)
    const k1a = await ctx.snapshot()

    // K1b: Discard remaining 4 background editor tabs (all 19 background tabs discarded)
    const editorUrls = tabs.slice(1).filter(t => t.arch === 'editor').map(t => t.url)
    const discB = await ctx.evalJS(extS, `self.discardByUrls(${JSON.stringify(editorUrls)})`, true)
    await sleep(3000)
    const k1b = await ctx.snapshot()

    // Now test restore latency & state fidelity on 5 discarded tabs (1 of each archetype: idx 1..5)
    // K1 raw restore (tabs 1, 4, 5: spa, minimal, article) vs K2 snapshot-assisted restore (tab 2: editor, tab 5: article scroll)
    const extTabs = await ctx.evalJS(extS, `self.listTabs()`, true)
    const urlToExtId = new Map(extTabs.map(x => [x.url, x.id]))

    const restoreLatencies = []
    const restoreDetails = []
    for (const idx of [1, 2, 3, 4, 5]) {
      const t = tabs[idx]
      const extTabId = urlToExtId.get(t.url)
      if (!extTabId) throw new Error('Missing extTabId for ' + t.url)
      const res = await ctx.evalJS(extS, `self.activateAndAwait(${extTabId})`, true)
      restoreLatencies.push(res.ms)
      await sleep(150)
      // Re-attach to inspect native Chrome restore state BEFORE snapshot injection
      let target = null
      for (let w = 0; w < 30 && !target; w++) {
        const { targetInfos } = await ctx.call('Target.getTargets')
        target = targetInfos.find(x => x.type === 'page' && x.url === t.url && !x.attached)
        if (!target) await sleep(50)
      }
      if (!target) throw new Error('Missing restored target for ' + t.url)
      const { sessionId } = await ctx.call('Target.attachToTarget', { targetId: target.targetId, flatten: true })
      await ctx.call('Runtime.enable', {}, sessionId)
      for (let w = 0; w < 50; w++) {
        try { if (await ctx.evalJS(sessionId, 'window.rbReady === true')) break } catch {}
        await sleep(50)
      }
      const nativeState = await ctx.evalJS(sessionId, `({
        marker: window.rbUserMarker || null,
        spaTicks: window.__STORE__ ? window.__STORE__.ticks : null,
        notes: document.getElementById('notes') ? document.getElementById('notes').value : null,
        scrollY: Math.round(window.scrollY)
      })`)

      // Apply K2 snapshot restoration (scroll + safe form state) and time it
      const snap = snapshots.get(t.url)
      const tInj0 = performance.now()
      const afterSnap = await ctx.evalJS(sessionId, `((snap) => {
        window.scrollTo(0, snap.scrollY || 0);
        for (const f of snap.forms || []) {
          const el = document.getElementById(f.id);
          if (!el) continue;
          if (f.isCE) el.textContent = f.val;
          else { el.value = f.val; el.dispatchEvent(new Event('input', {bubbles:true})); }
        }
        return {
          notes: document.getElementById('notes') ? document.getElementById('notes').value : null,
          scrollY: Math.round(window.scrollY)
        };
      })(${JSON.stringify(snap)})`)
      const injectMs = performance.now() - tInj0

      restoreDetails.push({
        idx, arch: t.arch,
        reloadMs: +res.ms.toFixed(2),
        snapshotInjectMs: +injectMs.toFixed(2),
        nativeJsMarkerSurvived: nativeState.marker === `state-${idx}`,
        nativeFormSurvived: t.arch === 'editor' ? nativeState.notes === `Unsaved draft #${idx}` : null,
        k2FormRestored: t.arch === 'editor' ? afterSnap.notes === `Unsaved draft #${idx}` : null,
        nativeScrollY: nativeState.scrollY,
        k2ScrollY: afterSnap.scrollY,
      })
      await ctx.call('Target.detachFromTarget', { sessionId })
    }

    return {
      rep,
      base,
      k1a_discard_protected: k1a,
      k1b_discard_all_bg: k1b,
      k1a_discarded_ok: discA.filter(x => x.ok).length,
      k1b_discarded_ok: discA.filter(x => x.ok).length + discB.filter(x => x.ok).length,
      k1a_total_save_pct: +((1 - k1a.totalMiB / base.totalMiB) * 100).toFixed(2),
      k1a_renderer_save_pct: +((1 - k1a.rendererMiB / base.rendererMiB) * 100).toFixed(2),
      k1b_total_save_pct: +((1 - k1b.totalMiB / base.totalMiB) * 100).toFixed(2),
      k1b_renderer_save_pct: +((1 - k1b.rendererMiB / base.rendererMiB) * 100).toFixed(2),
      snapshotTotalBytes: totalSnapshotBytes,
      restoreP50Ms: +median(restoreLatencies).toFixed(2),
      restoreP95Ms: +percentile(restoreLatencies, 95).toFixed(2),
      restoreDetails,
    }
  } finally {
    await ctx.close()
  }
}

try {
  const freezeRuns = []
  const sameSiteRuns = []
  const discardRuns = []

  console.log(`Running Phase 0.1 Lifecycle Lab (n=${REPS} reps per arm, headed Chrome 158)...`)
  for (let r = 1; r <= REPS; r++) {
    const f = await runFreezeAndPurge(r)
    freezeRuns.push(f)
    console.log(`  [rep ${r}] E1_freeze: total ${f.e1_total_save_pct}% (rend ${f.e1_renderer_save_pct}%) | E2_purge: total ${f.e2_total_save_pct}% (rend ${f.e2_renderer_save_pct}%) | jsKept=${f.verification.jsStateKept}/${f.verification.bgTotal}`)

    const s = await runSameSiteConsolidation(r)
    sameSiteRuns.push(s)
    console.log(`  [rep ${r}] E3_same_site: def=${s.default_5sites_20tabs.totalMiB}M (${s.default_5sites_20tabs.rendererCount} rend) -> pps=${s.process_per_site_5sites_20tabs.totalMiB}M (${s.process_per_site_5sites_20tabs.rendererCount} rend) | total ${s.total_save_pct}% (rend ${s.renderer_save_pct}%)`)

    const d = await runNativeDiscardAndSnapshot(r)
    discardRuns.push(d)
    console.log(`  [rep ${r}] K1a_prot (${d.k1a_discarded_ok}/15): total ${d.k1a_total_save_pct}% (rend ${d.k1a_renderer_save_pct}%) | K1b_all (${d.k1b_discarded_ok}/19): total ${d.k1b_total_save_pct}% (rend ${d.k1b_renderer_save_pct}%) | restore p50=${d.restoreP50Ms}ms p95=${d.restoreP95Ms}ms`)
  }

  const summary = {
    timestamp: new Date().toISOString(),
    reps: REPS,
    medians: {
      E1_freeze_total_save_pct: +median(freezeRuns.map(x => x.e1_total_save_pct)).toFixed(2),
      E1_freeze_renderer_save_pct: +median(freezeRuns.map(x => x.e1_renderer_save_pct)).toFixed(2),
      E2_purge_total_save_pct: +median(freezeRuns.map(x => x.e2_total_save_pct)).toFixed(2),
      E2_purge_renderer_save_pct: +median(freezeRuns.map(x => x.e2_renderer_save_pct)).toFixed(2),
      E2_base_total_MiB: +median(freezeRuns.map(x => x.base.totalMiB)).toFixed(2),
      E2_after_total_MiB: +median(freezeRuns.map(x => x.e2_freeze_purge.totalMiB)).toFixed(2),
      E3_same_site_total_save_pct: +median(sameSiteRuns.map(x => x.total_save_pct)).toFixed(2),
      E3_same_site_renderer_save_pct: +median(sameSiteRuns.map(x => x.renderer_save_pct)).toFixed(2),
      K1a_protected_total_save_pct: +median(discardRuns.map(x => x.k1a_total_save_pct)).toFixed(2),
      K1a_protected_renderer_save_pct: +median(discardRuns.map(x => x.k1a_renderer_save_pct)).toFixed(2),
      K1b_all_bg_total_save_pct: +median(discardRuns.map(x => x.k1b_total_save_pct)).toFixed(2),
      K1b_all_bg_renderer_save_pct: +median(discardRuns.map(x => x.k1b_renderer_save_pct)).toFixed(2),
      K1_base_total_MiB: +median(discardRuns.map(x => x.base.totalMiB)).toFixed(2),
      K1a_after_total_MiB: +median(discardRuns.map(x => x.k1a_discard_protected.totalMiB)).toFixed(2),
      K1b_after_total_MiB: +median(discardRuns.map(x => x.k1b_discard_all_bg.totalMiB)).toFixed(2),
      K1_restore_p50_ms: +median(discardRuns.map(x => x.restoreP50Ms)).toFixed(2),
      K1_restore_p95_ms: +median(discardRuns.map(x => x.restoreP95Ms)).toFixed(2),
      K2_snapshot_bytes_19tabs: +median(discardRuns.map(x => x.snapshotTotalBytes)).toFixed(0),
    },
    freezeRuns,
    sameSiteRuns,
    discardRuns,
  }

  fs.mkdirSync(path.dirname(OUT_FILE), { recursive: true })
  fs.writeFileSync(OUT_FILE, JSON.stringify(summary, null, 2))
  console.log('\n=== MEDIAN SUMMARY (n=' + REPS + ') ===')
  console.log(JSON.stringify(summary.medians, null, 2))
} finally {
  srv.kill()
}
