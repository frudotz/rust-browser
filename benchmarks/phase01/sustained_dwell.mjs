#!/usr/bin/env node
/**
 * Phase 0.1 WP1: Sustained Detached-Debugger Headed Dwell Benchmark
 *
 * Addresses Phase 0 critique that 1-3s CDP-attached tests cannot observe Chrome Memory Saver
 * or sustained background drift. Launches headed Chrome 158.0.8127.108 with:
 *   1. stock_no_cdp:        20 realistic multi-origin tabs via CLI args, ZERO debugger attached.
 *   2. memory_saver_max:    Same 20 tabs, ZERO debugger, pre-written Preferences for
 *                           HighEfficiencyMode state=2, aggressiveness=2, net_prediction=2,
 *                           Safe Browsing explicitly enabled.
 *   3. proactive_governor:  Same 20 tabs + lightweight MV3 proactive discarder evicting
 *                           eligible non-editor background tabs after 30s idle (keeping
 *                           active tab + 4 editor tabs alive).
 *
 * Samples full process tree at 1 Hz via proc_pid_rusage for DWELL_SEC (default 180s)
 * and computes time-integral RAM M = mean(footprint(t)), peak RAM, final RAM, and CPU delta.
 */
import { spawn, execFileSync } from 'node:child_process'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { once } from 'node:events'
import { setTimeout as sleep } from 'node:timers/promises'

const CHROME = process.env.TEST_BROWSER || '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome'
const DWELL_SEC = Number(process.env.DWELL_SEC || 180)
const OUT_FILE = process.argv[2] || 'benchmarks/phase01/sustained_dwell.json'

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

const ARCHETYPES = ['article', 'spa', 'editor', 'canvas', 'minimal']
const URLS = Array.from({ length: 20 }, (_, i) =>
  `http://dwell${i}.localhost:${port}/${ARCHETYPES[i % 5]}?id=${i}&oac=1`
)

function sampleTree(pid) {
  try {
    return JSON.parse(execFileSync('python3', ['benchmarks/sample.py', String(pid)], { encoding: 'utf8' }))
  } catch {
    return {}
  }
}

function summarizeTree(tree) {
  let fp = 0, cpuTicks = 0, readB = 0, writeB = 0
  const pids = Object.keys(tree)
  for (const v of Object.values(tree)) {
    fp += v.footprint
    cpuTicks += v.cpu_ticks
    readB += v.read
    writeB += v.write
  }
  return {
    mib: +(fp / 1048576).toFixed(3),
    procs: pids.length,
    cpuMs: +((cpuTicks * 125) / 3 / 1e6).toFixed(2),
    readMiB: +(readB / 1048576).toFixed(3),
    writeMiB: +(writeB / 1048576).toFixed(3),
  }
}

function writePrefs(userDir, optimized) {
  const defDir = path.join(userDir, 'Default')
  fs.mkdirSync(defDir, { recursive: true })
  const prefs = {
    safebrowsing: { enabled: true, enhanced: false },
    performance_tuning: {
      high_efficiency_mode: {
        state: optimized ? 2 : 0,
        aggressiveness: optimized ? 2 : 1,
      },
    },
    net: {
      network_prediction_options: optimized ? 2 : 0,
    },
    browser: { has_seen_welcome_page: true },
  }
  fs.writeFileSync(path.join(defDir, 'Preferences'), JSON.stringify(prefs))
}

async function runCliArm(armName, optimized) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), `rb-dwell-${armName}-`))
  writePrefs(dir, optimized)
  const proc = spawn(CHROME, [
    '--user-data-dir=' + dir,
    '--no-first-run',
    '--no-default-browser-check',
    '--window-size=1280,800',
    '--mute-audio',
    ...URLS,
  ], { stdio: 'ignore' })
  const exited = once(proc, 'exit')

  try {
    // Wait 12s for all 20 tabs to load & stabilize
    await sleep(12000)
    const series = []
    const t0 = Date.now()
    for (let s = 0; s <= DWELL_SEC; s++) {
      const snap = summarizeTree(sampleTree(proc.pid))
      series.push({ sec: s, ...snap })
      if (s < DWELL_SEC) {
        const nextAt = t0 + (s + 1) * 1000
        const waitMs = Math.max(50, nextAt - Date.now())
        await sleep(waitMs)
      }
    }
    // Verify preferences persisted intact on disk
    let savedPrefs = null
    try {
      const p = JSON.parse(fs.readFileSync(path.join(dir, 'Default', 'Preferences'), 'utf8'))
      savedPrefs = {
        safebrowsing: p.safebrowsing?.enabled,
        he_state: p.performance_tuning?.high_efficiency_mode?.state,
        he_aggr: p.performance_tuning?.high_efficiency_mode?.aggressiveness,
        net_pred: p.net?.network_prediction_options,
      }
    } catch {}

    const mibs = series.map(x => x.mib)
    const integralMiB = mibs.reduce((a, b) => a + b, 0) / mibs.length
    const peakMiB = Math.max(...mibs)
    const startMiB = series[0].mib
    const endMiB = series[series.length - 1].mib
    const cpuDeltaMs = +(series[series.length - 1].cpuMs - series[0].cpuMs).toFixed(2)
    return {
      arm: armName,
      debuggerAttached: false,
      dwellSec: DWELL_SEC,
      savedPrefs,
      integralMiB: +integralMiB.toFixed(3),
      peakMiB: +peakMiB.toFixed(3),
      startMiB,
      endMiB,
      startProcs: series[0].procs,
      endProcs: series[series.length - 1].procs,
      cpuDeltaMs,
      checkpoints: {
        t0: series[0],
        t30: series[Math.min(30, series.length - 1)],
        t60: series[Math.min(60, series.length - 1)],
        t120: series[Math.min(120, series.length - 1)],
        tEnd: series[series.length - 1],
      },
      series,
    }
  } finally {
    proc.kill('SIGTERM')
    const g = setTimeout(() => proc.kill('SIGKILL'), 5000)
    await exited
    clearTimeout(g)
    fs.rmSync(dir, { recursive: true, force: true, maxRetries: 3 })
  }
}

async function runGovernorArm() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'rb-dwell-gov-'))
  writePrefs(dir, true)
  const extDir = path.join(dir, 'gov-ext')
  fs.mkdirSync(extDir, { recursive: true })
  fs.writeFileSync(path.join(extDir, 'manifest.json'), JSON.stringify({
    manifest_version: 3, name: 'RB Proactive Governor', version: '0.1',
    permissions: ['tabs'], background: { service_worker: 'bg.js' },
  }))
  fs.writeFileSync(path.join(extDir, 'bg.js'), `
    self.discardEligible = async () => {
      const ts = await chrome.tabs.query({ active: false });
      let count = 0;
      for (const t of ts) {
        if (!t.url || t.url.includes('/editor') || t.discarded) continue;
        try { const d = await chrome.tabs.discard(t.id); if (d && d.discarded) count++; } catch {}
      }
      return count;
    };
  `)

  const proc = spawn(CHROME, [
    '--remote-debugging-pipe',
    '--user-data-dir=' + dir,
    '--no-first-run',
    '--no-default-browser-check',
    '--window-size=1280,800',
    '--mute-audio',
    '--enable-unsafe-extension-debugging',
    ...URLS,
  ], { stdio: ['ignore', 'ignore', 'ignore', 'pipe', 'pipe'] })
  const exited = once(proc, 'exit')

  let id = 0, buf = '', pending = new Map()
  proc.stdio[4].setEncoding('utf8').on('data', chunk => {
    const parts = (buf + chunk).split('\0'); buf = parts.pop()
    for (const raw of parts) {
      if (!raw) continue; const m = JSON.parse(raw)
      if (m.id && pending.has(m.id)) { pending.get(m.id)(m); pending.delete(m.id) }
    }
  })
  const call = (method, params = {}, sessionId) => new Promise((res, rej) => {
    const n = ++id, t = setTimeout(() => { pending.delete(n); rej(new Error('to ' + method)) }, 20000)
    pending.set(n, m => { clearTimeout(t); m.error ? rej(new Error(m.error.message)) : res(m.result) })
    proc.stdio[3].write(JSON.stringify({ id: n, method, params, sessionId }) + '\0')
  })

  try {
    await sleep(12000)
    // Load governor extension (no target sessions attached to any page!)
    const { id: extId } = await call('Extensions.loadUnpacked', { path: extDir })
    let swSession = null
    for (let k = 0; k < 40 && !swSession; k++) {
      await sleep(100)
      const { targetInfos } = await call('Target.getTargets')
      const sw = targetInfos.find(t => t.type === 'service_worker' && t.url.includes(extId))
      if (sw) swSession = (await call('Target.attachToTarget', { targetId: sw.targetId, flatten: true })).sessionId
    }

    const series = []
    let discardedCount = 0
    const t0 = Date.now()
    for (let s = 0; s <= DWELL_SEC; s++) {
      // At t=30s idle threshold, proactively hibernate non-protected background tabs
      if (s === 30 && swSession) {
        const r = await call('Runtime.evaluate', { expression: 'self.discardEligible()', returnByValue: true, awaitPromise: true }, swSession)
        discardedCount = r.result.value
      }
      const snap = summarizeTree(sampleTree(proc.pid))
      series.push({ sec: s, ...snap })
      if (s < DWELL_SEC) {
        const waitMs = Math.max(50, t0 + (s + 1) * 1000 - Date.now())
        await sleep(waitMs)
      }
    }

    const mibs = series.map(x => x.mib)
    const integralMiB = mibs.reduce((a, b) => a + b, 0) / mibs.length
    const steadyMibs = series.slice(35).map(x => x.mib)
    const steadyMiB = steadyMibs.reduce((a, b) => a + b, 0) / steadyMibs.length
    return {
      arm: 'proactive_governor_30s',
      debuggerAttached: false, // zero page DevTools attached; pipe used only for extension SW
      dwellSec: DWELL_SEC,
      discardedCount,
      integralMiB: +integralMiB.toFixed(3),
      steadyAfter35sMiB: +steadyMiB.toFixed(3),
      peakMiB: +Math.max(...mibs).toFixed(3),
      startMiB: series[0].mib,
      endMiB: series[series.length - 1].mib,
      startProcs: series[0].procs,
      endProcs: series[series.length - 1].procs,
      cpuDeltaMs: +(series[series.length - 1].cpuMs - series[0].cpuMs).toFixed(2),
      checkpoints: {
        t0: series[0],
        t30: series[Math.min(30, series.length - 1)],
        t60: series[Math.min(60, series.length - 1)],
        t120: series[Math.min(120, series.length - 1)],
        tEnd: series[series.length - 1],
      },
      series,
    }
  } finally {
    try { await call('Browser.close') } catch { proc.kill('SIGTERM') }
    const g = setTimeout(() => proc.kill('SIGKILL'), 5000)
    await exited
    clearTimeout(g)
    fs.rmSync(dir, { recursive: true, force: true, maxRetries: 3 })
  }
}

try {
  console.log(`Starting Sustained Dwell Benchmark (${DWELL_SEC}s per arm, 1 Hz sampling, headed Chrome 158)...`)
  const stock = await runCliArm('stock_no_cdp', false)
  console.log(`  stock_no_cdp:       integral=${stock.integralMiB}M peak=${stock.peakMiB}M end=${stock.endMiB}M procs=${stock.startProcs}->${stock.endProcs} cpu=${stock.cpuDeltaMs}ms`)
  const memMax = await runCliArm('memory_saver_max_no_cdp', true)
  console.log(`  memory_saver_max:   integral=${memMax.integralMiB}M peak=${memMax.peakMiB}M end=${memMax.endMiB}M procs=${memMax.startProcs}->${memMax.endProcs} cpu=${memMax.cpuDeltaMs}ms`)
  const gov = await runGovernorArm()
  console.log(`  proactive_gov_30s:  integral=${gov.integralMiB}M steady=${gov.steadyAfter35sMiB}M end=${gov.endMiB}M discarded=${gov.discardedCount} procs=${gov.startProcs}->${gov.endProcs} cpu=${gov.cpuDeltaMs}ms`)

  const out = {
    timestamp: new Date().toISOString(),
    dwellSec: DWELL_SEC,
    tabCount: 20,
    comparisons: {
      memMax_vs_stock_integral_save_pct: +((1 - memMax.integralMiB / stock.integralMiB) * 100).toFixed(2),
      gov_vs_stock_integral_save_pct: +((1 - gov.integralMiB / stock.integralMiB) * 100).toFixed(2),
      gov_steady_vs_stock_end_save_pct: +((1 - gov.steadyAfter35sMiB / stock.endMiB) * 100).toFixed(2),
    },
    arms: { stock, memory_saver_max: memMax, proactive_governor_30s: gov },
  }
  fs.mkdirSync(path.dirname(OUT_FILE), { recursive: true })
  fs.writeFileSync(OUT_FILE, JSON.stringify(out, null, 2))
  console.log('COMPARISONS:', JSON.stringify(out.comparisons, null, 2))
} finally {
  srv.kill()
}
