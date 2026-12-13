#!/usr/bin/env node
/**
 * Deep Chromium 158 Renderer Memory Profiler (Phase 0.1 WP2)
 *
 * Profiles 5 web app archetypes (minimal, article, spa, editor, canvas) under
 * Origin-Agent-Cluster isolation, collecting:
 *   1. proc_pid_rusage physical footprint (matching Phase 0 sample.py)
 *   2. macOS `/usr/bin/footprint -j` kernel VM category breakdown (dirty/compressed/reclaimable)
 *   3. CDP Performance.getMetrics (JSHeapUsed/Total, Nodes, LayoutObjects)
 *   4. CDP Tracing `disabled-by-default-memory-infra` (V8, PartitionAlloc, BlinkGC/Oilpan, cc, Skia, Discardable)
 *   5. Active vs Hidden (after 5s background dwell) delta per archetype
 */
import { spawn, execFileSync } from 'node:child_process'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { once } from 'node:events'
import { setTimeout as sleep } from 'node:timers/promises'

const CHROME = process.env.TEST_BROWSER || '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome'
const HEADED = process.env.HEADED === '1'
const OUT_PATH = process.argv[2] || 'benchmarks/phase01/renderer_profile.json'

// Start deterministic local multi-origin server
const srv = spawn('python3', ['benchmarks/phase01/webapp_server.py', '0'], { stdio: ['ignore', 'pipe', 'pipe'] })
const port = await new Promise((resolve, reject) => {
  let buf = ''
  srv.stdout.setEncoding('utf8').on('data', d => {
    buf += d
    const m = buf.match(/READY (\d+)/)
    if (m) resolve(Number(m[1]))
  })
  srv.stderr.setEncoding('utf8').on('data', d => process.stderr.write('[srv] ' + d))
  srv.on('exit', c => reject(new Error('server exited ' + c)))
})

const userDir = fs.mkdtempSync(path.join(os.tmpdir(), 'rb-p01-prof-'))
const args = [
  ...(HEADED ? [] : ['--headless=new']),
  '--remote-debugging-pipe',
  '--user-data-dir=' + userDir,
  '--no-first-run',
  '--no-default-browser-check',
  '--window-size=1280,800',
  '--mute-audio',
  'about:blank',
]
const browser = spawn(CHROME, args, { stdio: ['ignore', 'ignore', 'ignore', 'pipe', 'pipe'] })
const exited = once(browser, 'exit')

let id = 0
let buf = ''
const pending = new Map()
let traceEvents = []
let traceCompleteResolve = null

browser.stdio[4].setEncoding('utf8').on('data', chunk => {
  const parts = (buf + chunk).split('\0')
  buf = parts.pop()
  for (const raw of parts) {
    if (!raw) continue
    const msg = JSON.parse(raw)
    if (msg.method === 'Tracing.dataCollected') {
      for (const ev of msg.params.value) traceEvents.push(ev)
    } else if (msg.method === 'Tracing.tracingComplete') {
      traceCompleteResolve?.()
      traceCompleteResolve = null
    }
    if (msg.id && pending.has(msg.id)) {
      pending.get(msg.id)(msg)
      pending.delete(msg.id)
    }
  }
})

function call(method, params = {}, sessionId) {
  return new Promise((resolve, reject) => {
    if (browser.exitCode !== null || browser.signalCode) return reject(new Error('browser exited'))
    const n = ++id
    const t = setTimeout(() => { pending.delete(n); reject(new Error('timeout ' + method)) }, 30000)
    pending.set(n, m => {
      clearTimeout(t)
      if (m.error) reject(new Error(method + ': ' + m.error.message))
      else resolve(m.result)
    })
    browser.stdio[3].write(JSON.stringify({ id: n, method, params, sessionId }) + '\0')
  })
}

async function evalJS(sessionId, expression) {
  const r = await call('Runtime.evaluate', { expression, returnByValue: true }, sessionId)
  if (r.exceptionDetails) throw new Error('eval error: ' + JSON.stringify(r.exceptionDetails))
  return r.result.value
}

function rusageTree() {
  return JSON.parse(execFileSync('python3', ['benchmarks/sample.py', String(browser.pid)], { encoding: 'utf8' }))
}

function macFootprint(pids) {
  const tmpJson = path.join(userDir, `fp-${Date.now()}-${Math.random().toString(36).slice(2)}.json`)
  const pArgs = ['-j', tmpJson, ...pids.flatMap(p => ['-p', String(p)])]
  try {
    execFileSync('/usr/bin/footprint', pArgs, { stdio: 'ignore', timeout: 20000 })
    const raw = JSON.parse(fs.readFileSync(tmpJson, 'utf8'))
    fs.rmSync(tmpJson, { force: true })
    const out = {}
    for (const proc of raw.processes || []) {
      const cats = {}
      for (const [k, v] of Object.entries(proc.categories || {})) {
        cats[k] = {
          footprint: v.footprint || 0,
          dirty: v.dirty || 0,
          clean: v.clean || 0,
          reclaimable: v.reclaimable || 0,
          swapped: v.swapped || 0,
        }
      }
      out[proc.pid] = {
        name: proc.name,
        footprint: proc.footprint || 0,
        categories: cats,
      }
    }
    return out
  } catch (e) {
    return { error: String(e) }
  }
}

async function captureMemoryInfra(tabs) {
  traceEvents = []
  await call('Tracing.start', {
    categories: 'blink.user_timing,disabled-by-default-memory-infra',
    transferMode: 'ReportEvents',
  })
  // Mark each tab to map tab -> PID accurately
  await Promise.all(tabs.map((t, i) => evalJS(t.sessionId, `performance.mark('RB-PROF-${i}'); void 0`)))
  // Trigger detailed memory dump across all Chromium processes
  try {
    await call('Tracing.requestMemoryDump', { deterministic: false, levelOfDetail: 'detailed' })
  } catch {
    await call('Tracing.requestMemoryDump', { deterministic: false })
  }
  const done = new Promise(r => { traceCompleteResolve = r })
  await call('Tracing.end')
  await Promise.race([done, sleep(10000)])

  const tabToPid = {}
  const memInfra = {} // pid -> allocator summary bytes
  for (const ev of traceEvents) {
    if (ev.cat === 'blink.user_timing' && ev.name?.startsWith('RB-PROF-')) {
      tabToPid[Number(ev.name.slice(8))] = ev.pid
    }
    if (ev.ph === 'v' && ev.args?.dumps?.allocators) {
      const allocs = ev.args.dumps.allocators
      const summary = {}
      const pick = (key) => {
        const a = allocs[key]
        if (!a?.attrs) return null
        const sz = a.attrs.effective_size?.value ?? a.attrs.size?.value
        return sz ? parseInt(sz, 16) : null
      }
      // Capture top-level & key subsystem allocators
      for (const key of Object.keys(allocs)) {
        const depth = key.split('/').length
        if (
          depth <= 2 ||
          key.startsWith('v8/main/heap') ||
          key.startsWith('v8/main/malloc') ||
          key.startsWith('blink_gc/main') ||
          key.startsWith('partition_alloc/partitions') ||
          key.startsWith('cc/tile_memory') ||
          key.startsWith('skia/') ||
          key.startsWith('discardable') ||
          key.startsWith('malloc')
        ) {
          const val = pick(key)
          if (val !== null && val > 0) summary[key] = val
        }
      }
      if (Object.keys(summary).length > 0) {
        memInfra[ev.pid] = summary
      }
    }
  }
  return { tabToPid, memInfra }
}

async function getPerfMetrics(sessionId) {
  await call('Performance.enable', {}, sessionId)
  const { metrics } = await call('Performance.getMetrics', {}, sessionId)
  const map = {}
  for (const m of metrics) map[m.name] = m.value
  return {
    JSHeapUsedSize: map.JSHeapUsedSize || 0,
    JSHeapTotalSize: map.JSHeapTotalSize || 0,
    Nodes: map.Nodes || 0,
    Documents: map.Documents || 0,
    LayoutObjects: map.LayoutObjects || 0,
    JSEventListeners: map.JSEventListeners || 0,
  }
}

try {
  const ver = await call('Browser.getVersion')
  const archetypes = [
    { name: 'minimal', path: '/minimal' },
    { name: 'article', path: '/article' },
    { name: 'spa', path: '/spa' },
    { name: 'editor', path: '/editor' },
    { name: 'canvas', path: '/canvas' },
  ]

  // Open 1 tab of each archetype on distinct *.localhost origins (with Origin-Agent-Cluster: ?1)
  // Plus 15 more mixed tabs (3 of each archetype) = 20 total tabs to measure realistic scaling too!
  const specs = []
  for (let i = 0; i < 20; i++) {
    const a = archetypes[i % archetypes.length]
    specs.push({
      idx: i,
      archetype: a.name,
      url: `http://site${i}.localhost:${port}${a.path}?id=${i}`,
    })
  }

  const tabs = []
  for (const sp of specs) {
    const { targetId } = await call('Target.createTarget', { url: 'about:blank', background: sp.idx > 0 })
    const { sessionId } = await call('Target.attachToTarget', { targetId, flatten: true })
    await call('Page.navigate', { url: sp.url }, sessionId)
    let ready = false
    for (let k = 0; k < 150 && !ready; k++) {
      await sleep(30)
      try { ready = await evalJS(sessionId, 'window.rbReady === true') } catch {}
    }
    if (!ready) throw new Error('Tab failed to load: ' + sp.url)
    // Wait for images on article/canvas
    await evalJS(sessionId, `Promise.all(Array.from(document.images).map(i => i.complete ? 0 : new Promise(r => { i.onload = i.onerror = r })))`)
    if (sp.archetype === 'editor') {
      // Simulate real user interaction in editor
      await evalJS(sessionId, `const t=document.getElementById('notes'); t.focus(); t.value += ' Unsaved user edit!'; t.dispatchEvent(new Event('input', {bubbles:true}));`)
    }
    tabs.push({ ...sp, targetId, sessionId })
  }

  // Activate tab 0 (minimal), then capture Stage A (each archetype's first tab activated briefly so we see active cost, then hidden)
  const activeMeasurements = {}
  for (let i = 0; i < 5; i++) {
    const t = tabs[i]
    await call('Target.activateTarget', { targetId: t.targetId })
    await sleep(1200)
    const { processInfo } = await call('SystemInfo.getProcessInfo')
    const rusage = rusageTree()
    const { tabToPid, memInfra } = await captureMemoryInfra(tabs)
    const pid = tabToPid[i]
    const fp = pid ? macFootprint([pid]) : {}
    const perf = await getPerfMetrics(t.sessionId)
    activeMeasurements[t.archetype] = {
      tabIdx: i,
      pid,
      physFootprintMiB: rusage[pid] ? +(rusage[pid].footprint / 1048576).toFixed(3) : null,
      macFootprint: fp[pid] || null,
      perfMetrics: perf,
      memInfra: memInfra[pid] || null,
    }
  }

  // Activate tab 0 (minimal) and let tabs 1..19 stay hidden for 8 seconds
  await call('Target.activateTarget', { targetId: tabs[0].targetId })
  await sleep(8000)

  const { processInfo } = await call('SystemInfo.getProcessInfo')
  const roleMap = Object.fromEntries(processInfo.map(p => [p.id, p.type]))
  const rusage = rusageTree()
  const { tabToPid, memInfra } = await captureMemoryInfra(tabs)
  const allPids = Object.keys(rusage).map(Number)
  const fpAll = macFootprint(allPids)

  const perfAll = {}
  for (const t of tabs) {
    perfAll[t.idx] = await getPerfMetrics(t.sessionId)
  }

  // Verify Site Isolation: how many distinct PIDs for 20 origins?
  const distinctRendererPids = new Set(Object.values(tabToPid))

  const result = {
    timestamp: new Date().toISOString(),
    chromeVersion: ver.product,
    headed: HEADED,
    tabCount: tabs.length,
    distinctTabRendererPids: distinctRendererPids.size,
    tabToPid,
    processRoles: roleMap,
    rusage,
    macFootprint: fpAll,
    memInfra,
    perfMetrics: perfAll,
    activeMeasurements,
    tabs: tabs.map(({ idx, archetype, url }) => ({ idx, archetype, url })),
  }

  fs.mkdirSync(path.dirname(OUT_PATH), { recursive: true })
  fs.writeFileSync(OUT_PATH, JSON.stringify(result, null, 2))

  // Print concise human summary
  const totalMiB = Object.values(rusage).reduce((s, p) => s + p.footprint, 0) / 1048576
  console.log(`Chrome: ${ver.product} (${HEADED ? 'headed' : 'headless'})`)
  console.log(`20 tabs across 20 *.localhost origins (OAC:?1) -> ${distinctRendererPids.size} distinct renderer PIDs`)
  console.log(`Total tree phys_footprint: ${totalMiB.toFixed(2)} MiB across ${allPids.length} processes`)
  for (const a of archetypes) {
    const tList = tabs.filter(t => t.archetype === a.name)
    const pids = tList.map(t => tabToPid[t.idx]).filter(Boolean)
    const mibs = pids.map(p => (rusage[p]?.footprint || 0) / 1048576)
    const avg = mibs.reduce((s, x) => s + x, 0) / mibs.length
    const act = activeMeasurements[a.name]
    const infra = memInfra[pids[0]] || {}
    const v8 = ((infra['v8'] || 0) / 1048576).toFixed(2)
    const pa = ((infra['partition_alloc'] || 0) / 1048576).toFixed(2)
    const oilpan = ((infra['blink_gc'] || 0) / 1048576).toFixed(2)
    const cc = ((infra['cc'] || 0) / 1048576).toFixed(2)
    const skia = ((infra['skia'] || 0) / 1048576).toFixed(2)
    const malloc = ((infra['malloc'] || 0) / 1048576).toFixed(2)
    console.log(
      `  ${a.name.padEnd(8)} | active=${String(act.physFootprintMiB).padStart(6)} MiB | bg_avg=${avg.toFixed(2).padStart(6)} MiB | ` +
      `v8=${v8} pa=${pa} oilpan=${oilpan} cc=${cc} skia=${skia} malloc=${malloc} MiB`
    )
  }
} finally {
  if (browser.exitCode === null) { try { await call('Browser.close') } catch { browser.kill() } }
  const guard = setTimeout(() => browser.kill('SIGKILL'), 5000)
  await exited
  clearTimeout(guard)
  srv.kill()
  fs.rmSync(userDir, { recursive: true, force: true, maxRetries: 3 })
}
