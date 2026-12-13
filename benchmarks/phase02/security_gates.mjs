#!/usr/bin/env node
/**
 * Phase 0.2 WP-D Security Verification Gates:
 *   S1: Hardened K2 Snapshot Protocol + Automated Adversarial Secret-Leak & Redirect Tests
 *   S2: E3 (--process-per-site) Cross-Site Iframe Isolation, OAC/COOP & Crash Blast-Radius Tests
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
const OUT_FILE = 'benchmarks/phase02/security_gates_results.json'

// ---------------- Local multi-site test server (localhost vs 127.0.0.1 = TRUE cross-site!) ----------------
let port = 0
const server = http.createServer((req, res) => {
  const url = new URL(req.url, `http://${req.headers.host}`)
  const oac = url.searchParams.get('oac') === '1'
  const coop = url.searchParams.get('coop') === '1'
  const headers = { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' }
  if (oac) headers['Origin-Agent-Cluster'] = '?1'
  if (coop) headers['Cross-Origin-Opener-Policy'] = 'same-origin'

  if (url.pathname === '/k2-adversarial') {
    res.writeHead(200, headers)
    res.end(`<!doctype html><html><head><title>Account OTP=994821 Private</title></head><body>
      <form id="f">
        <input id="pw" type="password" value="SuperSecretPass!123">
        <input id="csrf" type="hidden" name="csrf_token" value="CSRF_SECRET_999">
        <input id="otp" type="text" autocomplete="one-time-code" name="otp" value="482910">
        <input id="cc" type="text" autocomplete="cc-number" name="cardnumber" value="4111-1111-1111-4242">
        <input id="email_plain" type="text" name="email" value="private@secret.local">
        <textarea id="draft-note" data-rb-allow-snapshot="1">Initial</textarea>
      </form>
      <div id="ce-secret" contenteditable="true">Private medical note</div>
      <script>window.rbReady=true;</script>
    </body></html>`)
    return
  }

  if (url.pathname === '/k2-redirected') {
    res.writeHead(200, headers)
    res.end(`<!doctype html><html><head><title>Different Doc</title></head><body>
      <textarea id="draft-note" data-rb-allow-snapshot="1">TargetDocShouldStayClean</textarea>
      <script>window.rbReady=true;</script>
    </body></html>`)
    return
  }

  if (url.pathname === '/cross-parent') {
    // True cross-site iframe: parent on http://sitea.localhost, iframe on http://127.0.0.1!
    const tag = url.searchParams.get('tag') || 'p0'
    res.writeHead(200, headers)
    res.end(`<!doctype html><html><body>
      <h1 id="tag">${tag}</h1>
      <iframe id="xframe" src="http://127.0.0.1:${port}/cross-child?tag=${tag}_child"></iframe>
      <script>window.rbTag='${tag}'; window.rbReady=true;</script>
    </body></html>`)
    return
  }

  if (url.pathname === '/cross-child') {
    const tag = url.searchParams.get('tag') || 'c0'
    res.writeHead(200, headers)
    res.end(`<!doctype html><html><body>
      <p id="ctag">${tag}</p>
      <script>window.rbTag='${tag}'; window.rbReady=true;</script>
    </body></html>`)
    return
  }

  if (url.pathname === '/simple') {
    const tag = url.searchParams.get('tag') || 's0'
    res.writeHead(200, headers)
    res.end(`<!doctype html><html><body><h1 id="tag">${tag}</h1><script>window.rbTag='${tag}'; window.rbReady=true;</script></body></html>`)
    return
  }

  res.writeHead(404)
  res.end('not found')
})

await new Promise(r => server.listen(0, '127.0.0.1', r))
port = server.address().port

async function launchChrome(extraArgs = []) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'rb-sec-'))
  const proc = spawn(CHROME, [
    '--remote-debugging-pipe', '--user-data-dir=' + dir, '--no-first-run', '--no-default-browser-check',
    '--window-size=1280,800', '--mute-audio', ...extraArgs, 'about:blank',
  ], { stdio: ['ignore', 'ignore', 'ignore', 'pipe', 'pipe'] })
  const exited = once(proc, 'exit')
  let id = 0, buf = ''
  const pending = new Map()
  let traceEvents = [], traceDone = null
  proc.stdio[4].setEncoding('utf8').on('data', chunk => {
    const parts = (buf + chunk).split('\0'); buf = parts.pop()
    for (const raw of parts) {
      if (!raw) continue
      const msg = JSON.parse(raw)
      if (msg.method === 'Tracing.dataCollected') traceEvents.push(...msg.params.value)
      else if (msg.method === 'Tracing.tracingComplete') { traceDone?.(); traceDone = null }
      if (msg.id && pending.has(msg.id)) { pending.get(msg.id)(msg); pending.delete(msg.id) }
    }
  })
  const call = (method, params = {}, sessionId) => new Promise((res, rej) => {
    const n = ++id, t = setTimeout(() => { pending.delete(n); rej(new Error('to ' + method)) }, 20000)
    pending.set(n, m => { clearTimeout(t); m.error ? rej(new Error(method + ': ' + m.error.message)) : res(m.result) })
    proc.stdio[3].write(JSON.stringify({ id: n, method, params, sessionId }) + '\0')
  })
  const evalJS = async (sessionId, expression) => {
    const r = await call('Runtime.evaluate', { expression, returnByValue: true }, sessionId)
    if (r.exceptionDetails) throw new Error('eval: ' + JSON.stringify(r.exceptionDetails))
    return r.result.value
  }
  const traceMarks = async (fn) => {
    traceEvents = []
    await call('Tracing.start', { categories: 'blink.user_timing', transferMode: 'ReportEvents' })
    await fn()
    const done = new Promise(r => { traceDone = r })
    await call('Tracing.end')
    await Promise.race([done, sleep(5000)])
    const map = {}
    for (const ev of traceEvents) {
      if (ev.cat === 'blink.user_timing' && ev.name?.startsWith('RB-M-')) {
        map[ev.name.slice(5)] = ev.pid
      }
    }
    return map
  }
  const close = async () => {
    if (proc.exitCode === null) { try { await call('Browser.close') } catch { proc.kill() } }
    const g = setTimeout(() => proc.kill('SIGKILL'), 4000)
    await exited; clearTimeout(g)
    fs.rmSync(dir, { recursive: true, force: true })
  }
  return { proc, call, evalJS, traceMarks, close }
}

// =========================================================================
// GATE S1: Hardened K2 Snapshot Protocol + Negative Secret-Leak Suite
// =========================================================================
class HardenedK2Store {
  constructor() {
    this.enabledByDefault = false
    this.key = crypto.randomBytes(32) // ephemeral per-session AES-256-GCM key
    this.records = new Map()          // key = `${sessionId}:${tabId}`
  }

  static sanitizeUrl(rawUrl) {
    // Strip query string, fragment, and credentials so bearer/OTP query tokens NEVER persist!
    const u = new URL(rawUrl)
    return `${u.origin}${u.pathname}`
  }

  capture({ optInEnabled, sessionId, tabId, rawUrl, docVersionHash, scrollY, candidateFields, ttlMs = 60000 }) {
    if (!optInEnabled) return { stored: false, reason: 'default_off' }
    const origin = new URL(rawUrl).origin
    const safeUrl = HardenedK2Store.sanitizeUrl(rawUrl)

    // Strict allowlist: ONLY explicit opt-in non-sensitive textarea/text fields with NO secret indicators
    const DENIED_TYPES = new Set(['password', 'hidden', 'email', 'tel'])
    const DENIED_AUTOCOMPLETE = /(password|one-time-code|cc-|credit|cvc|ssn|token|secret)/i
    const DENIED_NAME = /(pass|pwd|otp|token|csrf|secret|card|cvv|ssn|auth|key|email)/i

    const safeFields = []
    for (const f of candidateFields) {
      if (!f.explicitOptIn) continue
      if (f.isContentEditable) continue // never capture arbitrary contenteditable (private notes/docs)
      if (DENIED_TYPES.has((f.type || '').toLowerCase())) continue
      if (DENIED_AUTOCOMPLETE.test(f.autocomplete || '')) continue
      if (DENIED_NAME.test((f.name || '') + ' ' + (f.id || ''))) continue
      if (typeof f.val !== 'string' || f.val.length > 4096) continue
      safeFields.push({ id: f.id, val: f.val })
    }

    // Notice: document.title is EXCLUDED (titles frequently leak OTPs/emails/subjects!)
    const payload = JSON.stringify({
      sessionId, tabId, origin, safeUrl, docVersionHash, scrollY, fields: safeFields,
    })
    const iv = crypto.randomBytes(12)
    const cipher = crypto.createCipheriv('aes-256-gcm', this.key, iv)
    const enc = Buffer.concat([cipher.update(payload, 'utf8'), cipher.final()])
    const tag = cipher.getAuthTag()

    const recKey = `${sessionId}:${tabId}`
    this.records.set(recKey, {
      iv, tag, enc, origin, docVersionHash, expiresAt: Date.now() + ttlMs,
    })
    return { stored: true, plaintextForAuditOnly: payload, ciphertextBytes: enc.length }
  }

  restore({ sessionId, tabId, currentUrl, currentDocVersionHash }) {
    const recKey = `${sessionId}:${tabId}`
    const rec = this.records.get(recKey)
    if (!rec) return { allowed: false, reason: 'not_found' }
    if (Date.now() > rec.expiresAt) {
      this.zeroize(recKey)
      return { allowed: false, reason: 'ttl_expired' }
    }
    const curOrigin = new URL(currentUrl).origin
    const curSafeUrl = HardenedK2Store.sanitizeUrl(currentUrl)
    if (curOrigin !== rec.origin) return { allowed: false, reason: 'origin_mismatch' }
    if (currentDocVersionHash !== rec.docVersionHash) return { allowed: false, reason: 'doc_version_mismatch' }

    const decipher = crypto.createDecipheriv('aes-256-gcm', this.key, rec.iv)
    decipher.setAuthTag(rec.tag)
    const dec = Buffer.concat([decipher.update(rec.enc), decipher.final()]).toString('utf8')
    const data = JSON.parse(dec)
    if (data.safeUrl !== curSafeUrl || data.sessionId !== sessionId || data.tabId !== tabId) {
      return { allowed: false, reason: 'binding_mismatch' }
    }
    return { allowed: true, data }
  }

  zeroize(recKey) {
    const rec = this.records.get(recKey)
    if (rec) {
      rec.enc.fill(0)
      rec.iv.fill(0)
      rec.tag.fill(0)
      this.records.delete(recKey)
    }
  }
}

async function runGateS1() {
  const ctx = await launchChrome()
  try {
    const urlWithSecrets = `http://k2site.localhost:${port}/k2-adversarial?token=BEARER_SECRET_777#api_key=HASH_SECRET_888`
    const { targetId } = await ctx.call('Target.createTarget', { url: 'about:blank' })
    const { sessionId } = await ctx.call('Target.attachToTarget', { targetId, flatten: true })
    await ctx.call('Page.navigate', { url: urlWithSecrets }, sessionId)
    for (let k = 0; k < 80; k++) {
      await sleep(25)
      try { if (await ctx.evalJS(sessionId, 'window.rbReady===true')) break } catch {}
    }
    // User types legitimate opt-in draft
    await ctx.evalJS(sessionId, `document.getElementById('draft-note').value = 'Legitimate user draft text'; window.scrollTo(0, 140);`)

    // Extract candidate fields + docVersionHash (hash of structural DOM ids/form names, not user values)
    const extracted = await ctx.evalJS(sessionId, `(() => {
      const fields = Array.from(document.querySelectorAll('input, textarea, [contenteditable="true"]')).map(el => ({
        id: el.id || '',
        name: el.getAttribute('name') || '',
        type: el.getAttribute('type') || '',
        autocomplete: el.getAttribute('autocomplete') || '',
        isContentEditable: el.isContentEditable,
        explicitOptIn: el.getAttribute('data-rb-allow-snapshot') === '1',
        val: el.isContentEditable ? el.textContent : el.value
      }));
      const docSig = Array.from(document.querySelectorAll('form, input, textarea')).map(e => e.tagName + ':' + e.id).join('|');
      return { url: location.href, scrollY: window.scrollY, docSig, fields };
    })()`)
    const docHash = crypto.createHash('sha256').update(extracted.docSig).digest('hex').slice(0, 16)

    const store = new HardenedK2Store()
    // Test 1: Default OFF blocks capture
    const tDefaultOff = store.capture({
      optInEnabled: store.enabledByDefault, sessionId: 'sess-A', tabId: 'tab-1',
      rawUrl: extracted.url, docVersionHash: docHash, scrollY: extracted.scrollY, candidateFields: extracted.fields,
    })

    // Test 2: Opt-in capture with adversarial secrets present
    const tCapture = store.capture({
      optInEnabled: true, sessionId: 'sess-A', tabId: 'tab-1',
      rawUrl: extracted.url, docVersionHash: docHash, scrollY: extracted.scrollY, candidateFields: extracted.fields, ttlMs: 5000,
    })
    const secrets = [
      'SuperSecretPass!123',   // password
      'CSRF_SECRET_999',       // hidden CSRF
      '482910',                // OTP autocomplete=one-time-code
      '4111-1111-1111-4242',   // credit card
      'private@secret.local',  // email
      'Private medical note',  // contenteditable
      'BEARER_SECRET_777',     // URL query token
      'HASH_SECRET_888',       // URL hash token
      '994821',                // OTP in document.title
    ]
    const leaked = secrets.filter(s => tCapture.plaintextForAuditOnly.includes(s))

    // Test 3: Cross-origin redirect MUST reject restore
    const tCrossOrigin = store.restore({
      sessionId: 'sess-A', tabId: 'tab-1',
      currentUrl: `http://evil.localhost:${port}/k2-adversarial`, currentDocVersionHash: docHash,
    })
    // Test 4: Same-origin path redirect / doc version mismatch MUST reject restore
    const tRedirectPath = store.restore({
      sessionId: 'sess-A', tabId: 'tab-1',
      currentUrl: `http://k2site.localhost:${port}/k2-redirected`, currentDocVersionHash: 'different_hash_00',
    })
    // Test 5: Different session or duplicate tab ID MUST reject restore
    const tWrongSession = store.restore({
      sessionId: 'sess-B', tabId: 'tab-1',
      currentUrl: urlWithSecrets, currentDocVersionHash: docHash,
    })
    const tWrongTab = store.restore({
      sessionId: 'sess-A', tabId: 'tab-2',
      currentUrl: urlWithSecrets, currentDocVersionHash: docHash,
    })
    // Test 6: Valid restore succeeds & returns ONLY allowlisted draft
    const tValid = store.restore({
      sessionId: 'sess-A', tabId: 'tab-1',
      currentUrl: urlWithSecrets, currentDocVersionHash: docHash,
    })
    // Test 7: TTL expiry zeroizes ciphertext
    store.capture({
      optInEnabled: true, sessionId: 'sess-A', tabId: 'tab-ttl',
      rawUrl: extracted.url, docVersionHash: docHash, scrollY: 0, candidateFields: extracted.fields, ttlMs: 50,
    })
    await sleep(80)
    const tTtl = store.restore({
      sessionId: 'sess-A', tabId: 'tab-ttl',
      currentUrl: urlWithSecrets, currentDocVersionHash: docHash,
    })

    const passed = (
      tDefaultOff.stored === false &&
      leaked.length === 0 &&
      tCrossOrigin.allowed === false &&
      tRedirectPath.allowed === false &&
      tWrongSession.allowed === false &&
      tWrongTab.allowed === false &&
      tValid.allowed === true &&
      tValid.data.fields.length === 1 &&
      tValid.data.fields[0].val === 'Legitimate user draft text' &&
      tTtl.allowed === false && tTtl.reason === 'ttl_expired'
    )
    console.log(`GATE S1 (Hardened K2): passed=${passed} secrets_tested=${secrets.length} leaked=${leaked.length}`)
    return {
      passed,
      default_off_blocked: !tDefaultOff.stored,
      secrets_tested: secrets.length,
      secrets_leaked: leaked.length,
      leaked_list: leaked,
      ciphertext_bytes: tCapture.ciphertextBytes,
      cross_origin_rejected: !tCrossOrigin.allowed,
      redirect_doc_mismatch_rejected: !tRedirectPath.allowed,
      wrong_session_rejected: !tWrongSession.allowed,
      wrong_tab_rejected: !tWrongTab.allowed,
      ttl_expired_zeroized: !tTtl.allowed && tTtl.reason === 'ttl_expired',
      allowlisted_draft_restored: tValid.allowed && tValid.data.fields[0]?.val === 'Legitimate user draft text',
    }
  } finally {
    await ctx.close()
  }
}

// =========================================================================
// GATE S2: E3 (--process-per-site) Cross-Site Iframe, OAC/COOP & Crash Blast-Radius
// =========================================================================
async function testProcessModel(label, extraArgs) {
  const ctx = await launchChrome(extraArgs)
  try {
    // Enable auto-attach to OOPIF targets so we can run marks inside cross-site iframes!
    await ctx.call('Target.setAutoAttach', { autoAttach: true, waitForDebuggerOnStart: false, flatten: true })

    // Open:
    //  T0: http://sitea.localhost/cross-parent?tag=t0 (embeds cross-site iframe http://127.0.0.1/cross-child)
    //  T1: http://sitea.localhost/simple?tag=t1 (same-origin sibling of T0)
    //  T2: http://siteb.localhost/simple?tag=t2&oac=1 (same-site different-origin WITH Origin-Agent-Cluster:?1)
    //  T3: http://sitec.localhost/simple?tag=t3&coop=1 (same-site different-origin WITH COOP: same-origin)
    //  T4: http://127.0.0.1/simple?tag=t4 (TRUE cross-site tab vs localhost!)
    const specs = [
      { id: 't0', url: `http://sitea.localhost:${port}/cross-parent?tag=t0` },
      { id: 't1', url: `http://sitea.localhost:${port}/simple?tag=t1` },
      { id: 't2_oac', url: `http://siteb.localhost:${port}/simple?tag=t2_oac&oac=1` },
      { id: 't3_coop', url: `http://sitec.localhost:${port}/simple?tag=t3_coop&coop=1` },
      { id: 't4_xsite', url: `http://127.0.0.1:${port}/simple?tag=t4_xsite` },
    ]
    const tabs = []
    for (let i = 0; i < specs.length; i++) {
      const { targetId } = await ctx.call('Target.createTarget', { url: 'about:blank', background: i > 0 })
      const { sessionId } = await ctx.call('Target.attachToTarget', { targetId, flatten: true })
      await ctx.call('Page.navigate', { url: specs[i].url }, sessionId)
      for (let k = 0; k < 100; k++) {
        await sleep(25)
        try { if (await ctx.evalJS(sessionId, 'window.rbReady===true')) break } catch {}
      }
      tabs.push({ ...specs[i], targetId, sessionId })
    }
    await sleep(1000)

    // Find the cross-site iframe target inside T0
    const { targetInfos } = await ctx.call('Target.getTargets')
    const iframeTarget = targetInfos.find(t => t.type === 'iframe' && t.url.includes('/cross-child'))
    let iframeSession = null
    if (iframeTarget) {
      iframeSession = (await ctx.call('Target.attachToTarget', { targetId: iframeTarget.targetId, flatten: true })).sessionId
    }

    // Mark every tab + the cross-site iframe to capture exact OS PIDs via Tracing!
    const pidMap = await ctx.traceMarks(async () => {
      for (const t of tabs) {
        await ctx.evalJS(t.sessionId, `performance.mark('RB-M-${t.id}'); void 0`)
      }
      if (iframeSession) {
        await ctx.evalJS(iframeSession, `performance.mark('RB-M-t0_xiframe'); void 0`)
      }
    })

    // Verify state preservation & deliberate crash blast-radius!
    // Set unique JS marker on T1 (same-origin sibling), T2 (OAC), T3 (COOP), T4 (cross-site)
    for (const t of tabs.slice(1)) {
      await ctx.evalJS(t.sessionId, `window.rbAlive='ok-${t.id}'`)
    }
    // Deliberately crash T0!
    try { await ctx.call('Page.crash', {}, tabs[0].sessionId) } catch {}
    await sleep(1200)

    // Probe which remaining tabs survived T0's renderer crash!
    const survived = {}
    for (const t of tabs.slice(1)) {
      try {
        const val = await Promise.race([
          ctx.evalJS(t.sessionId, 'window.rbAlive'),
          sleep(2000).then(() => 'TIMEOUT'),
        ])
        survived[t.id] = (val === `ok-${t.id}`)
      } catch {
        survived[t.id] = false
      }
    }

    const crossSiteIframeIsolated = Boolean(pidMap.t0 && pidMap.t0_xiframe && pidMap.t0 !== pidMap.t0_xiframe)
    const crossSiteTabIsolated = Boolean(pidMap.t0 && pidMap.t4_xsite && pidMap.t0 !== pidMap.t4_xsite)
    const oacIsolated = Boolean(pidMap.t0 && pidMap.t2_oac && pidMap.t0 !== pidMap.t2_oac)
    const coopIsolated = Boolean(pidMap.t0 && pidMap.t3_coop && pidMap.t0 !== pidMap.t3_coop)
    const sameOriginShared = Boolean(pidMap.t0 && pidMap.t1 && pidMap.t0 === pidMap.t1)

    console.log(
      `GATE S2 [${label}]: pids=${JSON.stringify(pidMap)} | xiframe_iso=${crossSiteIframeIsolated} xtab_iso=${crossSiteTabIsolated} ` +
      `oac_iso=${oacIsolated} coop_iso=${coopIsolated} same_orig_shared=${sameOriginShared} | after_t0_crash_survived=${JSON.stringify(survived)}`
    )
    return {
      label,
      pids: pidMap,
      cross_site_iframe_isolated: crossSiteIframeIsolated,
      cross_site_tab_isolated: crossSiteTabIsolated,
      oac_origin_isolated: oacIsolated,
      coop_isolated: coopIsolated,
      same_origin_shared_process: sameOriginShared,
      survived_after_t0_crash: survived,
    }
  } finally {
    await ctx.close()
  }
}

try {
  const s1 = await runGateS1()
  const s2_default = await testProcessModel('default_chrome158', [])
  const s2_pps = await testProcessModel('process_per_site_chrome158', ['--process-per-site'])

  const out = {
    timestamp: new Date().toISOString(),
    gate_S1_hardened_k2: s1,
    gate_S2_e3_isolation_and_crash: {
      default: s2_default,
      process_per_site: s2_pps,
    },
  }
  fs.mkdirSync(path.dirname(OUT_FILE), { recursive: true })
  fs.writeFileSync(OUT_FILE, JSON.stringify(out, null, 2))
  console.log('SAVED', OUT_FILE)
} finally {
  server.close()
}
