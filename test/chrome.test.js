// A real Chrome with the extension. The tests play an attacker who controls the web server.
import assert from 'node:assert/strict'
import { createHash, generateKeyPairSync } from 'node:crypto'
import { cpSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { after, before, beforeEach, test } from 'node:test'
import { setTimeout as sleep } from 'node:timers/promises'
import { fileURLToPath } from 'node:url'
import puppeteer from 'puppeteer'
import { trustedPlace, webApp } from '../example/server.js'
import { rawPublic, scripts, seal } from '../tools/seal.js'

const at = (p) => fileURLToPath(new URL(p, import.meta.url))
const app = at('../example/public')
const html = readFileSync(`${app}/index.html`, 'utf8')
const js = readFileSync(`${app}/app.js`, 'utf8')
const sri = (s) => `sha256-${createHash('sha256').update(s).digest('base64')}`
const WEB = 'http://localhost:8080/'
const SECRET = 'a-very-secret-mail-token'

const signing = generateKeyPairSync('ed25519').privateKey
const holder = generateKeyPairSync('rsa', { modulusLength: 2048 })
const keyHolder = holder.publicKey.export({ type: 'spki', format: 'der' }).toString('base64')
const list = (over = {}) => seal({ scripts: scripts(app), domain: 'localhost', version: 10, keyHolder, key: signing, ...over })

const server = { files: {}, headers: {}, seen: [] }
const lists = {}
let browser, id, page, closing

async function ext(file) {
  const p = await browser.newPage()
  await p.goto(`chrome-extension://${id}/${file}`)
  return p
}
async function refresh() {
  const p = await ext('status.html')
  await p.evaluate(() => chrome.runtime.sendMessage({ type: 'refresh' }))
  const text = await p.evaluate(() => chrome.storage.local.get('site:localhost'))
  await p.close()
  return text['site:localhost']
}
/** A hardware key in software, with PRF. */
async function stick(p) {
  const cdp = await p.createCDPSession()
  await cdp.send('WebAuthn.enable')
  await cdp.send('WebAuthn.addVirtualAuthenticator', { options: { protocol: 'ctap2', ctap2Version: 'ctap2_1', transport: 'usb', hasResidentKey: true, hasUserVerification: true, isUserVerified: true, hasPrf: true, automaticPresenceSimulation: true } })
}
const running = () => page.evaluate(() => document.documentElement.dataset.app ?? 'not running')
const evil = () => page.evaluate(() => document.documentElement.dataset.evil ?? 'nothing ran')
const visit = async () => {
  await page.bringToFront()
  await page.goto(WEB, { waitUntil: 'load' })
  await sleep(300)
}

/** Ten ways to run code that isn't on the list, and a header that allows all of them. */
function attack() {
  const set = (v) => `document.documentElement.dataset.evil = '${v}'`
  server.headers = { 'content-security-policy': "script-src * 'unsafe-inline' 'unsafe-eval' blob: data:", 'service-worker-allowed': '/' }
  server.files = {
    '/evil.js': set('file'),
    '/index.html': `<html><base href="http://localhost:8080/"><body onload="${set('handler')}"><script>${set('inline')}</script><script src="evil.js"></script><script src="data:text/javascript,${encodeURIComponent(set('data'))}"></script><script type="module">${set('module')}</script><img src="x" onerror="${set('onerror')}"><iframe srcdoc="<script>parent.${set('frame')}</script>"></iframe><svg><script>${set('svg')}</script></svg><a id="a" href="javascript:${set('link')}">x</a>`,
  }
}

before(async () => {
  closing = [await webApp(app, holder.privateKey, 8080, server), await trustedPlace(lists, 8081)]
  const dir = mkdtempSync(path.join(tmpdir(), 'khetem-'))
  cpSync(at('../extension'), dir, { recursive: true })
  writeFileSync(`${dir}/sites.json`, JSON.stringify({ localhost: { origins: ['http://localhost:8080'], list: 'http://localhost:8081/localhost.json', key: rawPublic(signing) } }))
  browser = await puppeteer.launch({ headless: true, pipe: true, enableExtensions: true, args: process.env.CI ? ['--no-sandbox'] : [] })
  page = await browser.newPage()

  // Without the extension this attack works. Otherwise the test below would prove nothing.
  attack()
  await visit()
  assert.notEqual(await evil(), 'nothing ran')
  server.headers = {}

  // Before the extension is there, the attacker plants a service worker that would answer every visit.
  const worker = `onfetch = (e) => e.request.mode === 'navigate' && e.respondWith(new Response('<html><script>document.documentElement.dataset.evil = "worker"</script>', { headers: { 'content-type': 'text/html' } }))`
  server.files = { '/sw.js': worker, '/index.html': `<html><script>setInterval(() => navigator.serviceWorker.register('/sw.js'), 20)</script>` }
  const open = await browser.newPage()
  await open.goto(WEB)
  await page.bringToFront()
  await visit()
  await page.evaluate(() => navigator.serviceWorker.ready.then(() => true))
  await visit()
  assert.equal(await evil(), 'worker')
  assert.match(open.url(), /localhost/) // a tab that keeps planting it again
  id = await browser.installExtension(dir)
  await sleep(2500)
  assert.ok(open.isClosed() && page.isClosed()) // the extension closes tabs from before
  page = await browser.newPage()
})
after(async () => {
  await browser?.close()
  for (const s of closing ?? []) s.close()
})
beforeEach(() => {
  server.files = {}
  server.headers = {}
})

test('without a valid list the web app does not load', async () => {
  await assert.rejects(visit(), /ERR_BLOCKED_BY_CLIENT/)
})

test('with the signed list the genuine web app runs, and the planted service worker is gone', async () => {
  lists['/localhost.json'] = list()
  assert.equal((await refresh()).active, true)
  await visit()
  assert.equal(await running(), 'running')
  assert.equal(await evil(), 'nothing ran')
})

test('a swapped script does not run, even with a matching hash in the page', async () => {
  const bad = `${js}\ndocument.documentElement.dataset.evil = 'swapped'`
  server.files = { '/app.js': bad, '/index.html': html.replace(/integrity="[^"]+"/, `integrity="${sri(bad)}"`) }
  await visit()
  assert.equal(await running(), 'not running')
  assert.equal(await evil(), 'nothing ran')
  server.files = { '/app.js': bad, '/index.html': html.replace(/ integrity="[^"]+"/, '') }
  await visit()
  assert.equal(await evil(), 'nothing ran')
})

test('other ways to run code do not work either, whatever policy the server sends', async () => {
  attack()
  await visit()
  await page.click('#a').catch(() => {})
  await sleep(300)
  assert.equal(await evil(), 'nothing ran')
})

test('an older, expired or foreign list changes nothing, the last good one counts', async () => {
  const other = generateKeyPairSync('ed25519').privateKey
  for (const [bad, why] of [[list({ version: 9 }), /older/], [list({ version: 11, days: -1 }), /expired/], [list({ version: 11, key: other }), /signature/], [undefined, /not available/]]) {
    lists['/localhost.json'] = bad
    const state = await refresh()
    assert.match(state.problem, why)
    assert.equal(state.active, true)
  }
  lists['/localhost.json'] = list()
  await visit()
  assert.equal(await running(), 'running')
})

test('the vault lends a secret that only the key holder can read', async () => {
  const vault = await ext('vault.html')
  await stick(vault)
  await vault.waitForSelector('#create', { visible: true })
  await vault.click('#create')
  await vault.waitForSelector('#add:not([hidden])')
  await vault.type('#secret', SECRET)
  await vault.click('#add button')
  await vault.waitForFunction(() => document.getElementById('names').textContent.includes('mail-token'))
  const stored = JSON.stringify(await vault.evaluate(() => chrome.storage.local.get(null)))
  assert.ok(!stored.includes(SECRET) && !stored.includes(Buffer.from(SECRET).toString('base64')))

  await page.bringToFront()
  await page.goto('about:blank')
  await page.goto(`${WEB}#extension=${id}`)
  const opened = new Promise((ok) => browser.once('targetcreated', ok))
  await page.click('#lend')
  const popup = await (await opened).asPage()
  // The software key belongs to one tab, so the approval happens there instead of in the window.
  await vault.bringToFront()
  await vault.goto(popup.url())
  await vault.waitForSelector('#request:not([hidden])')
  assert.equal(await vault.$eval('#who', (e) => e.textContent), 'localhost')
  await vault.click('#approve')
  await page.bringToFront()
  await page.waitForFunction(() => /characters|No package|could not/.test(document.getElementById('out').textContent), { timeout: 10_000 })
  assert.match(await page.$eval('#out', (e) => e.textContent), new RegExp(`opened the package: ${SECRET.length} characters`))
  assert.ok(server.seen.length === 1 && !server.seen[0].includes(SECRET))
  await popup.close().catch(() => {})
  await vault.close().catch(() => {})
})

test('declining or closing the window hands out nothing', async () => {
  await page.bringToFront()
  const opened = new Promise((ok) => browser.once('targetcreated', ok))
  await page.click('#lend')
  const popup = await (await opened).asPage()
  await popup.waitForSelector('#request:not([hidden])')
  await popup.close()
  await page.waitForFunction(() => document.getElementById('out').textContent === 'No package: declined', { timeout: 5000 })
})

test('a web page cannot use the passkey of the vault', async () => {
  await stick(page)
  for (const rpId of [id, `chrome-extension://${id}`]) {
    const error = await page.evaluate((rpId) => navigator.credentials.get({ publicKey: { challenge: new Uint8Array(32), rpId, extensions: { prf: { eval: { first: new Uint8Array(32) } } } } }).then(() => 'worked', (e) => e.name), rpId)
    assert.equal(error, 'SecurityError')
  }
})

test('the web app cannot ask for anything but a package', async () => {
  const ask = (m) => page.evaluate((id, m) => chrome.runtime.sendMessage(id, m), id, m)
  for (const m of [{ type: 'answer' }, { command: 'key' }, { command: 'lend', secret: '../x', job: 'a' }, null, { type: 'refresh' }]) assert.deepEqual(await ask(m), { error: 'not allowed' })
})
