import { openList, policy } from './list.js'

const MAX_LIST = 256 * 1024
const sites = async () => (await fetch(chrome.runtime.getURL('sites.json'))).json()

/** Without a valid list the web app doesn't load at all. */
const rule = (id, domain, list) => ({
  id,
  priority: 1,
  action: list
    ? { type: 'modifyHeaders', responseHeaders: [{ header: 'content-security-policy', operation: 'set', value: policy(list) }, { header: 'service-worker-allowed', operation: 'remove' }] }
    : { type: 'block' },
  condition: { requestDomains: [domain], resourceTypes: ['main_frame', 'sub_frame'] },
})

async function refresh() {
  for (const [i, [domain, site]] of Object.entries(await sites()).entries()) {
    const name = `site:${domain}`
    const old = (await chrome.storage.local.get(name))[name] ?? {}
    let { text } = old
    let problem
    try {
      const res = await fetch(site.list, { cache: 'no-store', credentials: 'omit', redirect: 'error' })
      const fresh = await res.text()
      if (!res.ok || fresh.length > MAX_LIST) throw new Error('list not available')
      await openList(fresh, { domain, key: site.key, seen: old.seen })
      text = fresh
    } catch (e) {
      problem = e.message
    }
    // If the fresh list is bad or missing, the last good one counts until it expires.
    const list = text ? await openList(text, { domain, key: site.key, seen: old.seen }).catch((e) => ((problem ??= e.message), undefined)) : undefined
    await chrome.declarativeNetRequest.updateDynamicRules({ removeRuleIds: [i + 1], addRules: [rule(i + 1, domain, list)] })
    await chrome.storage.local.set({ [name]: { text, seen: Math.max(old.seen ?? 0, list?.version ?? 0), problem, checked: Date.now(), active: !!list } })
  }
}

/**
 * What was there before the extension isn't covered by its rules. A service worker could answer visits
 * without asking the network, and an open tab could plant a new one at any moment. So the tabs go first
 * (closed, because "back" could revive a page), then the stored data, until no tab is left.
 */
async function cleanUp(origins) {
  const url = origins.map((o) => `${o}/*`)
  for (let i = 0; i < 20; i++) {
    const tabs = await chrome.tabs.query({ url })
    for (const tab of tabs) {
      await chrome.tabs.create({ windowId: tab.windowId, index: tab.index, active: tab.active, url: 'status.html' })
      await chrome.tabs.remove(tab.id).catch(() => {})
    }
    await chrome.browsingData.remove({ origins }, { serviceWorkers: true, cacheStorage: true, cache: true })
    if (!tabs.length) return
    await new Promise((ok) => setTimeout(ok, 250))
  }
  throw new Error('An old tab of the web app is still open')
}

let running
const refreshOnce = () => (running ??= refresh().finally(() => (running = undefined)))
chrome.runtime.onInstalled.addListener(async () => {
  for (const [i, [domain, site]] of Object.entries(await sites()).entries()) {
    await chrome.declarativeNetRequest.updateDynamicRules({ removeRuleIds: [i + 1], addRules: [rule(i + 1, domain)] })
    await cleanUp(site.origins)
  }
  await chrome.alarms.create('refresh', { periodInMinutes: 15 })
  await refreshOnce()
})
chrome.runtime.onStartup.addListener(refreshOnce)
chrome.alarms.onAlarm.addListener(refreshOnce)

// ---------------------------------------------------------------- requests from the web app
// The web app can only ask. There is no command that hands out the vault key or a secret in plaintext.
let pending
const finish = (answer) => {
  pending?.reply(answer)
  pending = undefined
}

chrome.runtime.onMessageExternal.addListener((message, sender, reply) => {
  const isName = (v) => typeof v === 'string' && /^[a-z0-9-]{1,40}$/.test(v)
  if (message?.command === 'ping') return void reply({ ok: true })
  if (message?.command !== 'lend' || sender.frameId !== 0 || !isName(message.secret) || !isName(message.job)) return void reply({ error: 'not allowed' })
  ;(async () => {
    const domain = new URL(sender.origin).hostname
    const stored = (await chrome.storage.local.get(`site:${domain}`))[`site:${domain}`]
    if (!(domain in (await sites())) || !stored?.active) return reply({ error: 'not allowed' })
    if (pending) return reply({ error: 'another request is open' })
    pending = { id: crypto.randomUUID(), domain, secret: message.secret, job: message.job, reply }
    const win = await chrome.windows.create({ url: `vault.html?request=${pending.id}`, type: 'popup', width: 460, height: 620 })
    if (pending) pending.window = win.id
  })().catch(() => finish({ error: 'failed' }))
  return true
})
chrome.windows.onRemoved.addListener((id) => pending?.window === id && finish({ error: 'declined' }))

// Only the extension's own pages can send these.
chrome.runtime.onMessage.addListener((message, sender, reply) => {
  if (sender.id !== chrome.runtime.id) return
  if (message.type === 'refresh') {
    refreshOnce().then(() => reply(true), () => reply(false))
    return true
  }
  if (!pending || message.id !== pending.id) return void reply(null)
  const { domain, secret, job } = pending
  if (message.type === 'request') return void reply({ domain, secret, job })
  if (message.type === 'answer') {
    finish(message.package ? { package: message.package } : { error: 'declined' })
    reply(true)
  }
})
