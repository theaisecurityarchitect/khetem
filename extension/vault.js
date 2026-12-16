import { openList } from './list.js'
import { add, create, exists, lend, names } from './vault-core.js'

const $ = (id) => document.getElementById(id)
const say = (s) => ($('message').textContent = s)
const id = new URLSearchParams(location.search).get('request')
const run = (f) => async (event) => {
  event.preventDefault()
  say('Touch your hardware key …')
  try {
    await f()
  } catch (e) {
    say(`Nothing happened: ${e.message}`)
  }
}

async function show() {
  const request = id && (await chrome.runtime.sendMessage({ type: 'request', id }))
  const ready = await exists()
  $('setup').hidden = ready
  $('add').hidden = !ready || !!request
  $('request').hidden = !ready || !request
  $('names').textContent = (await names()).join(', ') || 'none'
  if (!request) return
  $('who').textContent = request.domain
  $('what').textContent = request.secret
  $('job').textContent = request.job
  $('approve').onclick = run(async () => {
    // The key holder's key comes from the signed list and never from the web app.
    const site = (await (await fetch('sites.json')).json())[request.domain]
    const name = `site:${request.domain}`
    const { text, seen } = (await chrome.storage.local.get(name))[name]
    const { keyHolder } = await openList(text, { domain: request.domain, key: site.key, seen })
    await chrome.runtime.sendMessage({ type: 'answer', id, package: await lend(request, keyHolder) })
    window.close()
  })
  $('decline').onclick = async () => {
    await chrome.runtime.sendMessage({ type: 'answer', id })
    window.close()
  }
}
$('create').onclick = run(async () => {
  await create()
  say('Vault created.')
  await show()
})
$('add').onsubmit = run(async () => {
  await add($('domain').value, $('name').value, $('secret').value)
  $('secret').value = ''
  say('Locked in.')
  await show()
})
show()
