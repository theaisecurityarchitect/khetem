// The web app. It never sees the vault key or the secret, only a locked package.
const id = new URLSearchParams(location.hash.slice(1)).get('extension')
const out = document.getElementById('out')
document.getElementById('lend').onclick = async () => {
  out.textContent = 'Waiting for your approval …'
  const answer = await chrome.runtime.sendMessage(id, { command: 'lend', secret: 'mail-token', job: 'summarise-mail' }).catch((e) => ({ error: e.message }))
  if (answer.error) return void (out.textContent = `No package: ${answer.error}`)
  const res = await fetch('/key-holder', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ secret: 'mail-token', job: 'summarise-mail', package: answer.package }) })
  out.textContent = (await res.json()).result
}
document.documentElement.dataset.app = 'running'
