const show = async () => {
  const all = await chrome.storage.local.get(null)
  document.getElementById('sites').replaceChildren(
    ...Object.entries(all).filter(([k]) => k.startsWith('site:')).map(([k, s]) => {
      const p = document.createElement('p')
      p.textContent = `${k.slice(5)}: ${s.active ? `only scripts from list ${s.seen} may run` : 'blocked, no valid list'}${s.problem ? ` (last check: ${s.problem})` : ''}`
      p.className = s.active ? 'good' : 'bad'
      return p
    }),
  )
}
document.getElementById('refresh').onclick = async () => {
  await chrome.runtime.sendMessage({ type: 'refresh' })
  await show()
}
document.getElementById('vault').onclick = () => chrome.tabs.create({ url: 'vault.html' })
show()
