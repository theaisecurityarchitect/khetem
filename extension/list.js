// A signed list says which scripts a web app may run. It comes from a place the web server can't change.
const PREFIX = 'khetem list v1\0'
const HASH = /^sha256-[A-Za-z0-9+/]{43}=$/
const bytes = (b64) => Uint8Array.from(atob(b64), (c) => c.charCodeAt(0))
const isTime = (n) => Number.isSafeInteger(n) && n > 0

/** Returns the checked list, or throws. `seen` is the highest version this browser has accepted so far. */
export async function openList(text, { domain, key, seen = 0, now = Date.now() }) {
  const file = JSON.parse(text)
  if (typeof file.list !== 'string' || typeof file.signature !== 'string') throw new Error('not a signed list')
  const publicKey = await crypto.subtle.importKey('raw', bytes(key), 'Ed25519', false, ['verify'])
  if (!(await crypto.subtle.verify('Ed25519', publicKey, bytes(file.signature), new TextEncoder().encode(PREFIX + file.list)))) throw new Error('wrong signature')
  const list = JSON.parse(file.list)
  if (list.domain !== domain) throw new Error('list for another domain')
  if (!isTime(list.version) || list.version < seen) throw new Error('older than a list seen before')
  if (!isTime(list.expires) || list.expires <= now) throw new Error('expired')
  if (!Array.isArray(list.scripts) || !list.scripts.length || list.scripts.length > 500 || !list.scripts.every((h) => HASH.test(h))) throw new Error('broken script hashes')
  if (typeof list.keyHolder !== 'string') throw new Error('no key holder')
  return list
}

/** Chrome enforces this before a script runs. The server's own header is replaced. */
export const policy = (list) =>
  [
    "default-src 'self'",
    `script-src ${list.scripts.map((h) => `'${h}'`).join(' ')}`,
    "img-src 'self' data:",
    "worker-src 'none'",
    "frame-src 'none'",
    "object-src 'none'",
    "base-uri 'none'",
    "form-action 'self'",
    "frame-ancestors 'none'",
  ].join('; ')
