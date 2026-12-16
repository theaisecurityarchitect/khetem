// The vault. Its passkey belongs to the extension's own ID, so a web page can't use it, not even a swapped one.
const text = new TextEncoder()
const b64 = (b) => btoa(String.fromCharCode(...new Uint8Array(b)))
const bytes = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0))
const random = (n) => crypto.getRandomValues(new Uint8Array(n))
const label = (...parts) => text.encode(JSON.stringify(['khetem v1', ...parts]))
const AES = { name: 'AES-GCM', length: 256 }

async function seal(key, data, aad) {
  const iv = random(12)
  return { iv: b64(iv), data: b64(await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: aad }, key, data)) }
}
const unseal = (key, box, aad) => crypto.subtle.decrypt({ name: 'AES-GCM', iv: bytes(box.iv), additionalData: aad }, key, bytes(box.data))

/** One touch. The 32 bytes from the hardware key become a key for exactly one purpose and are wiped. */
async function wrappingKey({ id, salt }) {
  const credential = await navigator.credentials.get({
    publicKey: {
      challenge: random(32),
      rpId: chrome.runtime.id,
      allowCredentials: [{ type: 'public-key', id: bytes(id) }],
      userVerification: 'required',
      extensions: { prf: { eval: { first: bytes(salt) } } },
    },
  })
  const first = credential.getClientExtensionResults().prf?.results?.first
  if (!first) throw new Error('This key or browser returned no PRF output')
  const raw = new Uint8Array(first)
  const base = await crypto.subtle.importKey('raw', raw, 'HKDF', false, ['deriveKey'])
  raw.fill(0)
  return crypto.subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(32), info: label('wrap vault key') }, base, AES, false, ['encrypt', 'decrypt'])
}

const load = async () => (await chrome.storage.local.get('vault')).vault
export const exists = async () => !!(await load())
export const names = async () => Object.keys((await load())?.secrets ?? {})

export async function create() {
  if (await exists()) throw new Error('There is a vault already')
  const credential = await navigator.credentials.create({
    publicKey: {
      challenge: random(32),
      rp: { id: chrome.runtime.id, name: 'Khetem vault' },
      user: { id: random(16), name: 'vault', displayName: 'Vault' },
      pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
      authenticatorSelection: { residentKey: 'preferred', userVerification: 'required' },
      extensions: { prf: {} },
    },
  })
  if (!credential.getClientExtensionResults().prf?.enabled) throw new Error("This key or browser doesn't support PRF")
  const passkey = { id: b64(credential.rawId), salt: b64(random(32)) }
  const wrapping = await wrappingKey(passkey)
  const raw = random(32)
  const vault = { passkey, wrapped: await seal(wrapping, raw, label('vault key')), secrets: {} }
  raw.fill(0)
  await chrome.storage.local.set({ vault })
}

/** Opens the vault for one action. The key can't be exported and is gone when `action` returns. */
async function open(action) {
  const vault = await load()
  const raw = new Uint8Array(await unseal(await wrappingKey(vault.passkey), vault.wrapped, label('vault key')))
  const key = await crypto.subtle.importKey('raw', raw, AES, false, ['encrypt', 'decrypt'])
  raw.fill(0)
  return action(key, vault)
}

export const add = (domain, name, secret) =>
  open(async (key, vault) => {
    vault.secrets[`${domain}/${name}`] = await seal(key, text.encode(secret), label('secret', domain, name))
    await chrome.storage.local.set({ vault })
  })

/** Locks one secret for the key holder. The web app only carries the package and can't read it. */
export const lend = ({ domain, secret, job }, keyHolder) =>
  open(async (key, vault) => {
    const box = vault.secrets[`${domain}/${secret}`]
    if (!box) throw new Error('No such secret for this web app')
    const plain = new Uint8Array(await unseal(key, box, label('secret', domain, secret)))
    const to = await crypto.subtle.importKey('spki', bytes(keyHolder), { name: 'RSA-OAEP', hash: 'SHA-256' }, false, ['encrypt'])
    const sealed = await crypto.subtle.encrypt({ name: 'RSA-OAEP', label: label('lend', domain, secret, job) }, to, plain)
    plain.fill(0)
    return b64(sealed)
  })
