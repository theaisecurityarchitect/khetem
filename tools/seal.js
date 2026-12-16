// Signs the list of scripts a web app may run. Run this on your own computer, never on the web server.
import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, sign } from 'node:crypto'
import { readFileSync, readdirSync, writeFileSync } from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { parseArgs } from 'node:util'

const hash = (b) => `sha256-${createHash('sha256').update(b).digest('base64')}`
const files = (dir) => readdirSync(dir, { recursive: true, withFileTypes: true }).filter((f) => f.isFile()).map((f) => path.join(f.parentPath, f.name))

/** Hashes of all scripts. Every script tag needs the matching `integrity`, or Chrome won't run it. */
export function scripts(dir) {
  const all = files(dir)
  const found = new Map(all.filter((f) => /\.m?js$/.test(f)).map((f) => [path.resolve(f), hash(readFileSync(f))]))
  for (const page of all.filter((f) => f.endsWith('.html')))
    for (const [tag] of readFileSync(page, 'utf8').matchAll(/<script\b[^>]*>/gi)) {
      const src = /\bsrc="([^"]+)"/.exec(tag)?.[1]
      if (!src) throw new Error(`${page}: inline scripts aren't supported`)
      const file = path.resolve(src.startsWith('/') ? path.join(dir, src) : path.join(path.dirname(page), src))
      if (!found.has(file)) throw new Error(`${page}: ${src} isn't part of the web app`)
      if (/\bintegrity="([^"]+)"/.exec(tag)?.[1] !== found.get(file)) throw new Error(`${page}: ${src} needs integrity="${found.get(file)}"`)
    }
  return [...new Set(found.values())].sort()
}

export function seal({ scripts, domain, version = Date.now(), days = 30, keyHolder, key }) {
  const list = JSON.stringify({ domain, version, expires: Date.now() + days * 86_400_000, scripts, keyHolder })
  return JSON.stringify({ list, signature: sign(null, Buffer.from(`khetem list v1\0${list}`), key).toString('base64') }, null, 2)
}
/** The 32 bytes that go into `sites.json`. */
export const rawPublic = (key) => createPublicKey(key).export({ type: 'spki', format: 'der' }).subarray(-32).toString('base64')

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const { values: v, positionals: [dir, file] } = parseArgs({ allowPositionals: true, options: { domain: { type: 'string' }, key: { type: 'string' }, holder: { type: 'string' }, out: { type: 'string' }, also: { type: 'string' }, days: { type: 'string', default: '30' } } })
  if (dir === 'new-key') {
    writeFileSync(file ?? 'signing.pem', generateKeyPairSync('ed25519').privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600, flag: 'wx' })
    process.exit()
  }
  if (!dir || !v.domain || !v.key || !v.holder || !v.out) throw new Error('npm run seal -- <folder> --domain example.com --key signing.pem --holder holder-public.pem --out example.com.json [--also <folder of the version still online>] [--days 30]')
  const key = createPrivateKey(readFileSync(v.key))
  const keyHolder = createPublicKey(readFileSync(v.holder)).export({ type: 'spki', format: 'der' }).toString('base64')
  const all = [...new Set([...scripts(dir), ...(v.also ? scripts(v.also) : [])])].sort()
  writeFileSync(v.out, seal({ scripts: all, domain: v.domain, days: Number(v.days), keyHolder, key }))
  console.log(`${v.out}: ${all.length} scripts. Public key for sites.json: ${rawPublic(key)}`)
}
