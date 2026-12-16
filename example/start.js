// Creates fresh demo keys, signs the list and starts both servers. Nothing here leaves your computer.
import { generateKeyPairSync } from 'node:crypto'
import { cpSync, rmSync, writeFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { rawPublic, scripts, seal } from '../tools/seal.js'
import { trustedPlace, webApp } from './server.js'

const at = (p) => fileURLToPath(new URL(p, import.meta.url))
const app = at('public')
const signing = generateKeyPairSync('ed25519').privateKey
const holder = generateKeyPairSync('rsa', { modulusLength: 3072 })
const list = seal({ scripts: scripts(app), domain: 'localhost', keyHolder: holder.publicKey.export({ type: 'spki', format: 'der' }).toString('base64'), key: signing })

const extension = at('../.demo/extension')
rmSync(extension, { recursive: true, force: true })
cpSync(at('../extension'), extension, { recursive: true })
writeFileSync(`${extension}/sites.json`, JSON.stringify({ localhost: { origins: ['http://localhost:8080'], list: 'http://localhost:8081/localhost.json', key: rawPublic(signing) } }, null, 2))
await webApp(app, holder.privateKey, 8080)
await trustedPlace({ '/localhost.json': list }, 8081)
console.log(`Web app:      http://localhost:8080
Signed list:  http://localhost:8081/localhost.json

1. Open chrome://extensions, switch on developer mode, "Load unpacked": ${extension}
2. Click the extension, "Open vault", create a vault and lock in a secret called mail-token.
3. Open http://localhost:8080/#extension=<ID of the extension> and lend the token.
4. Change a character in example/public/app.js and reload the page: Chrome no longer runs the script.`)
