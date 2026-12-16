// Two separate servers: the web app with its key holder, and the trusted place with the signed list.
import { constants, privateDecrypt } from 'node:crypto'
import { readFile } from 'node:fs/promises'
import { createServer } from 'node:http'
import path from 'node:path'

const TYPES = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript', '.css': 'text/css' }
const listen = (server, port) => new Promise((ok) => server.listen(port, 'localhost', () => ok(server)))

/** `options.html` and `options.files` let the tests play an attacker who controls this server. */
export const webApp = (dir, holderKey, port, options = {}) =>
  listen(
    createServer(async (req, res) => {
      const { pathname } = new URL(req.url, 'http://localhost')
      if (req.method === 'POST' && pathname === '/key-holder') {
        let body = ''
        for await (const chunk of req) if ((body += chunk).length > 10_000) return void res.writeHead(413).end()
        options.seen?.push(body)
        try {
          const { secret, job, package: box } = JSON.parse(body)
          const label = Buffer.from(JSON.stringify(['khetem v1', 'lend', 'localhost', secret, job]))
          const token = privateDecrypt({ key: holderKey, padding: constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256', oaepLabel: label }, Buffer.from(box, 'base64'))
          // A real key holder would now make the request to the mail provider and wipe the token.
          return void res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({ result: `Key holder opened the package: ${token.length} characters, used once.` }))
        } catch {
          return void res.writeHead(400, { 'content-type': 'application/json' }).end('{"result":"The key holder could not open this package."}')
        }
      }
      const name = pathname === '/' ? '/index.html' : pathname
      const file = path.join(dir, path.normalize(name))
      const data = options.files?.[name] ?? (await readFile(file).catch(() => undefined))
      if (data === undefined || !file.startsWith(dir)) return void res.writeHead(404).end()
      res.writeHead(200, { 'content-type': TYPES[path.extname(name)] ?? 'application/octet-stream', ...options.headers }).end(data)
    }),
    port,
  )

export const trustedPlace = (lists, port) =>
  listen(
    createServer((req, res) => {
      const data = lists[req.url]
      res.writeHead(data ? 200 : 404, { 'content-type': 'application/json', 'access-control-allow-origin': '*' }).end(data)
    }),
    port,
  )
