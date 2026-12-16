import assert from 'node:assert/strict'
import { generateKeyPairSync } from 'node:crypto'
import { test } from 'node:test'
import { openList, policy } from '../extension/list.js'
import { rawPublic, seal } from '../tools/seal.js'

const key = generateKeyPairSync('ed25519').privateKey
const script = `sha256-${'A'.repeat(43)}=`
const make = (over = {}) => seal({ scripts: [script], domain: 'localhost', version: 5, keyHolder: 'x', key, ...over })
const open = (text, over = {}) => openList(text, { domain: 'localhost', key: rawPublic(key), ...over })

test('accepts a genuine list and turns it into a policy', async () => {
  const p = policy(await open(make()))
  assert.match(p, /script-src 'sha256-A+='; /)
  assert.doesNotMatch(p, /unsafe|\*/)
})
test('refuses a wrong signature, a changed list, another domain, an older version and an expired list', async () => {
  const other = generateKeyPairSync('ed25519').privateKey
  await assert.rejects(open(make({ key: other })), /signature/)
  const file = JSON.parse(make())
  await assert.rejects(open(JSON.stringify({ ...file, list: file.list.replace('localhost', 'localhosT') })), /signature/)
  await assert.rejects(open(make({ domain: 'example.com' })), /another domain/)
  await assert.rejects(open(make(), { seen: 6 }), /older/)
  await assert.rejects(open(make({ days: -1 })), /expired/)
  await assert.rejects(open(make({ scripts: ["sha256-x' 'unsafe-inline"] })), /hashes/)
  await assert.rejects(open('{}'), /signed list/)
})
