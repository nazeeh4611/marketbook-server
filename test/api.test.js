// Needs a MongoDB replica set: TEST_MONGODB_URI, for example mongodb://127.0.0.1:27117/?replicaSet=rs0
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { after, before, test } from 'node:test'
import { createApp } from '../src/app.js'
import { connect } from '../src/db.js'
import { hashPassword } from '../src/passwords.js'

let ctx, server, base, owner
const uri = process.env.TEST_MONGODB_URI ?? 'mongodb://127.0.0.1:27117/?replicaSet=rs0'

async function call(method, path, body, token) {
  const res = await fetch(base + path, {
    method,
    headers: { 'content-type': 'application/json', ...(token && { authorization: `Bearer ${token}` }) },
    body: body && JSON.stringify(body),
  })
  return { status: res.status, body: await res.json() }
}
const phone = (username) => `phone-of-${username}-0001`
const claim = (username, device = phone(username)) => call('POST', '/auth/login', { username, device })
const login = async (username) => (await claim(username)).body.token
const entry = (ledger, type, amount, extra = {}) => ({
  id: randomUUID(), ledger_id: ledger, entry_type: type, amount_minor: amount,
  direction: ['OPENING_BALANCE', 'COLLECTED_MONEY'].includes(type) ? 'IN' : 'OUT',
  party: null, description: null, category: null, effective_at_ms: 1, created_at_ms: 1, reverses_id: null, replaces_id: null, device_id: 'd', ...extra,
})
async function employee(name) {
  const made = await call('POST', '/team', { name, username: name }, owner)
  assert.equal(made.status, 201)
  const token = await login(name), ledger = randomUUID()
  assert.equal((await call('PUT', '/ledger', { id: ledger, name: 'Amren', currency: 'AED', created_at_ms: 1 }, token)).status, 200)
  return { token, ledger, id: made.body.id }
}
const push = (who, ...list) => call('POST', '/entries', { ledger_id: who.ledger, entries: list }, who.token)
const statuses = (r) => r.body.map((a) => a.status)

before(async () => {
  ctx = await connect(uri, `marketbook_test_${randomUUID().slice(0, 8)}`)
  await ctx.db.collection('users').insertOne({ _id: randomUUID(), name: 'Owner', username: 'owner', role: 'owner', active: true, password: await hashPassword('password123'), open_until: new Date(Date.now() + 60_000) })
  server = createApp(ctx).listen(0, '127.0.0.1')
  await new Promise((r) => server.once('listening', r))
  base = `http://127.0.0.1:${server.address().port}`
  owner = await login('owner')
})
after(async () => { server.close(); await ctx.db.dropDatabase(); await ctx.client.close() })

test('requires sign in and rejects wrong passwords', async () => {
  assert.equal((await call('GET', '/entries')).status, 401)
  assert.equal((await call('GET', '/entries', null, 'nope')).status, 401)
  assert.equal((await call('POST', '/auth/login', { username: 'owner', password: 'wrong' })).status, 401)
  assert.equal((await call('POST', '/auth/login', { username: { $ne: null }, password: 'x' })).status, 400)
})

test('a login belongs to the first phone that uses it', async () => {
  const p = await employee('dina')
  assert.equal((await claim('dina')).status, 200)
  for (const who of ['dina', 'owner', 'nobody']) {
    const r = await claim(who, 'a-strangers-phone-1')
    assert.deepEqual([r.status, r.body.error], [401, 'phone_not_allowed'])
  }
  assert.equal((await call('POST', '/auth/login', { username: 'dina' })).status, 400)
  assert.equal((await call('POST', '/auth/login', { username: 'dina', device: { $gt: '' } })).status, 400)
  assert.equal((await call('POST', '/auth/login', { username: 'dina', password: '' })).status, 401)
  // Only the owner can allow another phone. The old one is signed out when the new one signs in.
  assert.equal((await call('POST', `/team/${p.id}`, { allow_phone: true }, p.token)).status, 403)
  assert.equal((await call('POST', `/team/${p.id}`, { allow_phone: true }, owner)).status, 200)
  assert.equal((await call('GET', '/entries', null, p.token)).status, 200)
  const moved = await claim('dina', 'dinas-new-phone-001')
  assert.equal(moved.body.ledger.id, p.ledger)
  assert.equal((await call('GET', '/entries', null, p.token)).status, 401)
  assert.equal((await claim('dina')).status, 401)
  // Two phones racing for the same login: one wins.
  await call('POST', '/team', { name: 'race', username: 'race' }, owner)
  const race = await Promise.all([1, 2, 3].map((i) => claim('race', `racing-phone-number-${i}`)))
  assert.equal(race.filter((r) => r.status === 200).length, 1)
  await ctx.db.collection('users').updateOne({ username: 'race' }, { $set: { open_until: new Date(1) } })
  assert.equal((await claim('race', 'racing-phone-number-9')).status, 401)
  assert.equal((await call('POST', '/auth/login', { username: 'owner', password: 'password123' })).status, 200)
  assert.equal((await call('GET', '/team', null, owner)).status, 200)
})

test('limits password guessing', async () => {
  for (let i = 0; i < 10; i++) assert.equal((await call('POST', '/auth/login', { username: 'ghost', password: 'x' })).status, 401)
  assert.equal((await call('POST', '/auth/login', { username: 'ghost', password: 'x' })).status, 429)
})

test('owner sees everyone, employees see only themselves', async () => {
  const [a, b] = [await employee('asha'), await employee('basil')]
  await push(a, entry(a.ledger, 'OPENING_BALANCE', 1000), entry(a.ledger, 'COLLECTED_MONEY', 500))
  await push(b, entry(b.ledger, 'PURCHASE', 200))
  const seen = async (t) => new Set((await call('GET', '/entries', null, t)).body.rows.map((r) => r.ledger_id))
  assert.deepEqual(await seen(a.token), new Set([a.ledger]))
  const all = await seen(owner)
  assert.ok(all.has(a.ledger) && all.has(b.ledger))
  assert.equal((await call('GET', '/team', null, a.token)).status, 403)
  assert.equal((await call('POST', '/team', { name: 'x', username: 'xxx' }, a.token)).status, 403)
  assert.equal((await call('POST', '/entries', { ledger_id: b.ledger, entries: [] }, a.token)).status, 403)
  assert.equal((await call('PUT', '/ledger', { id: b.ledger, name: 'x', currency: 'AED', created_at_ms: 1 }, a.token)).status, 403)
  assert.equal((await call('PUT', '/ledger', { id: randomUUID(), name: 'x', currency: 'AED', created_at_ms: 1 }, a.token)).status, 409)
})

test('uploads are idempotent and validated', async () => {
  const p = await employee('cyril')
  const open = entry(p.ledger, 'OPENING_BALANCE', 0), buy = entry(p.ledger, 'PURCHASE', 300)
  assert.deepEqual(statuses(await push(p, open, buy)), ['inserted', 'inserted'])
  assert.deepEqual(statuses(await push(p, open, { ...buy, amount_minor: 1 })), ['exists', 'conflict'])
  const undo = entry(p.ledger, 'REVERSAL', 300, { direction: 'IN', reverses_id: buy.id })
  assert.deepEqual(statuses(await push(p,
    undo, { ...undo, id: randomUUID() }, entry(p.ledger, 'OPENING_BALANCE', 5), entry(p.ledger, 'PURCHASE', 0),
    entry(p.ledger, 'PURCHASE', 1.5), entry(p.ledger, 'PURCHASE', 5, { direction: 'IN' }), entry(p.ledger, 'REVERSAL', 5, { reverses_id: randomUUID() }),
  )), ['inserted', ...Array(6).fill('rejected')])
})

test('concurrent phones get ordered, gap-free pages', async () => {
  const people = await Promise.all(['dev1', 'dev2', 'dev3', 'dev4'].map(employee))
  await Promise.all(people.flatMap((p) => [1, 2, 3].map(() => push(p, ...Array.from({ length: 5 }, () => entry(p.ledger, 'PURCHASE', 10))))))
  const ids = new Set(); let after = 0
  for (;;) {
    const page = (await call('GET', `/entries?after=${after}&limit=7`, null, owner)).body
    page.rows.forEach((r) => ids.add(r.id)); after = page.next
    if (page.rows.length < 7) break
  }
  assert.equal(ids.size, await ctx.db.collection('entries').countDocuments())
  assert.ok(ids.size >= 60)
})

test('two people changing one shared record get a conflict, not a lost change', async () => {
  const p = await employee('emil')
  const row = (record, revision, body) => ({ operation: randomUUID(), record, revision, kind: 'shop', body, created: 1 })
  const record = randomUUID(), first = row(record, 1, '{"a":1}')
  assert.deepEqual(statuses(await call('POST', '/market', { rows: [first, row(record, 2, '{"a":2}')] }, owner)), ['inserted', 'inserted'])
  assert.deepEqual(statuses(await call('POST', '/market', { rows: [first, row(record, 2, '{"a":3}'), row(record, 3, '{"a":4}')] }, p.token)), ['exists', 'conflict', 'conflict'])
  assert.equal((await call('GET', '/market', null, p.token)).body.rows.length, 2)
})

test('blocking an employee signs them out at once and keeps their records', async () => {
  const p = await employee('farid')
  await push(p, entry(p.ledger, 'PURCHASE', 10))
  assert.equal((await call('POST', `/team/${p.id}`, { active: false }, owner)).status, 200)
  assert.equal((await call('GET', '/entries', null, p.token)).status, 401)
  assert.equal(await login('farid'), undefined)
  assert.equal(await ctx.db.collection('entries').countDocuments({ ledger_id: p.ledger }), 1)
  await call('POST', `/team/${p.id}`, { active: true, password: 'newpassword1' }, owner)
  assert.ok(await login('farid', 'newpassword1'))
})
