import { createHash, randomBytes, randomUUID } from 'node:crypto'
import express from 'express'
import { Long } from 'mongodb'
import { inOrder } from './db.js'
import { checkPassword, hashPassword } from './passwords.js'

const SESSION_MS = 90 * 24 * 3600_000
/** How long a new or re-allowed login waits for the first phone that uses it. */
export const CLAIM_MS = 7 * 24 * 3600_000
const FAILURE_WINDOW_MS = 15 * 60_000
const MAX_AMOUNT = 1_000_000_000_000
const UUID = /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/
const DIRECTIONS = {
  OPENING_BALANCE: 'IN', COLLECTED_MONEY: 'IN',
  PURCHASE: 'OUT', PETROL: 'OUT', OTHER_EXPENSE: 'OUT',
  CASH_ADJUSTMENT: null, REVERSAL: null,
}
const FIELDS = ['ledger_id', 'entry_type', 'amount_minor', 'direction', 'party', 'description', 'category',
  'effective_at_ms', 'created_at_ms', 'reverses_id', 'replaces_id', 'device_id']
const KINDS = ['shop', 'product', 'unit', 'trip', 'order', 'stock', 'hold']

class HttpError extends Error {
  constructor(status, code) { super(code); this.status = status; this.code = code }
}
const need = (ok, status, code) => { if (!ok) throw new HttpError(status, code) }
const isText = (v, max) => typeof v === 'string' && v.length <= max
const isId = (v) => typeof v === 'string' && UUID.test(v)
const isTime = (v) => Number.isSafeInteger(v) && v >= 0
const digest = (token) => createHash('sha256').update(token).digest('hex')

function entryProblem(e, ledgerId) {
  if (!e || !isId(e.id)) return 'invalid_id'
  if (e.ledger_id !== ledgerId) return 'ledger_mismatch'
  if (!Object.hasOwn(DIRECTIONS, e.entry_type)) return 'invalid_type'
  if (e.direction !== 'IN' && e.direction !== 'OUT') return 'invalid_direction'
  if (DIRECTIONS[e.entry_type] && DIRECTIONS[e.entry_type] !== e.direction) return 'invalid_direction'
  if (!Number.isSafeInteger(e.amount_minor) || e.amount_minor > MAX_AMOUNT || e.amount_minor < 0) return 'invalid_amount'
  if (e.amount_minor === 0 && e.entry_type !== 'OPENING_BALANCE') return 'invalid_amount'
  if (!isTime(e.effective_at_ms) || !isTime(e.created_at_ms) || !isText(e.device_id, 100)) return 'invalid_entry'
  for (const f of ['party', 'description', 'category']) if (e[f] != null && !isText(e[f], 2000)) return 'invalid_text'
  for (const f of ['reverses_id', 'replaces_id']) if (e[f] != null && !isId(e[f])) return 'invalid_reference'
  if ((e.entry_type === 'REVERSAL') !== (e.reverses_id != null)) return 'invalid_reversal'
  return null
}

export function createApp({ client, db, trustProxy = 0, clientIpHeader }) {
  const users = db.collection('users')
  const sessions = db.collection('sessions')
  const failures = db.collection('loginFailures')
  const ledgers = db.collection('ledgers')
  const entries = db.collection('entries')
  const market = db.collection('market')
  const dummyHash = hashPassword(randomUUID())

  const app = express()
  app.disable('x-powered-by')
  app.set('trust proxy', trustProxy)
  app.use(express.json({ limit: '4mb' }))

  const publicUser = (u) => ({ id: u._id, name: u.name, username: u.username, role: u.role, active: u.active })
  const publicLedger = (l) => l && ({ id: l._id, name: l.name, currency: l.currency, created_at_ms: l.created_at_ms })
  const sessionBody = async (token, user) => ({
    token, expires_in: SESSION_MS / 1000, user: publicUser(user), ledger: publicLedger(await ledgers.findOne({ user: user._id })) ?? null,
  })

  const signedIn = async (req, _res, next) => {
    const token = /^Bearer (\S+)$/.exec(req.get('authorization') ?? '')?.[1]
    need(token, 401, 'not_signed_in')
    const session = await sessions.findOne({ _id: digest(token), expires: { $gt: new Date() } })
    const user = session && await users.findOne({ _id: session.user, active: true })
    need(user, 401, 'not_signed_in')
    req.token = token
    req.user = user
    next()
  }
  const ownerOnly = (req, _res, next) => { need(req.user.role === 'owner', 403, 'owner_only'); next() }

  app.get('/health', async (_req, res) => { await db.command({ ping: 1 }); res.json({ ok: true }) })

  // ---------------------------------------------------------------- sign in

  /**
   * People sign in with only their username. A login belongs to the first phone that uses it, and any other
   * phone is refused until the owner allows one. The old phone is then signed out.
   */
  const claim = async (username, device) => {
    const key = digest(device), before = await users.findOneAndUpdate(
      { username, active: true, $or: [{ device: key }, { open_until: { $gt: new Date() } }] },
      { $set: { device: key }, $unset: { open_until: '' } }, { returnDocument: 'before' })
    if (before && before.device !== key) await sessions.deleteMany({ user: before._id })
    return before
  }
  /** The password, which only the owner has, also works on phones the login does not belong to. */
  const withPassword = async (username, password) => {
    const user = await users.findOne({ username })
    return await checkPassword(password, user?.password ?? await dummyHash) && user?.active ? user : null
  }

  app.post('/auth/login', async (req, res) => {
    const { username, password, device } = req.body ?? {}
    need(isText(username, 100) && (password === undefined ? isText(device, 100) && device.length >= 16 : isText(password, 200)), 400, 'invalid_request')
    const name = username.trim().toLowerCase()
    // A tight limit per phone, and a wider one per account for guesses spread over many addresses.
    const address = (clientIpHeader && req.get(clientIpHeader)) || req.ip
    const limits = [[`${name}|${address}`, 10], [name, 100]]
    const counts = await failures.find({ _id: { $in: limits.map(([key]) => key) }, expires: { $gt: new Date() } }).toArray()
    need(limits.every(([key, max]) => (counts.find((c) => c._id === key)?.count ?? 0) < max), 429, 'too_many_attempts')

    const user = password === undefined ? await claim(name, device) : await withPassword(name, password)
    if (!user) {
      const expires = new Date(Date.now() + FAILURE_WINDOW_MS)
      for (const [key] of limits) await failures.updateOne({ _id: key }, { $inc: { count: 1 }, $set: { expires } }, { upsert: true })
      throw new HttpError(401, password === undefined ? 'phone_not_allowed' : 'invalid_credentials')
    }
    await failures.deleteOne({ _id: limits[0][0] })
    const token = randomBytes(32).toString('base64url')
    await sessions.insertOne({ _id: digest(token), user: user._id, expires: new Date(Date.now() + SESSION_MS) })
    res.json(await sessionBody(token, user))
  })

  app.post('/auth/refresh', signedIn, async (req, res) => {
    await sessions.updateOne({ _id: digest(req.token) }, { $set: { expires: new Date(Date.now() + SESSION_MS) } })
    res.json(await sessionBody(req.token, req.user))
  })

  app.post('/auth/logout', signedIn, async (req, res) => {
    await sessions.deleteOne({ _id: digest(req.token) })
    res.json({ ok: true })
  })

  // ---------------------------------------------------------------- team

  app.get('/team', signedIn, ownerOnly, async (_req, res) => {
    const [people, books] = await Promise.all([users.find().sort({ role: -1, name: 1 }).toArray(), ledgers.find().toArray()])
    res.json(people.map((u) => {
      const book = books.find((l) => l.user === u._id)
      return { ...publicUser(u), ledger: publicLedger(book) ?? null, last_sync_ms: book?.last_sync_ms ?? null }
    }))
  })

  app.post('/team', signedIn, ownerOnly, async (req, res) => {
    const { name, username } = req.body ?? {}
    need(isText(name, 80) && name.trim(), 400, 'invalid_name')
    need(isText(username, 100) && /^[^\s|]{3,}$/.test(username.trim()), 400, 'invalid_username')
    const user = {
      _id: randomUUID(), name: name.trim(), username: username.trim().toLowerCase(), role: 'employee', active: true,
      open_until: new Date(Date.now() + CLAIM_MS), created: new Date(),
    }
    try { await users.insertOne(user) } catch (e) {
      if (e.code === 11000) throw new HttpError(409, 'username_taken')
      throw e
    }
    res.status(201).json({ ...publicUser(user), ledger: null, last_sync_ms: null })
  })

  app.post('/team/:id', signedIn, ownerOnly, async (req, res) => {
    const { active, allow_phone: allowPhone } = req.body ?? {}
    const user = await users.findOne({ _id: req.params.id })
    need(user, 404, 'not_found')
    const set = {}
    if (active !== undefined) {
      need(typeof active === 'boolean', 400, 'invalid_request')
      need(user.role !== 'owner', 400, 'owner_must_stay_active')
      set.active = active
    }
    if (allowPhone === true) set.open_until = new Date(Date.now() + CLAIM_MS)
    need(Object.keys(set).length, 400, 'invalid_request')
    await users.updateOne({ _id: user._id }, { $set: set })
    if (set.active === false) await sessions.deleteMany({ user: user._id })
    res.json({ ok: true })
  })

  // ---------------------------------------------------------------- cash

  /** Each person has exactly one cash book, so nobody's cash can be counted twice. */
  app.put('/ledger', signedIn, async (req, res) => {
    const { id, name, currency, created_at_ms } = req.body ?? {}
    need(isId(id) && isText(name, 200) && /^[A-Z]{3}$/.test(currency) && isTime(created_at_ms), 400, 'invalid_ledger')
    const byId = await ledgers.findOne({ _id: id })
    need(!byId || byId.user === req.user._id, 403, 'ledger_owned_by_other_account')
    if (!byId) {
      try { await ledgers.insertOne({ _id: id, user: req.user._id, name, currency, created_at_ms }) } catch (e) {
        if (e.code !== 11000) throw e
        const now = await ledgers.findOne({ _id: id, user: req.user._id })
        need(now, 409, 'account_has_other_ledger')
      }
    }
    await ledgers.updateOne({ _id: id }, { $set: { last_sync_ms: Date.now() } })
    res.json({ ok: true })
  })

  app.post('/entries', signedIn, async (req, res) => {
    const { ledger_id: ledgerId, entries: batch } = req.body ?? {}
    need(isId(ledgerId) && Array.isArray(batch) && batch.length <= 500, 400, 'invalid_batch')
    const ledger = await ledgers.findOne({ _id: ledgerId })
    need(ledger, 404, 'ledger_not_found')
    need(ledger.user === req.user._id, 403, 'ledger_owned_by_other_account')

    const acks = await inOrder(client, db, async (session, nextSeq) => {
      const refs = batch.flatMap((e) => [e?.id, e?.reverses_id, e?.replaces_id]).filter(isId)
      const known = new Map()
      for (const row of await entries.find({ _id: { $in: refs } }, { session }).toArray()) known.set(row._id, row)
      const reversed = new Set(), replaced = new Set()
      const links = await entries.find({ $or: [{ reverses_id: { $in: refs } }, { replaces_id: { $in: refs } }] }, { session }).toArray()
      for (const row of links) { if (row.reverses_id) reversed.add(row.reverses_id); if (row.replaces_id) replaced.add(row.replaces_id) }
      let opened = Boolean(await entries.findOne({ ledger_id: ledgerId, entry_type: 'OPENING_BALANCE' }, { session }))

      const fresh = []
      const result = batch.map((e) => {
        const reject = (detail) => ({ id: String(e?.id), status: 'rejected', detail })
        const problem = entryProblem(e, ledgerId)
        if (problem) return reject(problem)
        const prior = known.get(e.id)
        if (prior) return { id: e.id, status: FIELDS.every((f) => (prior[f] ?? null) === (e[f] ?? null)) ? 'exists' : 'conflict' }
        if (e.reverses_id) {
          const target = known.get(e.reverses_id)
          if (!target || target.ledger_id !== ledgerId || ['REVERSAL', 'OPENING_BALANCE'].includes(target.entry_type)) return reject('reversal_target_missing')
          if (reversed.has(e.reverses_id)) return reject('already_reversed')
          reversed.add(e.reverses_id)
        }
        if (e.replaces_id) {
          if (known.get(e.replaces_id)?.ledger_id !== ledgerId) return reject('replaced_entry_missing')
          if (replaced.has(e.replaces_id)) return reject('already_replaced')
          replaced.add(e.replaces_id)
        }
        if (e.entry_type === 'OPENING_BALANCE') {
          if (opened) return reject('opening_balance_exists')
          opened = true
        }
        const row = { _id: e.id }
        for (const f of FIELDS) row[f] = e[f] ?? null
        known.set(e.id, row)
        fresh.push({ ...row, amount_minor: Long.fromNumber(e.amount_minor), user: req.user._id, seq: nextSeq(), received: new Date() })
        return { id: e.id, status: 'inserted' }
      })
      if (fresh.length) await entries.insertMany(fresh, { session })
      return result
    })
    res.json(acks)
  })

  const paging = (req) => {
    const after = Number(req.query.after ?? 0), limit = Number(req.query.limit ?? 500)
    need(isTime(after) && Number.isSafeInteger(limit) && limit >= 1 && limit <= 1000, 400, 'invalid_page')
    return { after, limit }
  }

  /** The owner receives everyone's entries. An employee receives only their own. */
  app.get('/entries', signedIn, async (req, res) => {
    const { after, limit } = paging(req)
    const filter = { seq: { $gt: after } }
    if (req.user.role !== 'owner') filter.ledger_id = (await ledgers.findOne({ user: req.user._id }))?._id ?? 'none'
    const rows = await entries.find(filter).sort({ seq: 1 }).limit(limit).toArray()
    res.json({
      rows: rows.map((row) => ({ id: row._id, ...Object.fromEntries(FIELDS.map((f) => [f, row[f]])) })),
      next: rows.at(-1)?.seq ?? after,
    })
  })

  // ---------------------------------------------------------------- shops, orders and purchases (shared)

  app.post('/market', signedIn, async (req, res) => {
    const rows = req.body?.rows
    need(Array.isArray(rows) && rows.length <= 500, 400, 'invalid_batch')
    for (const r of rows) {
      need(r && isId(r.operation) && isText(r.record, 200) && r.record && KINDS.includes(r.kind)
        && Number.isSafeInteger(r.revision) && r.revision >= 1 && isText(r.body, 500_000) && isTime(r.created), 400, 'invalid_record')
    }
    const acks = await inOrder(client, db, async (session, nextSeq) => {
      const byOp = new Map((await market.find({ _id: { $in: rows.map((r) => r.operation) } }, { session }).toArray()).map((r) => [r._id, r]))
      const heads = new Map((await market.aggregate([
        { $match: { record: { $in: rows.map((r) => r.record) } } },
        { $sort: { record: 1, revision: -1 } },
        { $group: { _id: '$record', revision: { $first: '$revision' }, kind: { $first: '$kind' } } },
      ], { session }).toArray()).map((h) => [h._id, h]))
      const fresh = [], stale = new Set()
      const result = rows.map((r) => {
        const prior = byOp.get(r.operation)
        if (prior) return { id: r.operation, status: prior.record === r.record && prior.body === r.body ? 'exists' : 'conflict' }
        const head = heads.get(r.record)
        // Someone else changed this record first. The phone downloads that change, merges and tries again.
        // Its later changes to the same record in this batch build on the refused one, so they wait too.
        if (stale.has(r.record) || r.revision !== (head?.revision ?? 0) + 1 || (head && head.kind !== r.kind)) {
          stale.add(r.record)
          return { id: r.operation, status: 'conflict' }
        }
        const row = { _id: r.operation, record: r.record, revision: r.revision, kind: r.kind, body: r.body, created: r.created }
        heads.set(r.record, row)
        byOp.set(r.operation, row)
        fresh.push({ ...row, user: req.user._id, seq: nextSeq(), received: new Date() })
        return { id: r.operation, status: 'inserted' }
      })
      if (fresh.length) await market.insertMany(fresh, { session })
      return result
    })
    res.json(acks)
  })

  app.get('/market', signedIn, async (req, res) => {
    const { after, limit } = paging(req)
    const rows = await market.find({ seq: { $gt: after } }).sort({ seq: 1 }).limit(limit).toArray()
    res.json({
      rows: rows.map((r) => ({ operation: r._id, record: r.record, revision: r.revision, kind: r.kind, body: r.body, created: r.created })),
      next: rows.at(-1)?.seq ?? after,
    })
  })

  app.use((_req, _res, next) => next(new HttpError(404, 'not_found')))
  app.use((err, _req, res, _next) => {
    const status = err.status ?? 500
    if (status >= 500) console.error(err)
    res.status(status).json({ error: status >= 500 ? 'server_error' : err.code ?? 'invalid_request' })
  })
  return app
}
