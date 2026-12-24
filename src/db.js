import { MongoClient } from 'mongodb'

/** Connects and makes sure the indexes that protect the books exist. */
export async function connect(uri, name = 'marketbook') {
  const client = new MongoClient(uri)
  await client.connect()
  const db = client.db(name)
  const onlyWhenSet = (field) => ({ unique: true, partialFilterExpression: { [field]: { $type: 'string' } } })
  await Promise.all([
    db.collection('users').createIndex({ username: 1 }, { unique: true }),
    db.collection('users').createIndex({ role: 1 }, { unique: true, partialFilterExpression: { role: 'owner' } }),
    db.collection('sessions').createIndex({ expires: 1 }, { expireAfterSeconds: 0 }),
    db.collection('sessions').createIndex({ user: 1 }),
    db.collection('loginFailures').createIndex({ expires: 1 }, { expireAfterSeconds: 0 }),
    db.collection('ledgers').createIndex({ user: 1 }, { unique: true }),
    db.collection('entries').createIndex({ seq: 1 }, { unique: true }),
    db.collection('entries').createIndex({ ledger_id: 1, seq: 1 }),
    db.collection('entries').createIndex({ reverses_id: 1 }, onlyWhenSet('reverses_id')),
    db.collection('entries').createIndex({ replaces_id: 1 }, onlyWhenSet('replaces_id')),
    db.collection('entries').createIndex({ ledger_id: 1, entry_type: 1 },
      { unique: true, partialFilterExpression: { entry_type: 'OPENING_BALANCE' } }),
    db.collection('market').createIndex({ seq: 1 }, { unique: true }),
    db.collection('market').createIndex({ record: 1, revision: 1 }, { unique: true }),
    db.collection('counters').updateOne({ _id: 'seq' }, { $setOnInsert: { value: 0 } }, { upsert: true }),
  ])
  return { client, db }
}

/**
 * Runs [work] in a transaction that first takes the single sequence counter. That makes writers
 * queue, so sequence numbers become visible in order and a phone reading "everything after N" can
 * never skip a record that commits late.
 */
export function inOrder(client, db, work) {
  return client.withSession((session) => session.withTransaction(async () => {
    const counters = db.collection('counters')
    const start = await counters.findOneAndUpdate({ _id: 'seq' }, { $inc: { writes: 1 } }, { session, returnDocument: 'after' })
    let seq = start.value
    const result = await work(session, () => ++seq)
    if (seq !== start.value) await counters.updateOne({ _id: 'seq' }, { $set: { value: seq } }, { session })
    return result
  }, { readConcern: { level: 'snapshot' }, writeConcern: { w: 'majority' } }))
}
