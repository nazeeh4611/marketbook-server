// Creates the business owner's login, or resets it if the owner already exists. The next phone that signs in
// with the username within 7 days becomes the owner's phone. The password also works on any other phone.
//   OWNER_PASSWORD='...' node --env-file=.env src/create-owner.js "Owner name" username
import { randomUUID } from 'node:crypto'
import { CLAIM_MS } from './app.js'
import { connect } from './db.js'
import { hashPassword } from './passwords.js'

const [name, username] = process.argv.slice(2)
const password = process.env.OWNER_PASSWORD ?? ''
if (!name || !/^[^\s|]{3,}$/.test(username ?? '') || password.length < 8) {
  console.error('Usage: OWNER_PASSWORD=<at least 8 characters> node --env-file=.env src/create-owner.js "Owner name" username')
  process.exit(1)
}
const { client, db } = await connect(process.env.MONGODB_URI, process.env.MONGODB_DB)
try {
  const users = db.collection('users')
  const login = { name, username: username.toLowerCase(), password: await hashPassword(password), open_until: new Date(Date.now() + CLAIM_MS) }
  const owner = await users.findOne({ role: 'owner' })
  if (owner) {
    await users.updateOne({ _id: owner._id }, { $set: login, $unset: { device: '' } })
    await db.collection('sessions').deleteMany({ user: owner._id })
    console.log(`Owner login updated: ${login.username}`)
  } else {
    await users.insertOne({ _id: randomUUID(), ...login, role: 'owner', active: true, created: new Date() })
    console.log(`Owner login created: ${login.username}`)
  }
} finally {
  await client.close()
}
