import { createApp } from './app.js'
import { connect } from './db.js'

const { MONGODB_URI, MONGODB_DB, PORT = '8080', TRUST_PROXY = '1', CLIENT_IP_HEADER } = process.env
if (!MONGODB_URI) throw new Error('Set MONGODB_URI')

const { client, db } = await connect(MONGODB_URI, MONGODB_DB)
// CLIENT_IP_HEADER names a header the host itself always sets, such as Fly-Client-IP.
// Hosting platforms put one proxy in front of the server. Set TRUST_PROXY=0 when there is none.
const server = createApp({ client, db, trustProxy: Number(TRUST_PROXY), clientIpHeader: CLIENT_IP_HEADER }).listen(Number(PORT), () => console.log(`MarketBook server on port ${PORT}`))

for (const signal of ['SIGINT', 'SIGTERM']) process.once(signal, () => server.close(() => client.close()))
