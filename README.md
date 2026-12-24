# MarketBook server

The phones talk to this server and the server talks to MongoDB. The MongoDB password exists only here.

| Collection | Contents |
|---|---|
| `users` | Owner and employees (a hash of the phone each login belongs to, and of the owner's password) |
| `ledgers` | One cash book per person |
| `entries` | Every purchase, expense, collection, handover and correction. Never edited or deleted |
| `market` | Every version of shared shops, products, trips, orders and stock |
| `sessions`, `loginFailures`, `counters` | Sign-in sessions, guessing limits and the download sequence |

An employee can download only their own entries. The owner downloads everyone's. Shared shop, order and
purchase records, including purchase costs, are visible to everyone who can sign in.

## Put it online

1. **MongoDB Atlas:** create a free cluster and a database user with a long random password. Under Network
   Access allow the hosting provider's addresses (`0.0.0.0/0` if they are not fixed). Copy the "Drivers"
   connection string.
2. **Create the owner's login.** Copy `.env.example` to `.env`, fill in `MONGODB_URI`, then:
   ```bash
   npm install
   OWNER_PASSWORD='choose-a-password' node --env-file=.env src/create-owner.js "Owner name" username
   ```
   Nobody types a password to sign in: the first phone to use a username within 7 days keeps it. The owner's
   password is for signing in without that phone. Running the command again resets both.
3. **Host it** anywhere that runs Node 20 or the Dockerfile with HTTPS. It runs on Render's free plan from the
   public GitHub repository `marketbook-server`, which holds a copy of this folder. Settings: Docker runtime,
   health check `/health`, and the environment variables `MONGODB_URI`, `MONGODB_DB` and
   `CLIENT_IP_HEADER=CF-Connecting-IP`. The free server sleeps after 15 idle minutes and takes about a minute to wake.
   `https://YOUR-APP.onrender.com/health` should show `{"ok":true}`.
4. **Connect the app:** put `API_URL=https://YOUR-APP.onrender.com` in `cloud.properties` and build the APK.
   Install that same APK on every phone.

## Tests

MongoDB must run as a replica set, because the server uses transactions (Atlas always does):

```bash
mongod --replSet rs0 --port 27117 --dbpath /path/to/empty/folder   # then run rs.initiate() once
npm test
```
