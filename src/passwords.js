import { randomBytes, scrypt, timingSafeEqual } from 'node:crypto'
import { promisify } from 'node:util'

const derive = promisify(scrypt)

export async function hashPassword(password) {
  const salt = randomBytes(16)
  return `${salt.toString('base64')}.${(await derive(password, salt, 64)).toString('base64')}`
}

export async function checkPassword(password, stored) {
  const [salt, hash] = stored.split('.').map((part) => Buffer.from(part, 'base64'))
  return timingSafeEqual(await derive(password, salt, 64), hash)
}
