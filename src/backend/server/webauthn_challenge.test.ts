import assert from "node:assert/strict"
import { DatabaseSync, type SQLInputValue } from "node:sqlite"
import test from "node:test"
import {
  __resetDbCacheForTest,
  getDb,
  readPersistedSecret,
  saveDb,
} from "../internal/model/db"
import { d1Driver } from "../internal/model/store/driver/d1"
import {
  INITIALIZATION_CLAIM_KEY,
  InitializationInProgressError,
  withInitializationClaim,
} from "../internal/model/store/security-record"
import { consumeChallenge, issueChallenge } from "./webauthn"

const CHALLENGE_PREFIX = "openlist_wa_chal_"
const session = { challenge: "f036-challenge-value", userVerification: "preferred" }

function d1Binding(sqlite: DatabaseSync) {
  return {
    prepare(sql: string) {
      const statement = sqlite.prepare(sql)
      const bind = (...args: SQLInputValue[]) => ({
        run: async () => statement.run(...args),
        first: async () => statement.get(...args) ?? null,
        all: async () => ({ results: statement.all(...args) }),
      })
      return { ...bind(), bind }
    },
  }
}

test("WebAuthn stores one challenge and removes it during consumption", async () => {
  __resetDbCacheForTest()
  const c = { env: {} }
  const id = await issueChallenge(c, session)
  assert.ok(await readPersistedSecret(c.env, CHALLENGE_PREFIX + id))
  assert.equal((await consumeChallenge(c, id))?.challenge, session.challenge)
  assert.equal(await consumeChallenge(c, id), null)
  assert.equal(await readPersistedSecret(c.env, CHALLENGE_PREFIX + id), null)
})

test("concurrent WebAuthn consumers share one atomic SQLite record", async (t) => {
  const sqlite = new DatabaseSync(":memory:")
  t.after(() => sqlite.close())
  const issuer = { env: { SECURITY_DB: d1Binding(sqlite) } }
  const consumer = { env: { SECURITY_DB: d1Binding(sqlite) } }
  const id = await issueChallenge(issuer, session)
  const results = await Promise.all([
    consumeChallenge(issuer, id),
    consumeChallenge(consumer, id),
  ])
  assert.deepEqual(results.flatMap((record) => record ? [record.challenge] : []), [session.challenge])
  assert.equal(await consumeChallenge(consumer, id), null)
})

test("issuing a challenge prunes expired SQLite challenges while preserving live records", async (t) => {
  const sqlite = new DatabaseSync(":memory:")
  t.after(() => sqlite.close())
  const binding = d1Binding(sqlite)
  const env = { DB: binding }
  const expired = CHALLENGE_PREFIX + "expired"
  const live = CHALLENGE_PREFIX + "live"
  const unrelated = "openlist_other_record"
  const old = JSON.stringify({ ...session, exp: Date.now() - 1_000 })
  await d1Driver.put(expired, old, env)
  await d1Driver.put(unrelated, old, env)
  await d1Driver.put(live, JSON.stringify({ ...session, exp: Date.now() + 60_000 }), env)
  const id = await issueChallenge({ env: { SECURITY_DB: binding } }, session)
  assert.equal(await d1Driver.get(expired, env), null)
  assert.equal(await d1Driver.get(unrelated, env), old)
  assert.ok(await d1Driver.get(live, env))
  assert.ok(await d1Driver.get(CHALLENGE_PREFIX + id, env))
})

test("the shared database rejects a competing initialization claim", async (t) => {
  const sqlite = new DatabaseSync(":memory:")
  t.after(() => sqlite.close())
  const first = { DB: d1Binding(sqlite) }
  const second = { SECURITY_DB: d1Binding(sqlite) }
  assert.equal(await d1Driver.compareAndSet!(INITIALIZATION_CLAIM_KEY, null, "first", first), true)
  await assert.rejects(
    withInitializationClaim(second, async () => assert.fail("competing claim was accepted")),
    InitializationInProgressError,
  )
  assert.equal(await d1Driver.compareAndSet!(INITIALIZATION_CLAIM_KEY, "first", null, first), true)
  assert.equal(await withInitializationClaim(second, async () => "initialized"), "initialized")
  assert.equal(await d1Driver.get(INITIALIZATION_CLAIM_KEY, first), null)
})

test("D1 map commits reject stale configuration and keep unsaved edits out of the cache", async (t) => {
  __resetDbCacheForTest()
  const sqlite = new DatabaseSync(":memory:")
  t.after(() => {
    __resetDbCacheForTest()
    sqlite.close()
  })
  const env = { DB: d1Binding(sqlite), DB_DRIVER: "d1", DB_FORMAT: "map", DB_CIPHER: "none" }
  const first = await getDb(env)
  const second = await getDb(env)
  assert.notEqual(first, second)
  first.settings.find((setting: any) => setting.key === "site_title").value = "First commit"
  second.settings.find((setting: any) => setting.key === "site_title").value = "Stale commit"
  assert.equal(await saveDb(first, env), true)
  await assert.rejects(saveDb(second, env, { force: true }), /changed concurrently/)
  const persisted = await getDb(env)
  assert.equal(persisted.settings.find((setting: any) => setting.key === "site_title").value, "First commit")
})
