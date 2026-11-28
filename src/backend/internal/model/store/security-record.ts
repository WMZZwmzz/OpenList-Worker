import { getStorageBackend } from "./backend"
import { d1Driver } from "./driver/d1"
import type { Driver } from "./types"

async function storageFor(env: any): Promise<{ driver: Driver; bindings: any }> {
  if (env?.SECURITY_DB) {
    if (typeof env.SECURITY_DB.prepare !== "function") {
      throw new Error("SECURITY_DB must be a D1 database binding")
    }
    return { driver: d1Driver, bindings: { DB: env.SECURITY_DB } }
  }
  const { driver } = await getStorageBackend(env)
  return { driver, bindings: env }
}

const pending = new Map<string, Promise<unknown>>()
const expiringPrefixes = [
  "openlist_wa_chal_",
  "openlist_sso_state_",
  "openlist_sso_exchange_",
  "openlist_otp_pending_used_",
]
const SWEEP_INTERVAL_MS = 60_000
const SWEEP_PAGE_SIZE = 16
const sweeps = new WeakMap<object, Map<string, { next: number; cursor: string }>>()

function recordExpiry(key: string, value: string): number {
  if (key.startsWith("openlist_otp_pending_used_")) return Number(value) * 1000
  try {
    const exp = JSON.parse(value)?.exp
    return typeof exp === "number" ? exp : NaN
  } catch {
    return NaN
  }
}

/** Walk an indexed key range in small pages as new authentication records are written. */
async function sweepExpired(driver: Driver, bindings: any, key: string): Promise<void> {
  if (!driver.query || !driver.execute || !["d1", "do", "mysql"].includes(driver.name)) return
  const prefix = expiringPrefixes.find((entry) => key.startsWith(entry))
  if (!prefix) return
  const scope = bindings?.DB ?? bindings?.OPENLIST_DB ?? bindings?.DO ?? driver
  const owner = typeof scope === "object" ? scope : driver
  const name = `${bindings?.DO_ID ?? ""}:${prefix}`
  let cursors = sweeps.get(owner)
  if (!cursors) {
    cursors = new Map()
    sweeps.set(owner, cursors)
  }
  const now = Date.now()
  const state = cursors.get(name) ?? { next: 0, cursor: prefix }
  if (state.next > now) return
  state.next = now + SWEEP_INTERVAL_MS
  cursors.set(name, state)

  try {
    const mysql = driver.name === "mysql"
    const range = mysql ? "`key` LIKE ? ESCAPE '!'" : "`key` < ?"
    const end = mysql ? prefix.replaceAll("_", "!_") + "%" : prefix.slice(0, -1) + "`"
    const rows = await driver.query(
      `SELECT \`key\`, \`value\` FROM kv WHERE \`key\` > ? AND ${range} ORDER BY \`key\` LIMIT ${SWEEP_PAGE_SIZE}`,
      [state.cursor, end], bindings,
    )
    const expired = rows.filter((row) => {
      if (typeof row.key !== "string" || !row.key.startsWith(prefix) || typeof row.value !== "string") return false
      const exp = recordExpiry(row.key, row.value)
      return Number.isFinite(exp) && exp > 0 && exp <= now
    })
    if (expired.length) {
      const match = mysql ? "BINARY `value` = BINARY ?" : "`value` = ?"
      await driver.execute(
        `DELETE FROM kv WHERE ${expired.map(() => "(\`key\` = ? AND " + match + ")").join(" OR ")}`,
        expired.flatMap((row) => [row.key, row.value]), bindings,
      )
    }
    state.cursor = rows.length === SWEEP_PAGE_SIZE ? rows[rows.length - 1].key : prefix
  } catch {
    console.warn("[DB] Expired authentication record cleanup failed")
  }
}

async function serializeLocally<T>(key: string, task: () => Promise<T>): Promise<T> {
  const previous = pending.get(key)
  const active = Promise.resolve(previous).catch(() => {}).then(task)
  pending.set(key, active)
  try {
    return await active
  } finally {
    if (pending.get(key) === active) pending.delete(key)
  }
}

export const INITIALIZATION_CLAIM_KEY = "openlist_setup_claim_v1"

export class InitializationInProgressError extends Error {
  constructor() {
    super("Database initialization is already in progress")
  }
}

/** Hold the same claim for wizard setup and ADMIN_PASS bootstrap. */
export function withInitializationClaim<T>(
  env: any,
  initialize: (markPersisted: () => void) => Promise<T>,
): Promise<T> {
  return serializeLocally(INITIALIZATION_CLAIM_KEY, async () => {
    const { driver, bindings } = await storageFor(env)
    if (!driver.compareAndSet) return initialize(() => {})
    const keepOnSuccess = env?.SECURITY_DB && !(await getStorageBackend(env)).driver.compareAndSet
    const token = crypto.randomUUID()
    if (!(await driver.compareAndSet(INITIALIZATION_CLAIM_KEY, null, token, bindings))) {
      throw new InitializationInProgressError()
    }
    let persisted = false
    try {
      return await initialize(() => { persisted = true })
    } finally {
      if (!keepOnSuccess || !persisted) {
        await driver.compareAndSet(INITIALIZATION_CLAIM_KEY, token, null, bindings)
          .catch(() => console.error("[DB] Unable to release the initialization claim"))
      }
    }
  })
}

/**
 * Atomically update a security record on backends with conditional writes.
 * KV and Blob backends without SECURITY_DB retain local serialization only.
 * Return undefined from the callback to cancel the change, or null to delete.
 */
export async function updateSecurityRecord(
  env: any,
  key: string,
  update: (current: string | null) => string | null | undefined,
  expiresAt?: number,
): Promise<boolean> {
  const { driver, bindings } = await storageFor(env)
  const attempt = async (): Promise<boolean | undefined> => {
    const current = await driver.get(key, bindings)
    const next = update(current)
    if (next === undefined) return false
    if (driver.compareAndSet) {
      return (await driver.compareAndSet(key, current, next, bindings, expiresAt)) || undefined
    }
    if (next === null) await driver.delete(key, bindings)
    else await driver.put(key, next, bindings, expiresAt)
    return true
  }

  if (driver.compareAndSet) {
    for (let retry = 0; retry < 8; retry++) {
      const result = await attempt()
      if (result !== undefined) {
        if (result && expiresAt !== undefined) await sweepExpired(driver, bindings, key)
        return result
      }
    }
    throw new Error("Concurrent security record update could not be committed")
  }

  return (await serializeLocally(key, attempt)) === true
}

export async function saveSecurityRecord(env: any, key: string, value: string, expiresAt: number): Promise<void> {
  if (!(await updateSecurityRecord(env, key, (current) => current === null ? value : undefined, expiresAt))) {
    throw new Error("Security record already exists")
  }
}

/** Consume once, before the calling route can issue credentials. */
export async function takeSecurityRecord(env: any, key: string): Promise<string | null> {
  let record: string | null = null
  const consumed = await updateSecurityRecord(env, key, (current) => {
    record = current
    return current === null ? undefined : null
  })
  return consumed ? record : null
}
