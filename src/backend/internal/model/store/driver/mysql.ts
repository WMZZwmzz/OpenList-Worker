/**
 * MySQL 驱动（Node.js 容器模式）
 * 
 * 通过 mysql2/promise 动态加载，仅在 Node.js 运行时可用。
 * 
 * 环境变量：
 * - MYSQL_URLS（优先，连接串）
 * - MYSQL_HOST, MYSQL_PORT, MYSQL_USER, MYSQL_PASS, MYSQL_NAME
 */
import type { Driver } from "../types"
import { buildDdl, getTablePrefix, KV_SCHEMA_MYSQL } from "../schema"

function isNode(): boolean {
  return typeof process !== "undefined" && process.release?.name === "node"
}

function getMysqlConfig(env: any): any | null {
  const e = env || (typeof process !== "undefined" ? process.env : {}) || {}
  const url = e?.MYSQL_URLS
  if (url) return url

  const host = e?.MYSQL_HOST
  if (!host) return null
  const local = ["localhost", "127.0.0.1", "::1"].includes(String(host).toLowerCase())
  const ca = typeof e?.MYSQL_SSL_CA === "string" ? e.MYSQL_SSL_CA : ""
  return {
    host,
    port: Number(e?.MYSQL_PORT || 3306),
    user: e?.MYSQL_USER || "",
    password: e?.MYSQL_PASS || "",
    database: e?.MYSQL_NAME || "",
    ...(!local || ca ? { ssl: { rejectUnauthorized: true, verifyIdentity: true, minVersion: "TLSv1.2", ...(ca ? { ca } : {}) } } : {}),
  }
}

let _pool: any = null
let _poolKey: string | null = null
/** 并发首调共享的同一次建池（F-086：避免两个请求各建一个池、弃其一泄漏）。 */
let _poolPending: Promise<any> | null = null
let _poolPendingKey: string | null = null

async function getPool(env: any): Promise<any | null> {
  const config = getMysqlConfig(env)
  if (!config) return null
  const key = JSON.stringify(config)
  if (_pool && _poolKey === key) return _pool
  if (_poolPending && _poolPendingKey === key) return _poolPending

  const pending = (async () => {
    // 动态 import，避免打包到 Workers
    const specifier = "mysql2/promise"
    const { createPool } = await import(specifier)
    const pool = createPool(config)
    const previous = _pool
    _pool = pool
    _poolKey = key
    // F-086：被替换的旧池必须显式关闭，否则 mysql2 默认 connectionLimit=10 的
    // 空闲连接会随池对象一直存活到进程结束。旧池上的在途查询由它自己收尾，
    // end() 只会阻止新连接并关闭空闲连接。
    if (previous && typeof previous.end === "function") {
      Promise.resolve()
        .then(() => previous.end())
        .catch(() => {})
    }
    return pool
  })()

  _poolPending = pending
  _poolPendingKey = key
  try {
    return await pending
  } finally {
    if (_poolPending === pending) {
      _poolPending = null
      _poolPendingKey = null
    }
  }
}

/**
 * schema 初始化标记：以**池对象**为键（F-086）。
 *
 * 历史实现只按表前缀去重（`_schemaInitedPrefix`），而连接池按完整配置键控：
 * 同进程内换一套 MySQL 配置（另一个库）会拿到新池、却因为前缀没变而跳过建表，
 * 之后所有查询都报 table doesn't exist。与 d1.ts 用 WeakMap 以绑定对象为键
 * 的做法对齐：一个池 = 一次 DDL 执行。
 */
const schemaInitedByPool = new WeakMap<object, string>()

async function ensureSchema(pool: any, env?: any): Promise<void> {
  const prefix = getTablePrefix(env)
  if (schemaInitedByPool.get(pool) === prefix) return
  // KV 表（map/key 格式）+ 列式表（sql 格式）一并创建
  for (const ddl of [...KV_SCHEMA_MYSQL, ...buildDdl("mysql", env)]) {
    await pool.query(ddl)
  }
  schemaInitedByPool.set(pool, prefix)
}

export const mysqlDriver: Driver = {
  name: "mysql",

  async isAvailable(env?: any): Promise<boolean> {
    if (!isNode()) return false
    return getMysqlConfig(env) != null
  },

  async init(env?: any): Promise<void> {
    const pool = await getPool(env)
    if (pool) await ensureSchema(pool)
  },

  async get(key: string, env?: any): Promise<string | null> {
    const pool = await getPool(env)
    if (!pool) throw new Error("MySQL pool not available")

    await ensureSchema(pool, env)
    const [rows]: any[] = await pool.query(
      "SELECT `value` FROM `kv` WHERE `key` = ?",
      [key]
    )
    return rows?.[0]?.value || null
  },

  async put(key: string, value: string, env?: any): Promise<void> {
    const pool = await getPool(env)
    if (!pool) throw new Error("MySQL pool not available")

    await ensureSchema(pool, env)
    await pool.query(
      "INSERT INTO `kv` (`key`, `value`) VALUES (?, ?) ON DUPLICATE KEY UPDATE `value` = VALUES(`value`)",
      [key, value]
    )
  },

  async delete(key: string, env?: any): Promise<void> {
    const pool = await getPool(env)
    if (!pool) throw new Error("MySQL pool not available")

    await ensureSchema(pool, env)
    await pool.query("DELETE FROM `kv` WHERE `key` = ?", [key])
  },

  async compareAndSet(key, expected, value, env) {
    if (expected === null && value === null) return (await mysqlDriver.get(key, env)) === null
    const pool = await getPool(env)
    if (!pool) throw new Error("MySQL pool not available")
    await ensureSchema(pool, env)
    if (expected === null) {
      try {
        await pool.execute("INSERT INTO `kv` (`key`, `value`) VALUES (?, ?)", [key, value])
        return true
      } catch (err: any) {
        if (err?.code === "ER_DUP_ENTRY") return false
        throw err
      }
    }
    const [result] = value === null
      ? await pool.execute("DELETE FROM `kv` WHERE `key` = ? AND BINARY `value` = BINARY ?", [key, expected])
      : await pool.execute("UPDATE `kv` SET `value` = ? WHERE `key` = ? AND BINARY `value` = BINARY ?", [value, key, expected])
    return result.affectedRows === 1
  },

  async list(prefix: string, env?: any): Promise<string[]> {
    const pool = await getPool(env)
    if (!pool) throw new Error("MySQL pool not available")

    await ensureSchema(pool, env)
    const [rows]: any[] = await pool.query(
      "SELECT `key` FROM `kv` WHERE `key` LIKE ? ORDER BY `key`",
      [`${prefix}%`]
    )
    return (rows || []).map((r: any) => r.key)
  },

  async query(sql: string, params: any[], env?: any): Promise<any[]> {
    const pool = await getPool(env)
    if (!pool) throw new Error("MySQL pool not available")

    await ensureSchema(pool, env)
    const [rows]: any[] = await pool.query(sql, params)
    return rows || []
  },

  async execute(sql: string, params: any[], env?: any): Promise<void> {
    const pool = await getPool(env)
    if (!pool) throw new Error("MySQL pool not available")

    await ensureSchema(pool, env)
    await pool.query(sql, params)
  },

  async batch(
    statements: Array<{ sql: string; params: any[] }>,
    env?: any
  ): Promise<void> {
    const pool = await getPool(env)
    if (!pool) throw new Error("MySQL pool not available")

    await ensureSchema(pool, env)
    const conn = await pool.getConnection()
    try {
      await conn.beginTransaction()
      for (const stmt of statements) {
        await conn.query(stmt.sql, stmt.params)
      }
      await conn.commit()
    } catch (err) {
      try {
        await conn.rollback()
      } catch {}
      throw err
    } finally {
      conn.release()
    }
  },

  async health(env?: any): Promise<any> {
    if (!isNode()) {
      return {
        configured: false,
        connected: false,
        platform: "MySQL (mysql2)",
        mode: "mysql",
        error: "MySQL backend requires Node.js runtime",
      }
    }
    
    const config = getMysqlConfig(env)
    if (!config) {
      return {
        configured: false,
        connected: false,
        platform: "MySQL (mysql2)",
        mode: "mysql",
        error: "MySQL config not found (expected MYSQL_URLS or MYSQL_HOST)",
      }
    }
    
    try {
      const pool = await getPool(env)
      await pool.query("SELECT 1")
      return {
        configured: true,
        connected: true,
        platform: "MySQL (mysql2)",
        mode: "mysql",
      }
    } catch (err: any) {
      return {
        configured: true,
        connected: false,
        platform: "MySQL (mysql2)",
        mode: "mysql",
        error: err?.message || String(err),
      }
    }
  },
}
