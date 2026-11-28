/** Validate a configured origin before sending the EdgeOne KV credential. */
export function sanitizeProxyOrigin(raw: unknown): string | null {
  if (typeof raw !== "string" || !raw.trim()) return null
  try {
    const url = new URL(raw.trim())
    const loopback = ["localhost", "127.0.0.1", "[::1]"].includes(url.hostname)
    const secure = url.protocol === "https:" || (loopback && url.protocol === "http:")
    if (!secure || url.username || url.password || url.pathname !== "/" || url.search || url.hash) {
      return null
    }
    return url.origin
  } catch {
    return null
  }
}

export function configuredKvProxyOrigin(env?: Record<string, unknown>): string | null {
  return sanitizeProxyOrigin(
    env?.EO_KV_URLS || (typeof process !== "undefined" ? process.env?.EO_KV_URLS : ""),
  )
}
