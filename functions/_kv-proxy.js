/** Shared helpers for the EdgeOne Node-to-Edge KV service. */
export function resolveKv(env) {
  for (const binding of [env?.KV, globalThis.KV]) {
    if (binding && typeof binding.get === "function" && typeof binding.put === "function") {
      return binding
    }
  }
  return null
}

function timingSafeEqual(a, b) {
  let diff = a.length ^ b.length
  for (let i = 0; i < b.length; i++) {
    diff |= (a.charCodeAt(i) || 0) ^ b.charCodeAt(i)
  }
  return diff === 0
}

export function authorize(request, env) {
  const secret = env?.EO_KV_PROXY_SECRET ?? globalThis.EO_KV_PROXY_SECRET
  const provided = request.headers.get("X-Internal-Call") || ""
  if (typeof secret === "string" && secret.trim() && timingSafeEqual(provided, secret)) {
    return { ok: true, mode: "internal" }
  }
  return { ok: false, reason: "KV service authentication required" }
}

export function json(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
    },
  })
}

export function kvMissing() {
  return json({ error: "KV binding not available in Edge Function" }, 503)
}

export function deny(auth) {
  return json({ error: auth.reason }, 401)
}
