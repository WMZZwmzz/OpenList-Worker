/**
 * HTTP client utilities for OpenList backend.
 * Uses native fetch — compatible with Cloudflare Workers and Node.js 18+.
 */

import { streamToBuffer } from "./stream"

export interface FetchConfig {
  headers?: Record<string, string>
  params?: Record<string, string>
  timeout?: number
  signal?: AbortSignal
  maxResponseBytes?: number
  /** Alias kept for API compatibility */
  responseType?: "json" | "arraybuffer" | "text"
}

/** Axios-compatible response shape */
export interface HttpResponse<T = any> {
  data: T
  status: number
  headers: Record<string, string>
}

const DEFAULT_TIMEOUT = 30_000
const DEFAULT_RESPONSE_LIMIT = 16 * 1024 * 1024
const ERROR_RESPONSE_LIMIT = 64 * 1024

function buildUrl(url: string, params?: Record<string, string>): string {
  if (!params || Object.keys(params).length === 0) return url
  const qs = new URLSearchParams(params).toString()
  return `${url}${url.includes("?") ? "&" : "?"}${qs}`
}

async function fetchBuffered<T>(
  url: string,
  init: RequestInit,
  config?: Omit<FetchConfig, "responseType"> & { responseType?: string },
): Promise<HttpResponse<T>> {
  const controller = new AbortController()
  const externalSignal = config?.signal
  // F-059: FetchConfig.signal used to be silently dropped (`signal:` below
  // overwrote anything in `init`). Merge the caller's signal with the timeout
  // controller so cancellation propagates in both directions.
  const onExternalAbort = () => controller.abort(externalSignal?.reason)
  let listenerAttached = false
  if (externalSignal) {
    if (externalSignal.aborted) {
      controller.abort(externalSignal.reason)
    } else {
      externalSignal.addEventListener("abort", onExternalAbort)
      listenerAttached = true
    }
  }
  const id = setTimeout(() => controller.abort(), config?.timeout ?? DEFAULT_TIMEOUT)
  try {
    const response = await fetch(url, { ...init, signal: controller.signal })
    return await parseResponse<T>(response, config?.responseType, config?.maxResponseBytes)
  } finally {
    clearTimeout(id)
    if (listenerAttached) {
      externalSignal!.removeEventListener("abort", onExternalAbort)
    }
  }
}

async function parseResponse<T>(
  res: Response,
  responseType?: string,
  maxResponseBytes = DEFAULT_RESPONSE_LIMIT,
): Promise<HttpResponse<T>> {
  const headers: Record<string, string> = {}
  res.headers.forEach((v, k) => {
    headers[k] = v
  })

  if (!res.ok) {
    let errBody: unknown = ""
    try {
      const bytes = res.body && await streamToBuffer(res.body, ERROR_RESPONSE_LIMIT)
      const text = bytes ? new TextDecoder().decode(bytes) : ""
      errBody = text
      if (text) errBody = JSON.parse(text)
    } catch {
      // Preserve the HTTP status if the error body is malformed or oversized.
    }
    const err: any = new Error(`Request failed with status ${res.status}`)
    err.response = { status: res.status, data: errBody, headers }
    throw err
  }

  const limit = Number.isSafeInteger(maxResponseBytes) && maxResponseBytes > 0
    ? maxResponseBytes : DEFAULT_RESPONSE_LIMIT
  const bytes = res.body ? await streamToBuffer(res.body, limit) : new Uint8Array(0)
  const text = responseType === "arraybuffer" ? "" : new TextDecoder().decode(bytes)
  let data: unknown = responseType === "arraybuffer" ? bytes.buffer : text
  if (responseType !== "arraybuffer" && responseType !== "text") {
    try { data = JSON.parse(text) } catch {}
  }
  return { data: data as T, status: res.status, headers }
}

export async function get<T = any>(
  url: string,
  config?: FetchConfig,
): Promise<HttpResponse<T>> {
  const finalUrl = buildUrl(url, config?.params)
  return fetchBuffered<T>(
    finalUrl,
    { method: "GET", headers: config?.headers },
    config,
  )
}

export async function post<T = any>(
  url: string,
  data?: any,
  config?: FetchConfig,
): Promise<HttpResponse<T>> {
  const headers: Record<string, string> = {
    "Content-Type": "application/json",
    ...(config?.headers ?? {}),
  }
  const body = typeof data === "string" ? data : JSON.stringify(data)
  return fetchBuffered<T>(
    url,
    { method: "POST", headers, body },
    config,
  )
}

export async function request<T = any>(config: {
  url: string
  method: string
  data?: any
  headers?: Record<string, string>
  params?: Record<string, string>
  timeout?: number
  maxResponseBytes?: number
  responseType?: string
  /** F-059: caller-supplied cancellation signal (merged with the timeout) */
  signal?: AbortSignal
}): Promise<HttpResponse<T>> {
  const finalUrl = buildUrl(config.url, config.params)
  const headers: Record<string, string> = { ...(config.headers ?? {}) }
  let body: BodyInit | undefined
  if (config.data !== undefined) {
    if (typeof config.data === "string") {
      body = config.data
    } else {
      body = JSON.stringify(config.data)
      if (!headers["Content-Type"]) headers["Content-Type"] = "application/json"
    }
  }
  return fetchBuffered<T>(
    finalUrl,
    { method: config.method.toUpperCase(), headers, body },
    config,
  )
}

/** Thin axios-compat shim for `axios({ url, method, ... })` call style */
export const HttpClient = {
  get,
  post,
  request: (config: any) => request(config),
}

/** Download a URL and return its raw bytes */
export async function download(
  url: string,
  config?: FetchConfig,
): Promise<ArrayBuffer> {
  const res = await get<ArrayBuffer>(url, {
    ...config,
    responseType: "arraybuffer",
  })
  return res.data
}

/**
 * IPv4 是否属于「不得访问」的网段（RFC1918 私有、回环、链路本地、CGNAT、
 * 组播、保留段、云元数据）。
 *
 * 抽成独立函数的原因：IPv6 字面量里可能**内嵌** IPv4（`::ffff:127.0.0.1`、
 * 6to4、NAT64），需要把内嵌地址还原后复用同一套判定，避免两处规则漂移。
 */
function isRestrictedIpv4(octets: number[]): boolean {
  const [a, b, c] = octets
  if (octets.some((n) => !Number.isFinite(n) || n < 0 || n > 255)) return true
  if (a === 0) return true // 0.0.0.0/8 (This network)
  if (a === 127) return true // 127.0.0.0/8 (Loopback)
  if (a === 10) return true // 10.0.0.0/8 (Private)
  if (a === 172 && b >= 16 && b <= 31) return true // 172.16.0.0/12 (Private)
  if (a === 192 && b === 168) return true // 192.168.0.0/16 (Private)
  if (a === 169 && b === 254) return true // 169.254.0.0/16 (Link-local + metadata)
  if (a === 100 && b >= 64 && b <= 127) return true // 100.64.0.0/10 (CGNAT)
  if (a === 100 && b === 100) return true // Aliyun metadata 100.100.100.200
  if (a === 224 && b === 0 && c === 0) return true // 224.0.0.0/24 (Multicast)
  if (a >= 240) return true // 240.0.0.0/4 (Reserved)
  return false
}

/**
 * 解析 IPv6 字面量（可含方括号/zone id/内嵌 IPv4）为 8 组 16 位整数。
 * 解析失败返回 null（调用方按「不安全」处理）。
 *
 * 为什么不能继续用字符串 `includes` 前缀匹配：
 * WHATWG URL 会把 IPv6 规范化（`::ffff:127.0.0.1` -> `::ffff:7f00:1`），
 * 于是 `host.includes("::ffff:127.")` 之类的模式永远匹配不到，私网判定被绕过。
 * 必须先解析成数值再按网段判断。
 */
function parseIpv6Groups(input: string): number[] | null {
  let s = String(input || "")
    .trim()
    .replace(/^\[/, "")
    .replace(/\]$/, "")
  const zone = s.indexOf("%")
  if (zone >= 0) s = s.slice(0, zone)
  if (!s.includes(":")) return null

  // 内嵌 IPv4 尾部（::ffff:127.0.0.1）统一改写为两个十六进制组，后续只需一套解析
  const lastColon = s.lastIndexOf(":")
  const maybeV4 = s.slice(lastColon + 1)
  if (maybeV4.includes(".")) {
    const octets = maybeV4.split(".")
    if (octets.length !== 4) return null
    const nums = octets.map((o) =>
      /^\d{1,3}$/.test(o) ? parseInt(o, 10) : NaN,
    )
    if (nums.some((n) => !Number.isFinite(n) || n > 255)) return null
    const g1 = ((nums[0] << 8) | nums[1]).toString(16)
    const g2 = ((nums[2] << 8) | nums[3]).toString(16)
    s = s.slice(0, lastColon + 1) + g1 + ":" + g2
  }

  const halves = s.split("::")
  if (halves.length > 2) return null

  const toGroups = (str: string): number[] | null => {
    if (!str) return []
    const out: number[] = []
    for (const g of str.split(":")) {
      if (!/^[0-9a-fA-F]{1,4}$/.test(g)) return null
      out.push(parseInt(g, 16))
    }
    return out
  }

  const head = toGroups(halves[0])
  const tail = halves.length === 2 ? toGroups(halves[1] ?? "") : []
  if (!head || !tail) return null

  let groups: number[]
  if (halves.length === 2) {
    const fill = 8 - head.length - tail.length
    if (fill < 1) return null
    groups = [...head, ...new Array(fill).fill(0), ...tail]
  } else {
    groups = head
  }
  return groups.length === 8 ? groups : null
}

/** 从 16 位组中取出后 32 位，还原为 4 段 IPv4 */
function embeddedIpv4(high: number, low: number): number[] {
  return [high >> 8, high & 0xff, low >> 8, low & 0xff]
}

/**
 * Validate that a target URL is safe against SSRF attacks:
 * 1. Protocol must be http: or https:
 * 2. Hostname/IP must not point to loopback, private RFC 1918 networks, link-local, or cloud metadata endpoints.
 *
 * 2026-09-08 安全增强：
 * - 扩展 IPv6 检测（包括 IPv4-mapped IPv6）
 * - 检测 DNS 重绑定特征
 * - 阻止整数/十六进制 IP 表示
 * - 检测混淆 IP 格式
 */
export function isSafeUrl(
  urlStr: string,
  allowHosts?: ReadonlySet<string> | string[],
): boolean {
  try {
    const parsed = new URL(urlStr)
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      return false
    }

    // 尾点归一化（F-055）：WHATWG URL 对**域名**类主机保留结尾点
    //（`http://localhost./` 的 hostname 仍是 "localhost."），而下面所有
    // 黑名单都是 `===` / `endsWith` / `$` 锚定匹配，尾点会让它们全部落空。
    // 实测 `localhost.`、`metadata.google.internal.`、`127.0.0.1.nip.io.`
    // 可绕过全部检查并真实解析到回环/元数据地址。与 isBrowserUnsafeUrl
    // 的处理保持一致。
    //
    // 大小写与 IDN 已由 URL 解析器归一化（hostname 为小写 punycode），
    // 这里只需去掉一个或多个结尾点。
    const host = parsed.hostname
      .toLowerCase()
      .trim()
      .replace(/\.+$/, "")
    if (!host) return false

    // 白名单：管理员在存储配置里主动填写的 endpoint host（可能是内网/私有地址）
    // 视为受信。SSRF 防护只针对用户/第三方可控的 URL，不应拦截管理员自己的
    // 内网存储（自建 MinIO / 内网 S3 / 内网 WebDAV 等）。仅做精确 host 匹配，
    // 不放过子域名，避免被「受信域名下的任意子域」绕过。
    if (allowHosts) {
      const allow = new Set(allowHosts)
      if (allow.has(host)) return true
    }

    // 1. 检查危险主机名
    const dangerousHosts = [
      "localhost",
      ".localhost",
      ".local",
      ".internal",
      "metadata.google.internal",
      "169.254.169.254", // AWS/GCP/Azure metadata
      "metadata.azure.com",
      "metadata",
    ]
    for (const dangerous of dangerousHosts) {
      if (host === dangerous || host.endsWith(dangerous)) {
        return false
      }
    }

    // 2. IPv6 字面量：解析为数值后按网段判定。
    //
    // 历史缺陷：这里用 `host.includes("::ffff:127.")` 之类**字符串前缀**匹配。
    // 但 WHATWG URL 会把 IPv6 规范化（`::ffff:127.0.0.1` -> `::ffff:7f00:1`），
    // 使这些模式永远匹配不到 —— 实测 `http://[::ffff:127.0.0.1]/` 与
    // `http://[::ffff:10.0.0.1]/` 都被判为「安全」。IPv4 那套判定明明存在，
    // 却因为「表达形式变了」而失效。
    //
    // 现在改为：解析成 8 组 16 位整数，按位判定；遇到内嵌 IPv4 的形态
    // （IPv4-mapped / 6to4 / NAT64）则还原后复用 isRestrictedIpv4()。
    const bareHost = host.replace(/^\[/, "").replace(/\]$/, "")
    if (bareHost.includes(":")) {
      const g = parseIpv6Groups(bareHost)
      // 解析不出来时按不安全处理（fail-closed），避免畸形字面量绕过
      if (!g) return false

      const isZero = (from: number, to: number) =>
        g.slice(from, to).every((x) => x === 0)

      // :: 未指定地址 / ::1 回环
      if (isZero(0, 7) && (g[7] === 0 || g[7] === 1)) return false
      // fe80::/10 链路本地
      if ((g[0] & 0xffc0) === 0xfe80) return false
      // fec0::/10 站点本地（RFC 3879 已废弃，但仍有实现会解析/路由）
      if ((g[0] & 0xffc0) === 0xfec0) return false
      // fc00::/7 唯一本地地址
      if ((g[0] & 0xfe00) === 0xfc00) return false
      // ff00::/8 组播
      if ((g[0] & 0xff00) === 0xff00) return false
      // ::ffff:0:0/96 IPv4-mapped IPv6
      if (isZero(0, 5) && g[5] === 0xffff) {
        if (isRestrictedIpv4(embeddedIpv4(g[6], g[7]))) return false
      }
      // ::/96 IPv4-compatible IPv6（audit L-6，已废弃但部分内核仍按内嵌 IPv4
      // 解析）：高 6 组全 0、低 2 组还原为 IPv4 后复用同一套判定。
      // `http://[::7f00:1]/`（= 127.0.0.1）此前会被放行。
      if (isZero(0, 6)) {
        if (isRestrictedIpv4(embeddedIpv4(g[6], g[7]))) return false
      }
      // 2002::/16 6to4：内嵌 IPv4 位于第 2、3 组
      if (g[0] === 0x2002) {
        if (isRestrictedIpv4(embeddedIpv4(g[1], g[2]))) return false
      }
      // 64:ff9b::/96 NAT64
      if (g[0] === 0x64 && g[1] === 0xff9b && isZero(2, 6)) {
        if (isRestrictedIpv4(embeddedIpv4(g[6], g[7]))) return false
      }
    }

    // 3. 检测前导零八进制绕过（0177.0.0.1 = 127.0.0.1）
    if (/^\d{1,3}(\.\d{1,3}){1,3}$/.test(host) && /(^|\.)0\d+/.test(host)) {
      return false
    }

    // 4. 检测 IPv4 地址
    const ipv4Regex = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/
    const match = host.match(ipv4Regex)
    if (match) {
      const [, aStr, bStr, cStr, dStr] = match
      const octets = [aStr, bStr, cStr, dStr].map((s) => parseInt(s, 10))
      if (octets.some((n) => n > 255)) return false
      // RFC 1918 私有网络和特殊用途地址（与 IPv6 内嵌地址共用同一套判定）
      if (isRestrictedIpv4(octets)) return false
    }

    // 5. 阻止整数/十六进制 IP 表示（2130706433 = 127.0.0.1, 0x7f000001 = 127.0.0.1）
    if (/^\d{8,}$/.test(host) || /^0x[0-9a-fA-F]{6,}$/i.test(host)) {
      return false
    }

    // 6. 检测 DNS 重绑定特征域名（攻击者常用模式）
    // 注意：整数/十六进制 IP 检测必须锚定到「完整的 label」，不能做子串匹配。
    // 例如腾讯云 COS 的 hostname 形如 {bucket}-{10位AppID}.cos.{region}.myqcloud.com，
    // 其中 AppID 就是连续的 10 位数字；若用 /\d{10}/ 子串匹配会误判为整数 IP，
    // 导致正常公网下载被 SSRF 拦截。这里只拦截「某个 label 整体是整数/十六进制 IP」。
    const dnsRebindPatterns = [
      /(^|\.)\d{1,3}-\d{1,3}-\d{1,3}-\d{1,3}(\.|$)/, // 127-0-0-1.example.com
      /(^|\.)0x[0-9a-f]{6,8}(\.|$)/i, // 0x7f000001.example.com (十六进制IP label)
      /(^|\.)\d{8,}(\.|$)/, // 2130706433.example.com (整数IP label)
      /(^|\.)127\.0\.0\.1\.nip\.io$/, // nip.io DNS rebinding service
      /(^|\.)localtest\.me$/, // localtest.me resolves to 127.0.0.1
      /(^|\.)vcap\.me$/, // vcap.me resolves to 127.0.0.1
      /(^|\.)xip\.io$/, // xip.io DNS rebinding service
    ]
    for (const pattern of dnsRebindPatterns) {
      if (pattern.test(host)) {
        return false
      }
    }

    return true
  } catch {
    return false
  }
}

export function assertSafeUrl(
  urlStr: string,
  context = "Request",
  allowHosts?: ReadonlySet<string> | string[],
): void {
  if (!isSafeUrl(urlStr, allowHosts)) {
    throw new Error(
      `${context} blocked: URL points to a restricted or private network destination (SSRF protection)`,
    )
  }
}

interface CheckedAddress {
  address: string
  family: number
}

function normalizedHostname(hostname: string) {
  return hostname.toLowerCase().replace(/^\[|\]$/g, "").replace(/\.+$/, "")
}

async function resolveSafeAddresses(host: string, context: string): Promise<CheckedAddress[]> {
  const nodeDns = "node:dns/promises"
  const { default: dns } = (await import(nodeDns)) as {
    default: typeof import("node:dns/promises")
  }
  let addresses: CheckedAddress[]
  try {
    addresses = await dns.lookup(host, { all: true })
  } catch {
    throw new Error(`${context} blocked: DNS resolution failed for ${host}`)
  }
  if (!addresses.length) throw new Error(`${context} blocked: no DNS records for ${host}`)
  for (const { address, family } of addresses) {
    const literal = family === 6 ? `http://[${address}]/` : `http://${address}/`
    if (!isSafeUrl(literal)) {
      throw new Error(`${context} blocked: hostname ${host} resolves to a restricted address`)
    }
  }
  return addresses
}

async function addressesForUrl(
  raw: string,
  context: string,
  allowHosts?: ReadonlySet<string> | string[],
): Promise<{ host: string; addresses: CheckedAddress[] } | null> {
  assertSafeUrl(raw, context, allowHosts)
  if (typeof process === "undefined" || process.release?.name !== "node") return null
  const host = normalizedHostname(new URL(raw).hostname)
  // Literal addresses require no DNS lookup. Administrators may explicitly trust
  // the entire destination hostname for local services.
  if (host.includes(":") || /^\d{1,3}(\.\d{1,3}){3}$/.test(host) ||
      (allowHosts && new Set(allowHosts).has(host))) return null
  return { host, addresses: await resolveSafeAddresses(host, context) }
}

export async function assertSafeUrlWithDns(
  url: string,
  context = "Request",
  allowHosts?: ReadonlySet<string> | string[],
): Promise<void> {
  await addressesForUrl(url, context, allowHosts)
}

/** Fetch one checked hop, with the validated DNS answer pinned to Node's socket. */
export async function fetchWithAddressPolicy(
  url: string | URL,
  init: RequestInit = {},
  context = "Request",
  allowHosts?: ReadonlySet<string> | string[],
): Promise<Response> {
  const raw = String(url)
  const checked = await addressesForUrl(raw, context, allowHosts)
  const options: RequestInit = { ...init, redirect: "manual" }
  if (!checked) return fetch(raw, options)

  // Dynamic package lookup keeps Node's transport out of Worker/ESA bundles.
  const nodeTransport = "undici"
  const { Agent } = (await import(nodeTransport)) as typeof import("undici")
  const agent = new Agent({
    connect: {
      lookup(hostname, lookupOptions, callback) {
        const family = lookupOptions.family
        const candidates = checked.addresses.filter((record) => !family || record.family === family)
        if (normalizedHostname(hostname) !== checked.host || candidates.length === 0) {
          callback(new Error(`${context} blocked: connection hostname did not match DNS check`), "", 0)
        } else if (lookupOptions.all) {
          callback(null, candidates)
        } else {
          callback(null, candidates[0].address, candidates[0].family)
        }
      },
    },
  })

  try {
    const response = await fetch(raw, { ...options, dispatcher: agent } as RequestInit)
    // Stop accepting new requests. close() also waits for the current body.
    void agent.close().catch(() => {})
    return response
  } catch (error) {
    void agent.destroy().catch(() => {})
    throw error
  }
}

const REDIRECT_SAFE_HEADERS = new Set([
  "range", "user-agent", "accept", "accept-language", "accept-encoding",
])

/** Follow checked redirects for an upstream download, dropping private headers across origins. */
export async function fetchCheckedDownload(
  url: string,
  init: RequestInit,
  context: string,
  allowHosts?: ReadonlySet<string> | string[],
  authorizeTarget?: (url: URL) => void,
): Promise<Response> {
  let current = new URL(url)
  const headers = new Headers(init.headers)
  for (let hop = 0; hop < 5; hop++) {
    authorizeTarget?.(current)
    const res = await fetchWithAddressPolicy(current, { ...init, headers }, context, allowHosts)
    const location = res.headers.get("location")
    if (res.status < 300 || res.status >= 400 || !location) return res

    await res.body?.cancel().catch(() => {})
    const next = new URL(location, current)
    if (next.origin !== current.origin) {
      for (const name of Array.from(headers.keys())) {
        if (!REDIRECT_SAFE_HEADERS.has(name)) headers.delete(name)
      }
    }
    current = next
  }
  throw new Error(`${context} blocked: too many redirects`)
}

/**
 * 校验第三方 3xx 的 `Location`：解析为绝对地址并做一次 SSRF 断言。
 *
 * 为什么需要：驱动/网关返回 302 时，跟随重定向的是**服务端**（fetch redirect:
 * follow），而 `assertSafeUrl` 只校验了用户给出的初始 URL —— 上游完全可以用
 * `Location: http://127.0.0.1/` 把请求引到内网。不安全或无法解析时返回空串，
 * 调用方应回退到原 URL 或报错。
 */
export function safeRedirectUrl(
  location: string,
  base: string,
  allowHosts?: ReadonlySet<string> | string[],
): string {
  try {
    const next = new URL(location, base)
    if (!isSafeUrl(next.toString(), allowHosts)) return ""
    return next.toString()
  } catch {
    return ""
  }
}

/**
 * 浏览器侧危险目标：环回 / 云元数据 / `.internal` 等。
 *
 * 驱动返回的 raw_url 会直接进 `<img src>` / `<a href>`，由**用户浏览器**发起
 * 请求。RFC1918 内网可能是正常的局域网存储，故这里只拦环回与元数据；更严格的
 * 全内网拦截交给服务端 assertSafeUrl。
 */
export function isBrowserUnsafeUrl(urlStr: string): boolean {
  try {
    const u = new URL(urlStr)
    if (u.protocol !== "http:" && u.protocol !== "https:") return false
    const host = u.hostname.toLowerCase().replace(/\.+$/, "")
    if (
      host === "localhost" ||
      host.endsWith(".localhost") ||
      host.endsWith(".local") ||
      host.endsWith(".internal") ||
      host === "metadata" ||
      host === "metadata.google.internal" ||
      host === "169.254.169.254" ||
      host === "100.100.100.200" ||
      host === "0.0.0.0"
    ) {
      return true
    }
    if (/^127\./.test(host)) return true
    if (host === "[::1]" || host === "::1") return true
    return false
  } catch {
    return false
  }
}

/**
 * 从存储配置 addition 中提取管理员配置的受信 host。
 *
 * 背景：SSRF 防护针对的是「用户/第三方可控」的 URL。而 addition 的所有字段都是
 * 管理员在后台主动填写的（S3 的 endpoint、WebDAV 的 address、阿里云中转的
 * api_url_address 等），属于受信输入。管理员完全可能配置内网自建存储（MinIO、
 * 内网 S3、内网 WebDAV），此时驱动生成的 raw_url host 就是内网地址，会命中 SSRF
 * 拦截。因此把这些 host 加入白名单，使管理员自己的内网存储能正常下载。
 *
 * 实现：只扫描「字段名含 url/host/address/endpoint/server/domain/site/base 等
 * 关键词」的字段（避免把 username 之类的普通字符串误当 host），且值必须能解析成
 * http(s) URL 或裸 host[:port]，提取其 hostname。
 */
export function extractTrustedHosts(addition: any): Set<string> {
  const hosts = new Set<string>()
  if (addition == null) return hosts

  let obj = addition
  if (typeof addition === "string") {
    try {
      obj = JSON.parse(addition)
    } catch {
      return hosts
    }
  }
  if (typeof obj !== "object" || Array.isArray(obj)) return hosts

  const HOST_KEY_RE =
    /(url|host|address|endpoint|server|domain|site|base|gateway|api)/i

  const visit = (node: any) => {
    if (node == null || typeof node !== "object") return
    for (const [key, val] of Object.entries(node)) {
      if (typeof val === "string") {
        if (HOST_KEY_RE.test(key)) {
          const h = hostFromValue(val)
          if (h) hosts.add(h)
        }
      } else if (val != null && typeof val === "object") {
        visit(val)
      }
    }
  }
  visit(obj)
  return hosts
}

/**
 * 从一段字符串（完整 URL 或裸 host[:port]）提取 hostname。
 * 失败返回 undefined。
 */
function hostFromValue(raw: string): string | undefined {
  const val = raw.trim()
  if (!val) return undefined
  // 有 scheme 直接用，没有则补 http://（覆盖 "192.168.1.10:9000" 这类 endpoint）
  const candidates = /^[a-z][a-z0-9+.-]*:\/\//i.test(val)
    ? [val]
    : [`http://${val}`]
  for (const c of candidates) {
    try {
      const u = new URL(c)
      if (u.protocol !== "http:" && u.protocol !== "https:") continue
      const h = u.hostname.toLowerCase().trim()
      if (h) return h
    } catch {
      // 不是合法 URL，继续尝试下一个候选
    }
  }
  return undefined
}

/**
 * 解析 SSRF_ALLOWED_HOSTS 环境变量的值：逗号 / 空格 / 分号分隔的
 * URL 或裸 host[:port] 列表，提取出 hostname 集合。
 * 例如："192.168.1.10:9000, https://minio.internal, 10.0.0.5"
 */
export function parseAllowHostsEnv(raw: string): Set<string> {
  const hosts = new Set<string>()
  if (!raw) return hosts
  for (const part of raw.split(/[,;\s]+/)) {
    const h = hostFromValue(part)
    if (h) hosts.add(h)
  }
  return hosts
}

/**
 * 合并所有受信 host 白名单来源：
 * 1. 存储配置 addition 中管理员填写的 endpoint host（内网自建 S3/WebDAV/MinIO）
 * 2. 全局环境变量 SSRF_ALLOWED_HOSTS（手动追加，逗号/空格分隔的 URL 或裸 host[:port]）
 *
 * env 参数优先取 Cloudflare Workers 的 c.env，Node 环境回退 process.env。
 */
export function getTrustedHosts(addition: any, env?: any): Set<string> {
  const hosts = extractTrustedHosts(addition)
  const raw =
    env?.["SSRF_ALLOWED_HOSTS"] ??
    (typeof process !== "undefined"
      ? process.env?.["SSRF_ALLOWED_HOSTS"]
      : undefined)
  if (typeof raw === "string" && raw.trim()) {
    for (const h of parseAllowHostsEnv(raw)) hosts.add(h)
  }
  return hosts
}
