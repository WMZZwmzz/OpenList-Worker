import { Hono } from "hono"
import { getSettings, resolvePath } from "../internal/model/db"
import { parseRangeHeader } from "../internal/stream/stream"
import { flushPendingDriverState, getDriver, StoragePermissionError } from "../internal/op/storage"
import { resolveShare, shareClientKey } from "../internal/op/share"
import { getUserFromContext } from "./middlewares"
import { canAccess, getNearestMeta } from "../pkg/meta"
import {
  DEFAULT_DOWNLOAD_LINK_TTL,
  needDownloadSign,
  verifyDownloadSign,
  signDownloadPath,
  getSignExpiresIn,
} from "../pkg/sign"
import { safeErrorMessage } from "../pkg/errs"
import { clientIpFromContext } from "../pkg/client-ip"
import { secureLog, secureWarn, secureError } from "../pkg/secure-log"
import { encodeDownloadPath } from "../pkg/path"
import { assertLocalPathInsideRoot } from "../pkg/local-fs-guard"
import {
  assertSafeUrl,
  fetchWithAddressPolicy,
  getTrustedHosts,
} from "../pkg/http"
import {
  resolveProxyDecision,
  getDownProxyUrl,
  getDisableProxySign,
  canUseProxyEndpoint,
  normalizeExtList,
} from "../internal/driver/proxy"
import { getProxyRange } from "../internal/driver/storageopts"
import {
  buildUpstreamHeaders,
  shouldRetryWithoutRange,
  contentTypeForPath,
  sanitizeContentDisposition,
  decideProxyPayloadAction,
  exceedsProxyPayloadLimit,
  getProxyPayloadLimit,
  isAuthBoundDownload,
  upstreamBodySize,
} from "./proxy_request"

function logPath(value: string): string {
  const s = String(value ?? "")
  let out = ""
  for (const ch of s) {
    const code = ch.codePointAt(0) ?? 0
    out += code < 0x20 || code === 0x7f ? "_" : ch
  }
  return out.length > 512 ? out.slice(0, 512) : out
}

let fsPromises: any = null
let createReadStream: any = null

async function initNodeModules() {
  if (
    typeof process !== "undefined" &&
    process.release?.name === "node" &&
    !fsPromises
  ) {
    try {
      fsPromises = await import("fs/promises")
      createReadStream = (await import("fs")).createReadStream
    } catch (e) {}
  }
}

export const rawRouter = new Hono()

const getStorageRequestContext = (c: any) => {
  // F-405：clientIp 一并进 op 层（CDN 防盗链签名驱动按请求 IP 计算 token）。
  const clientIp = clientIpFromContext(c)
  try {
    const executionCtx = c.executionCtx
    if (!executionCtx || typeof executionCtx.waitUntil !== "function") {
      // 无 executionCtx 时仍返回仅带 clientIp 的上下文（link 缓存与
      // 驱动签名仍需要它）。
      return { clientIp }
    }
    return {
      waitUntil: (promise: Promise<unknown>) => executionCtx.waitUntil(promise),
      clientIp,
    }
  } catch {
    return { clientIp }
  }
}

// 安全代理下载：手动跟随重定向并逐跳做 SSRF 校验。
// 关键修复：默认 fetch 会自动跟随 3xx，导致攻击者先让 raw_url 指向一个
// 通过 isSafeUrl 校验的公网域名，再用 302 跳到内网/云元数据端点，绕过 SSRF。
// 这里禁用自动重定向，对每一跳的 Location 重新断言安全，并在跨域重定向时
// 剥离 Cookie/Authorization 等敏感头，防止认证信息泄露给第三方。
const SAFE_REDIRECT_HEADER_KEYS = new Set([
  "range",
  "user-agent",
  "accept",
  "accept-language",
  "referer",
])

export async function safeProxyFetch(
  url: string,
  headers: Record<string, string>,
  allowHosts?: ReadonlySet<string> | string[],
): Promise<Response> {
  const MAX_REDIRECTS = 5
  let current = url
  let currentHeaders = headers
  for (let i = 0; i < MAX_REDIRECTS; i++) {
    const res = await fetchWithAddressPolicy(current, { headers: currentHeaders }, "Proxy download", allowHosts)

    const location = res.headers.get("location")
    if (res.status >= 300 && res.status < 400 && location) {
      // F-042：中间跳转的响应体不会有人消费。不取消会让上游连接/流滞留到 GC
      // （Node/undici 下占住 socket，阻止 keep-alive 复用）。
      try {
        await res.body?.cancel()
      } catch {}
      current = new URL(location, current).toString()
      const next: Record<string, string> = {}
      for (const [k, v] of Object.entries(currentHeaders)) {
        if (SAFE_REDIRECT_HEADER_KEYS.has(k.toLowerCase()) && v) next[k] = v
      }
      currentHeaders = next
      continue
    }
    return res
  }
  throw new Error("Proxy download blocked: too many redirects")
}

/**
 * 平台上限导致的 413 文案。
 *
 * 说明「为什么代理不了」与「有哪些替代路径」，避免用户只看到平台自带的
 * CLOUD_FUNCTION_PAYLOAD_TOO_LARGE 错误页（那里没有任何可操作信息）。
 * 措辞不写死平台：限制可能来自 EdgeOne 的自动判定，也可能来自管理员配置的
 * RAW_PROXY_MAX_BYTES（例如 Vercel / 阿里云 ESA 上的同类限制）。
 */
function payloadLimitMessage(c: any, label: string, size: number): string {
  const limit = getProxyPayloadLimit(c)
  const mib = (bytes: number) => Math.floor(bytes / 1024 / 1024)
  return (
    `文件过大，当前部署平台无法代理下载（${size} 字节 > 上限 ${limit} 字节 ≈ ${mib(limit)} MiB）。` +
    `当前运行环境对函数单次请求/响应 body 有硬上限（EdgeOne 云函数为 6 MiB，错误码 ` +
    `CLOUD_FUNCTION_PAYLOAD_TOO_LARGE / HTTP 413），` +
    `${label} 无法提供可直连的下载链接（或直链必须携带私有鉴权头），只能经服务端转发，` +
    `因此无法绕过该上限。` +
    `建议：改用返回公开直链的存储、或在自托管环境（Docker / Node）部署；` +
    `确需放开限制可设置 RAW_PROXY_MAX_BYTES=0（或按平台实际上限调整该值）。`
  )
}

// 原生代理：拉取上游直链并回传字节流（含 Range、缓存头、CORS）。
// 抽成独立函数是因为「webdav_policy=use_proxy_url 但未配置 down_proxy_url」
// 与「驱动强制代理」两种情况都需要走同一套实现。
async function proxyUpstream(
  c: any,
  fileItem: any,
  reqPath: string,
  trustedHosts?: ReadonlySet<string> | string[],
  opts: {
    /** 存储的 proxy_range（是否透传客户端 Range） */
    proxyRange?: boolean
    /** 驱动名（用于强制代理判定与日志） */
    driver?: string
    /** 存储行（bunny_storage 等条件能力需要） */
    storage?: any
    /** 全局设置 proxy_ignore_headers */
    ignoreHeaders?: unknown
    privateResponse?: boolean
  } = {},
) {
  const proxyRange = opts.proxyRange ?? false
  const driver = opts.driver ?? ""
  // ---- 平台载荷上限保护 ----
  // native_proxy 会把整份文件当作云函数响应体回传，超过平台上限时请求根本到不了
  // 本函数（平台直接返回 413 错误页），因此在这里提前决策：能直连就降级 302，
  // 不能直连则返回可读的 413。详见 server/proxy_request.ts 顶部说明。
  const authBound = Boolean(fileItem.raw_url_private) ||
    isAuthBoundDownload(driver, fileItem.raw_url_headers, opts.storage)
  const payloadAction = decideProxyPayloadAction({
    size: Number(fileItem.size) || 0,
    // proxy_range 关闭时不透传 Range，上游返回的是完整文件
    range: proxyRange ? c.req.header("Range") : undefined,
    payloadLimit: getProxyPayloadLimit(c),
    authBound,
  })

  if (payloadAction === "redirect") {
    try {
      assertSafeUrl(fileItem.raw_url, "Redirect download", trustedHosts)
    } catch (ssrfErr: any) {
      return c.text(ssrfErr.message || "SSRF blocked", 403)
    }
    secureWarn(
      `[rawRouter] Falling back to 302 direct link for '${logPath(reqPath)}': ${fileItem.size} bytes exceeds ` +
        `the ${getProxyPayloadLimit(c)}-byte payload limit of this runtime — native proxy would hit ` +
        `CLOUD_FUNCTION_PAYLOAD_TOO_LARGE`,
    )
    return c.redirect(fileItem.raw_url, 302)
  }

  if (payloadAction === "too-large") {
    secureWarn(
      `[rawRouter] Refusing to proxy '${logPath(reqPath)}': ${fileItem.size} bytes exceeds the ` +
        `${getProxyPayloadLimit(c)}-byte payload limit of this runtime and no direct link can be ` +
        `handed to the browser (driver=${driver}, authBound=${authBound})`,
    )
    return c.json(
      {
        code: 413,
        message: payloadLimitMessage(
          c,
          driver || "该存储",
          Number(fileItem.size) || 0,
        ),
        data: null,
      },
      413,
    )
  }

  // 构造上游请求头（含 proxy_range 的 Range 透传决策 + proxy_ignore_headers）
  const headers: Record<string, string> = buildUpstreamHeaders({
    rawUrlHeaders: fileItem.raw_url_headers,
    rangeHeader: c.req.header("Range"),
    proxyRange,
    ignoreHeaders: opts.ignoreHeaders,
  })

  let upstreamRes: Response
  try {
    upstreamRes = await safeProxyFetch(fileItem.raw_url, headers, trustedHosts)
  } catch (ssrfErr: any) {
    return c.text(ssrfErr.message || "SSRF blocked", 403)
  }

  // 上游不支持 Range 的兜底：412（严格 OSS 校验）或「带 Range 却回了 200」
  // 时去掉 Range 重试一次，保证请求最终能成功。
  // 注意：签名绑定 URL 中的路径与过期时间、与请求头无关，故重试无需重新签名。
  if (shouldRetryWithoutRange(headers, upstreamRes)) {
    secureWarn(
      `[rawRouter] Upstream ignored/refused Range (status=${upstreamRes.status}) for '${logPath(reqPath)}', retrying without Range header...`,
    )
    // F-042：旧响应即将被覆盖，先把它的 body 取消。否则「上游忽略 Range 回
    // 200」时那份完整文件流会一直挂到 GC（Node/undici 下占住 socket）。
    // 与下方二次载荷校验分支的 `upstreamRes.body?.cancel()` 同一契约。
    try {
      await upstreamRes.body?.cancel()
    } catch {}
    delete headers["Range"]
    upstreamRes = await safeProxyFetch(fileItem.raw_url, headers, trustedHosts)
  }

  // ---- 二次校验：按上游实际回传的大小再判一次 ----
  // 前面的检查按「客户端请求的分片」估算，但 Range 兜底重试（删掉 Range 重试）
  // 或上游忽略 Range 直接回 200 时，回传的是整份文件，可能远超该估算值。
  // 这里用上游的 Content-Length / Content-Range 复核，避免小分片请求把整份文件
  // 塞进云函数响应体（EdgeOne 6 MiB → CLOUD_FUNCTION_PAYLOAD_TOO_LARGE）。
  const actualBodySize = upstreamBodySize(upstreamRes.headers)
  const secondCheck = decideProxyPayloadAction({
    size: actualBodySize,
    payloadLimit: getProxyPayloadLimit(c),
    authBound,
  })
  if (secondCheck !== "proxy") {
    // 只拿到了响应头，先把上游 body 取消，避免继续下载整份文件
    try {
      await upstreamRes.body?.cancel()
    } catch {}
    secureWarn(
      `[rawRouter] Upstream body is ${actualBodySize} bytes after Range negotiation ` +
        `(status=${upstreamRes.status}) for '${logPath(reqPath)}', which exceeds the ` +
        `${getProxyPayloadLimit(c)}-byte payload limit of this runtime — ` +
        `refusing to stream it (decision=${secondCheck}).`,
    )
    if (secondCheck === "redirect") {
      try {
        assertSafeUrl(fileItem.raw_url, "Redirect download", trustedHosts)
      } catch (ssrfErr: any) {
        return c.text(ssrfErr.message || "SSRF blocked", 403)
      }
      return c.redirect(fileItem.raw_url, 302)
    }
    return c.json(
      {
        code: 413,
        message: payloadLimitMessage(c, driver || "该存储", actualBodySize),
        data: null,
      },
      413,
    )
  }

  // CORS headers
  c.header("Access-Control-Allow-Origin", "*")
  c.header("Access-Control-Allow-Methods", "GET, OPTIONS, HEAD")
  c.header(
    "Access-Control-Expose-Headers",
    "Content-Range, Accept-Ranges, Content-Length, Content-Disposition",
  )

  // Content-Type（合并本地 XSS 加固与上游回退修复）：
  // - 上游给通用 octet-stream（139/OSS 等常见）或缺失时按扩展名回退，
  //   否则 PDF 在浏览器里不会被当成文档、视频也拿不到 video/*（上游修复）。
  // - HTML/XHTML 一律降级为纯文本下载、SVG 保留可视但锁死脚本：上游类型由
  //   用户可上传的文件内容决定，原样回传等于让攻击者在站点自身源上放一个
  //   可执行脚本的文档（存储型 XSS，本地审计加固）。
  const upstreamRaw = upstreamRes.headers.get("content-type") || ""
  const fallbackType = contentTypeForPath(reqPath)
  const upstreamType = (
    !upstreamRaw || /^application\/octet-stream/i.test(upstreamRaw)
      ? fallbackType
      : upstreamRaw
  ).trim()
  const htmlType = /^(text\/html|application\/xhtml\+xml)/i.test(upstreamType)
  const svgType = /^image\/svg\+xml/i.test(upstreamType)
  c.header(
    "Content-Type",
    htmlType ? "text/plain; charset=utf-8" : upstreamType,
  )
  if (svgType) {
    c.header(
      "Content-Security-Policy",
      "default-src 'none'; style-src 'unsafe-inline'; img-src 'self'; sandbox",
    )
  }

  // Forward range/length headers
  const contentLength = upstreamRes.headers.get("content-length")
  if (contentLength) c.header("Content-Length", contentLength)
  const contentRange = upstreamRes.headers.get("content-range")
  if (contentRange) c.header("Content-Range", contentRange)
  // Always advertise range support so video/audio players can seek
  c.header("Accept-Ranges", upstreamRes.headers.get("accept-ranges") || "bytes")

  // Forward caching headers
  const etag = upstreamRes.headers.get("etag")
  if (etag) c.header("ETag", etag)
  const lastModified = upstreamRes.headers.get("last-modified")
  if (lastModified) c.header("Last-Modified", lastModified)
  const cacheControl = upstreamRes.headers.get("cache-control")
  if (cacheControl && !opts.privateResponse) {
    c.header("Cache-Control", cacheControl)
  }
  // FIX(H-3): 上游响应头已按白名单回显，但对 Content-Disposition 额外
  // 清洗 CR/LF 与控制字符，防止恶意上游注入额外响应头（Set-Cookie/Location）。
  const contentDisposition = upstreamRes.headers.get("content-disposition")
  if (contentDisposition) {
    // 媒体库（scope=media）用于在线播放/阅读：上游通常给 attachment，
    // 会把 PDF 变成下载、把视频变成附件，这里改为 inline。
    const inlineForMedia = (c.req.query("scope") || "") === "media"
    c.header(
      "Content-Disposition",
      sanitizeContentDisposition(
        inlineForMedia
          ? contentDisposition.replace(/^\s*attachment/i, "inline")
          : contentDisposition,
      ),
    )
  } else if (htmlType) {
    // 降级成纯文本后强制另存为，避免在页面里就地渲染
    c.header("Content-Disposition", "attachment")
  }

  return c.body(upstreamRes.body as any, upstreamRes.status as any)
}

/**
 * 构造 down_proxy_url 形式的下载地址（对齐 Go common.GenerateDownProxyURL）。
 *
 * Go 的实现是：
 *   fmt.Sprintf("%s%s%s", strings.Split(DownProxyURL, "\n")[0],
 *                        utils.EncodePath(reqPath, true), query)
 * 即**总是**把编码后的真实路径拼在模板之后、并在未禁用时补上 `?sign=`：
 *   - 模板里没有 `$path` 概念（全仓库搜不到该占位符）；TS 额外支持 `$path`
 *     替换，属于向后兼容的超集，无 `$path` 的模板行为与 Go 完全一致。
 *   - 补签只看 `disable_proxy_sign`，**不限定同源**：down_proxy_url 的典型
 *     用法正是指向另一个域名（CDN / 前置代理 / 同实例的另一域名），此前
 *     只在"与请求同 host"时才补签，会让这类配置重定向到一个必然 401 的地址。
 *
 * 注意：模板不携带本服务实例的密钥，因此 worker 场景下无法预先把签名写进模板，
 * 只能在运行时补签。
 */
async function buildDownProxyUrl(
  c: any,
  template: string,
  reqPath: string,
  storage: any,
): Promise<string> {
  if (!template) return ""
  const encoded = encodeDownloadPath(reqPath)

  let url = template.includes("$path")
    ? template.replace(/\$path(?!\w)/g, encoded)
    : template.replace(/\/+$/, "") + encoded

  if (!getDisableProxySign(storage) && !/[?&]sign=/.test(template)) {
    try {
      const sign = await signDownloadPath(c, reqPath, await getSignExpiresIn(c, DEFAULT_DOWNLOAD_LINK_TTL))
      if (sign) {
        // 判断「模板是否自带 sign」只能看模板：文件名里合法地含有 `&sign=` 时，
        // 对拼接结果做正则会误判成「已有签名」从而跳过补签，等于让攻击者自己
        // 决定直链上的签名参数。补签时也用 searchParams.set 覆盖同名参数。
        let appended = false
        try {
          const u = new URL(url)
          u.searchParams.set("sign", sign)
          url = u.toString()
          appended = true
        } catch {
          // 模板不是绝对 URL：退回字符串拼接
        }
        if (!appended) url += (url.includes("?") ? "&" : "?") + "sign=" + sign
      }
    } catch (e: any) {
      secureWarn(
        `[rawRouter] failed to sign down_proxy_url for '${logPath(reqPath)}': ${e?.message || e}`,
      )
    }
  }
  return url
}

rawRouter.get("/*", async (c) => {
  await initNodeModules()

  const isProxy =
    c.req.query("proxy") === "true" ||
    c.req.path.startsWith("/p") ||
    c.req.path.startsWith("/api/p") ||
    c.req.path.startsWith("/sd") ||
    c.req.path.startsWith("/api/sd")

  // /p 是「公开代理端点」：Go 会对它做 canProxy() 检查，不通过直接 403。
  // /d、/sd 不做该检查（Go 里它们走 ShouldProxy），因此这里单独判定。
  const isProxyEndpoint =
    c.req.path.startsWith("/p") || c.req.path.startsWith("/api/p")

  // Strip the route prefix once, preserving mount names such as /pikpak_webdav.
  const rawPath = c.req.path.replace(/^\/(?:api\/)?(?:raw|sd|d|p)(?=\/|$)/, "")

  // 非法百分号转义（如手工拼出的 `/api/p/100%.txt`）会让 decodeURIComponent
  // 抛 URIError。Go 侧因为 raw_url 走 EncodePath 编码过 `%`，正常流程不会出现；
  // 但外部/手工 URL 仍可能出现，这里按 400 处理而不是冒泡成 500。
  let reqPath0: string
  try {
    reqPath0 = decodeURIComponent(rawPath)
  } catch {
    return c.text("Bad Request: malformed path encoding", 400)
  }

  try {
    let reqPath = reqPath0
    let privateResponse = false
    // Share download: /sd/{shareId}/... — map to the real storage path
    const isSharePath =
      c.req.path.startsWith("/api/sd") || c.req.path.startsWith("/sd")
    if (isSharePath) {
      privateResponse = true
      c.header("Cache-Control", "private, no-store")
      // 分享密码优先从 cookie（browser-password）读取，避免密码出现在 URL 中；
      // 兼容旧版 ?pwd= 参数（已有分享链接/收藏夹里的旧链接仍可用）。
      const cookieHeader = c.req.header("Cookie") || ""
      const cookiePwdRaw =
        cookieHeader
          .split(";")
          .map((s) => s.trim())
          .find((s) => s.startsWith("browser-password="))
          ?.split("=")
          .slice(1)
          .join("=") || ""
      let cookiePwd: string
      try {
        cookiePwd = cookiePwdRaw ? decodeURIComponent(cookiePwdRaw) : ""
      } catch {
        cookiePwd = cookiePwdRaw
      }
      const sharePwd = c.req.query("pwd") || cookiePwd
      const shareRes = await resolveShare(
        reqPath,
        sharePwd,
        c.env,
        shareClientKey(c),
      )
      if (!shareRes.ok) {
        return c.text(shareRes.error || "Share not found", 404)
      }
      if (shareRes.virtualList || !shareRes.realPath) {
        return c.text("Cannot download share root", 400)
      }
      // 分享直链同样要服从目录 meta：read_users 只能由登录用户满足，
      // 密码 meta 用分享提取码（同一请求字段）校验。此前这里只解析分享，
      // 分享一旦指向 meta 保护目录，匿名直链就绕过了密码/名单。
      const shareUser = await getUserFromContext(c).catch(() => null)
      const shareMeta = await getNearestMeta(shareRes.realPath, c.env).catch(
        () => null,
      )
      if (!canAccess(shareUser, shareMeta, shareRes.realPath, sharePwd)) {
        return c.text("Access denied", 403)
      }
      reqPath = shareRes.realPath
    }

    const sign = isSharePath ? "" : c.req.query("sign") || ""
    const mediaScoped =
      isProxyEndpoint &&
      c.req.query("scope") === "media" &&
      (await verifyDownloadSign(c, reqPath, sign, "media"))
    if (!isSharePath && (mediaScoped || (await needDownloadSign(c, reqPath)))) {
      privateResponse = true
      c.header("Cache-Control", "private, no-store")
      if (!mediaScoped && !(await verifyDownloadSign(c, reqPath, sign))) {
        return c.text("sign verify failed", 401)
      }
    }

    const resolved = await resolvePath(reqPath, c.env)

    if (resolved.isVirtual || !resolved.physical) {
      return c.text("Cannot download virtual directory path", 400)
    }

    if (resolved.storage) {
      const normDriver = (resolved.storage.driver || "")
        .toLowerCase()
        .replace(/[^a-z0-9]/g, "")

      // 全局代理相关设置（对齐 Go：proxy_types / text_types / proxy_ignore_headers）。
      // 读失败时按空列表处理：proxy_types/text_types 为空只会让扩展名规则不生效，
      // 不会误拦既有请求。
      const settings: Record<string, any> = await getSettings().catch(
        () => ({}) as Record<string, any>,
      )
      const proxyTypes = normalizeExtList(settings.proxy_types)
      const textTypes = normalizeExtList(settings.text_types)
      const proxyOpts = {
        proxyRange: getProxyRange(resolved.storage),
        driver: resolved.storage.driver,
        storage: resolved.storage,
        ignoreHeaders: settings.proxy_ignore_headers,
        privateResponse,
      }

      // /p 是公开代理端点，对齐 Go handles.Proxy() 的 canProxy() 检查：
      // 未开启代理、且扩展名也不在 proxy_types / text_types 里 → 403 proxy not allowed。
      // （Go 只对 /p 与归档 /ap 做此限制，/d、/sd 不做，故这里仅判 /p 端点。）
      // 媒体库签发的 /p（scope=media）：签名本身覆盖了 scope，等价于
      // 「该用户已获授权读取这个文件」，因此不再受存储 web_proxy 限制。
      // 不满足时仍按原策略判定（公开 /p 端点防滥用）。
      if (
        (isProxyEndpoint || c.req.query("proxy") === "true") &&
        !mediaScoped &&
        !canUseProxyEndpoint({
          storage: resolved.storage,
          driver: normDriver,
          filename: reqPath,
          proxyTypes,
          textTypes,
        })
      ) {
        secureWarn(
          `[rawRouter] proxy not allowed for '${logPath(reqPath)}' ` +
            `(storage=${resolved.storage.id}, driver=${resolved.storage.driver})`,
        )
        return c.text("proxy not allowed", 403)
      }

      // Remote cloud drivers: fetch download link via driver.get()
      if (normDriver !== "local") {
        try {
          // 管理员配置的受信存储 endpoint host（可能是内网自建 S3/WebDAV/MinIO），
          // 加上全局环境变量 SSRF_ALLOWED_HOSTS，合并为 SSRF 白名单，避免被误拦截。
          const trustedHosts = getTrustedHosts(resolved.storage.addition, c.env)
          // 每次请求都向驱动换取直链（上游 #185 移除缓存后的架构）：不做任何
          // 跨请求缓存，保证链接与文件状态实时。
          const driver: any = await getDriver(
            resolved.storage.driver,
            resolved.storage,
          )
          let fileItem: any
          try {
            // F-405：bunny 等 CDN 防盗链驱动按请求 IP 计算 token（unknown
            // 时退回无 IP 签名，与 op 层 getItemResolved 同一策略）。
            const clientIp = getStorageRequestContext(c)?.clientIp
            fileItem =
              clientIp && clientIp !== "unknown"
                ? await driver.get(reqPath, resolved.physical, clientIp)
                : await driver.get(reqPath, resolved.physical)
          } finally {
            await flushPendingDriverState(
              resolved.storage.driver,
              resolved.storage,
              driver,
              getStorageRequestContext(c),
            )
          }

          if (fileItem && fileItem.raw_url) {
            if (fileItem.raw_url_private ||
                isAuthBoundDownload(normDriver, fileItem.raw_url_headers, resolved.storage)) {
              c.header("Cache-Control", "private, no-store")
              return proxyUpstream(c, fileItem, reqPath, trustedHosts, {
                ...proxyOpts,
                privateResponse: true,
              })
            }
            // 下载模式决策：对齐 Go 的 ShouldProxy()/canProxy() + webdav_policy。
            //   - 驱动强制代理（MustProxy）> 存储 web_proxy > /p、/sd 路径 >
            //     存储 webdav_policy > 驱动默认（PreferProxy）> 302_redirect
            // 存储级 webdav_policy 从此真正生效（此前该字段仅有表单、无逻辑）。
            const decision = resolveProxyDecision(
              resolved.storage,
              normDriver,
              isProxy,
              { filename: reqPath, proxyTypes },
            )

            // use_proxy_url：重定向到管理员配置的下载代理地址（注意与真实的
            // 代理模式区分，后者用 needsProxy 表达，避免误落入 native_proxy）
            if (decision.mode === "use_proxy_url") {
              const downProxy = getDownProxyUrl(resolved.storage)
              if (downProxy) {
                const url = await buildDownProxyUrl(
                  c,
                  downProxy,
                  reqPath,
                  resolved.storage,
                )
                if (url) {
                  try {
                    assertSafeUrl(url, "Redirect download", trustedHosts)
                  } catch (ssrfErr: any) {
                    return c.text(ssrfErr.message || "SSRF blocked", 403)
                  }
                  secureLog(
                    `[rawRouter] Redirecting download for '${logPath(reqPath)}' to configured proxy url via ${resolved.storage.driver}`,
                  )
                  return c.redirect(url, 302)
                }
              }
              secureWarn(
                `[rawRouter] webdav_policy=use_proxy_url but down_proxy_url is empty (storage=${resolved.storage.id}); falling back to native proxy`,
              )
              return proxyUpstream(
                c,
                fileItem,
                reqPath,
                trustedHosts,
                proxyOpts,
              )
            }

            if (decision.needsProxy) {
              return proxyUpstream(
                c,
                fileItem,
                reqPath,
                trustedHosts,
                proxyOpts,
              )
            }

            try {
              assertSafeUrl(fileItem.raw_url, "Redirect download", trustedHosts)
            } catch (ssrfErr: any) {
              return c.text(ssrfErr.message || "SSRF blocked", 403)
            }
            secureLog(
              `[rawRouter] Redirecting download for '${logPath(reqPath)}' via ${resolved.storage.driver}`,
            )
            return c.redirect(fileItem.raw_url, 302)
          } else if (
            driver &&
            typeof driver.createReadStream === "function" &&
            fileItem &&
            !fileItem.is_dir
          ) {
            const streamContext = normDriver === "strm"
              ? { env: c.env, user: await getUserFromContext(c) }
              : undefined
            // 服务端回传字节流（此分支没有 raw_url，无法降级为直链）
            // → 同样受平台响应体上限约束，超限时直接给出可读的 413。
            const streamSize = Number(fileItem.size) || 0
            if (
              exceedsProxyPayloadLimit(
                streamSize,
                c.req.header("Range"),
                getProxyPayloadLimit(c),
              )
            ) {
              secureWarn(
                `[rawRouter] Refusing to stream '${logPath(reqPath)}': ${streamSize} bytes exceeds the ` +
                  `${getProxyPayloadLimit(c)}-byte payload limit of this runtime.`,
              )
              return c.json(
                {
                  code: 413,
                  message: payloadLimitMessage(
                    c,
                    resolved.storage.driver,
                    streamSize,
                  ),
                  data: null,
                },
                413,
              )
            }
            c.header("Access-Control-Allow-Origin", "*")
            const size = fileItem.size || 0
            const rangeHeader = c.req.header("Range")
            if (rangeHeader && size > 0) {
              const range = parseRangeHeader(rangeHeader, size)
              if (!range) {
                c.header("Content-Range", `*/${size}`)
                return c.text("Range Not Satisfiable", 416)
              }
              const { start, end, chunksize } = range
              const stream = await (driver as any).createReadStream(
                resolved.physical,
                { start, end },
                streamContext,
              )
              c.header("Content-Range", `bytes ${start}-${end}/${size}`)
              c.header("Accept-Ranges", "bytes")
              c.header("Content-Length", chunksize.toString())
              c.header("Content-Type", "application/octet-stream")
              return c.body(stream as any, 206)
            } else {
              if (size > 0) c.header("Content-Length", size.toString())
              c.header("Accept-Ranges", "bytes")
              c.header("Content-Type", "application/octet-stream")
              const stream = await (driver as any).createReadStream(
                resolved.physical,
                undefined,
                streamContext,
              )
              return c.body(stream as any)
            }
          } else {
            const detail =
              fileItem?.raw_url_error ||
              (fileItem?.is_dir
                ? "该条目是文件夹，不可作为文件下载。"
                : "该存储驱动未返回下载链接（raw_url 为空）。")
            return c.text(
              `File not found or no download link available: ${logPath(reqPath)}\n${detail}`,
              404,
            )
          }
        } catch (e: any) {
          if (e instanceof StoragePermissionError) return c.text("Permission denied", 403)
          secureError(
            `[rawRouter] Driver get failed for '${logPath(reqPath)}':`,
            e.message,
          )
          return c.text(`Download failed: ${safeErrorMessage(e)}`, 500)
        }
      }
    }

    // Fallback: Local file system streaming
    if (!fsPromises || !createReadStream) {
      return c.text("Local file streaming not supported in Edge Runtime", 500)
    }

    // 软链越界校验（M-9）：本地直读不经过 storage 驱动，必须在这里单独把一次关，
    // 否则存储根内一条指向外部的软链就能通过 /d 读到根外文件。
    await assertLocalPathInsideRoot(resolved.physical, resolved.rootFolder)
    const stat = await fsPromises.stat(resolved.physical)
    if (stat.isDirectory()) {
      return c.text("Cannot download directory", 400)
    }

    // 本地文件直读同样受平台响应体上限约束（EdgeOne / Vercel 等 Serverless）
    if (
      exceedsProxyPayloadLimit(
        Number(stat.size) || 0,
        c.req.header("Range"),
        getProxyPayloadLimit(c),
      )
    ) {
      return c.json(
        {
          code: 413,
          message: payloadLimitMessage(c, "local", Number(stat.size) || 0),
          data: null,
        },
        413,
      )
    }

    c.header("Access-Control-Allow-Origin", "*")
    const rangeHeader = c.req.header("Range")
    if (rangeHeader) {
      const range = parseRangeHeader(rangeHeader, stat.size)
      if (!range) {
        c.header("Content-Range", `*/${stat.size}`)
        return c.text("Range Not Satisfiable", 416)
      }
      const { start, end, chunksize } = range
      const stream = createReadStream(resolved.physical, { start, end })

      c.header("Content-Range", `bytes ${start}-${end}/${stat.size}`)
      c.header("Accept-Ranges", "bytes")
      c.header("Content-Length", chunksize.toString())
      c.header("Content-Type", "application/octet-stream")
      return c.body(stream as any, 206)
    } else {
      c.header("Content-Length", stat.size.toString())
      c.header("Accept-Ranges", "bytes")
      const stream = createReadStream(resolved.physical)
      return c.body(stream as any)
    }
  } catch (err: any) {
    secureError(
      `[rawRouter] Download 404 for '${logPath(reqPath0)}':`,
      err.message,
    )
    return c.text(`Not found: ${safeErrorMessage(err, "file not found")}`, 404)
  }
})
