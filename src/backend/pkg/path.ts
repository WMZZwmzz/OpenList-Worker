/**
 * 路径编码工具（对齐 Go pkg/utils/path.go）。
 *
 * 独立成文件是为了让 internal/op/storage.ts 这类底层模块能直接引用，
 * 而不必把 pkg/utils 的整条依赖链（hono / model/db / 其他子模块）拉进来，
 * 避免 storage → utils → db → storage 的循环导入。
 */

/** 把任意字符串转成可安全嵌入 RegExp 的字面量，避免输入变成正则元字符。 */
export function escapeRegExp(value: string): string {
  return String(value ?? "").replace(/[.*+?^${}()|[\]\\]/g, "\\$&")
}

/** 非法或过深的路径编码。使用 Hono 的 getResponse 接口，底层无需引入路由依赖。 */
export class PathDecodingError extends Error {
  getResponse(): Response {
    return Response.json({ code: 400, message: this.message, data: null }, { status: 400 })
  }
}

// 每轮只保证字符串变短。第 64 轮后仍有可解码的字节时，绝不能把中间值交给下游。
const MAX_DECODE_ROUNDS = 64
const encodedByte = /%[0-9a-f]{2}/i

export function decodePathFully(value: string): string {
  let out = String(value ?? "")
  for (let i = 0; encodedByte.test(out); i++) {
    if (i >= MAX_DECODE_ROUNDS) {
      throw new PathDecodingError("path decoding exceeded maximum rounds")
    }
    try {
      // 保留文件名中的字面百分号（如 100%.txt），同时解码其余路径段。
      out = decodeURIComponent(out.replace(/%(?![0-9a-f]{2})/gi, "%25"))
    } catch {
      throw new PathDecodingError("invalid path encoding")
    }
  }
  return (
    out
      .replace(/\\/g, "/")
      .replace(/\/+/g, "/")
      // F-075: 旧实现是整串 `.replace(/\.{3,}/g, "..")`，会把文件名里合法的
      // 连续点静默改写（`别哭了...(1).mp3` → `别哭了..(1).mp3`），这类文件因此
      // 永远无法按原名访问。防穿越只需要保证「整段全部由点组成」的段被折叠：
      // 这里把 `...`/`....` 这类**整段**归一成 `..`（resolvePath 只折叠 `..`，
      // 必须保持同源），段内连续点（`a...b`）原样保留。
      .split("/")
      .map((seg) => (/^\.+$/.test(seg) && seg.length >= 2 ? ".." : seg))
      .join("/")
  )
}

/** 段是否为 `..`：resolvePath 把 3 个及以上点也归一成 `..`，所以 `...` 同样上跳。 */
function isParentSegment(seg: string): boolean {
  return /^\.+$/.test(seg) && seg.length >= 2
}

/**
 * 按 resolvePath 的段语义折叠 `.`/`..`，并在 stackLimit 处钳制（不越过该层）。
 * stackLimit 传用户 base_path 的段数，即可让 `..` 永远弹不出用户自己的根目录。
 */
export function collapsePathSegments(
  view: string,
  stackLimit: number,
): string[] {
  const stack: string[] = []
  for (const seg of String(view ?? "").split("/")) {
    if (seg === "" || seg === ".") continue
    if (isParentSegment(seg)) {
      if (stack.length > stackLimit) stack.pop()
      continue
    }
    stack.push(seg)
  }
  return stack
}

/** 视图里是否残留会向上跳的段（含百分号编码形式）。 */
export function hasParentSegment(view: string): boolean {
  return String(view ?? "")
    .replace(/\\/g, "/")
    .split("/")
    .some((seg) => isParentSegment(seg))
}

/**
 * 虚拟路径的规范形式：与 resolvePath 完全同款的「多重解码 + 段折叠」。
 *
 * meta 覆盖判定、签名计算、hide/read_users 检查用的都是字符串前缀比较；而真正
 * 定位存储时 resolvePath 会先解码再折叠 `..`。两者不同源时就会出现：
 * `/public/../secret/x.txt` 对 meta 判定「不在保护区内」（无需签名），
 * resolvePath 却把它折叠成 `/secret/x.txt` 照样读到。统一走这一个函数。
 */
export function canonicalVirtualPath(value: string): string {
  const stack = collapsePathSegments(decodePathFully(String(value || "/")), 0)
  const out = "/" + stack.join("/")
  return out === "" ? "/" : out
}

/**
 * `decodeURIComponent` 的兜底版本（L-12）。
 *
 * 畸形百分号编码（`100%.txt`、`%E0%A4`）会让原生函数抛 URIError，冒泡到路由层
 * 就是 500 + 堆栈日志。调用方拿到 null 时应返回 400，而不是让请求变成服务端错误。
 */
export function safeDecodeComponent(value: unknown): string | null {
  if (typeof value !== "string") return null
  try {
    return decodeURIComponent(value)
  } catch {
    return null
  }
}

/**
 * 逐段百分号编码下载路径（对齐 Go pkg/utils.EncodePath(path, true)）。
 *
 * Go 用的是 url.PathEscape 的 encodePath 模式：非保留字符 A-Za-z0-9-._~
 * 与子分隔符 $&+,:;=@ 原样保留，其余（`%`、`?`、`#`、空格、非 ASCII 等）
 * 逐字节百分号编码；路径分隔符 `/` 保留（Go 先按段切分再编码，结果相同）。
 *
 * 为什么下载链接必须编码：raw_url 会被前端原样当 href/src 使用
 *   - 路径里未编码的 `?` / `#` 会被浏览器当成 query / fragment 截断；
 *   - 路径里出现裸 `%`（如 "100%.txt"）会让服务端 decodeURIComponent 抛
 *     URIError（raw.ts 的路径解析），而 Go 因编码了 `%` 不会遇到。
 */
export function encodeDownloadPath(path: string): string {
  const p = path.startsWith("/") ? path : `/${path}`
  return p.replace(/[^A-Za-z0-9\-_.~$&+,:;=@/]/gu, (ch) => {
    try {
      return encodeURIComponent(ch)
    } catch {
      // 孤立代理项等非法 UTF-16：原样保留，绝不因编码失败抛错
      return ch
    }
  })
}
