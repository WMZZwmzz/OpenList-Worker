/**
 * 本地存储的真实路径校验（M-9）。
 *
 * `resolvePath` 对 `root_folder_path` 做的是**纯字符串**层面的钳制：它保证
 * 「拼出来的路径不以 `..` 段越界」，但 `fs.stat` / `createReadStream` /
 * `writeFile` 都会**跟随符号链接**。于是存储根内只要存在一个指向外部的软链
 * （例如运维图省事 `ln -s /etc shared/etc`，或攻击者通过可写挂载点建一个），
 * `GET /d/local/leak` 就能读到 `/etc/passwd`，写侧还能覆盖软链目标。
 *
 * 这里在真正落到 fs 之前用 `realpath` 把「解析后的真实路径」与「解析后的真实
 * 根目录」比一次，凡是逃出根目录的一律拒绝。
 *
 * 只依赖 node:fs / node:path（动态导入，Worker 环境不会被求值）。
 */

let fsp: any = null
let pathMod: any = null

async function load() {
  if (!fsp) {
    fsp = await import("fs/promises")
    pathMod = await import("path")
  }
}

const CASE_INSENSITIVE =
  typeof process !== "undefined" &&
  (process.platform === "win32" || process.platform === "darwin")

function normalizeForCompare(p: string): string {
  const unified = p.replace(/\\/g, "/").replace(/\/+$/, "")
  return CASE_INSENSITIVE ? unified.toLowerCase() : unified
}

/** target 是否等于 root 或位于 root 之下（两者都应是已 resolve 的绝对路径）。 */
export function isInsideRoot(root: string, target: string): boolean {
  const r = normalizeForCompare(root)
  const t = normalizeForCompare(target)
  if (!r) return true
  if (t === r) return true
  return t.startsWith(r === "/" ? "/" : r + "/")
}

/** Reject symlinks and junctions below the administrator-selected mount root. */
export async function assertLocalPathInsideRoot(
  physicalPath: string,
  rootFolder?: string | null,
): Promise<void> {
  if (!physicalPath) return
  const root = typeof rootFolder === "string" ? rootFolder.trim() : ""
  await load()
  const absTarget = pathMod.resolve(physicalPath)
  const absRoot = !root || root === "/" || root === "\\"
    ? pathMod.parse(absTarget).root
    : pathMod.resolve(root)
  if (!isInsideRoot(absRoot, absTarget)) {
    throw new Error("path traversal blocked: path escapes storage root")
  }
  let current = absRoot
  for (const component of pathMod.relative(absRoot, absTarget).split(pathMod.sep).filter(Boolean)) {
    current = pathMod.join(current, component)
    try {
      if ((await fsp.lstat(current)).isSymbolicLink()) {
        throw new Error("path traversal blocked: symbolic link below storage root")
      }
    } catch (error: any) {
      if (error?.code === "ENOENT") return
      throw error
    }
  }
}
