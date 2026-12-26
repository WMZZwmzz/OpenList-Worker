import test from "node:test"
import assert from "node:assert/strict"
import { getActualPath, isWithinUserRoot } from "./permission"
import { decodePathFully, PathDecodingError } from "./path"

/**
 * 复刻 internal/model/db.ts resolvePath() 的 cleanPath 计算（2236-2301）：
 * 多重百分号解码 → 段归一化 → 折叠 `.`/`..`（空栈时钳在根）。
 * 这是攻击者真正落到的位置，也是本次修复的判定基准。
 */
function resolvePathView(virtualPath: string): string {
  const decoded = decodePathFully(virtualPath)
  const stack: string[] = []
  for (const seg of decoded.split("/")) {
    if (seg === "" || seg === ".") continue
    if (seg === "..") {
      stack.pop()
      continue
    }
    stack.push(seg)
  }
  const clean = "/" + stack.join("/")
  return clean === "" ? "/" : clean
}

const tenant = { role: 0, permission: 0, base_path: "/u1" } as any

/** 生成指定层数的 `%2e%2e`：每多一层，所有 `%` 再被编码成 `%25`。 */
function encodedDotDot(layers: number): string {
  let p = "%2e%2e"
  for (let i = 1; i < layers; i++) p = p.replace(/%/g, "%25")
  return p
}

const HOSTILE = [
  "/../secret.txt",
  "/%2e%2e/secret.txt",
  "/%252e%252e/secret.txt",
  "/..%2fsecret.txt",
  "/%2e%2e/%2e%2e/secret.txt",
  "/a/../../secret.txt",
  "/....//secret.txt",
  "/...//secret.txt",
  "/b/..",
  "/b/../..",
  "/%2E%2E/%2E%2E/x",
  "..\\..\\windows\\win.ini",
  "/u1/../u2/secret.txt",
  // 5 层起是旧实现的真实缺口：固定 4 次解码会残留一层 `%2e%2e`，
  // 而 resolvePath 会再解一次并折叠成 `..`。
  ...[5, 9, 13, 32].map((n) => `/${encodedDotDot(n)}/secret.txt`),
]

test("base_path 用户无法用 .. / 编码 .. 逃逸出自己的根目录", () => {
  for (const req of HOSTILE) {
    const actual = getActualPath(tenant, req)
    const landed = resolvePathView(actual)
    assert.ok(
      landed === "/u1" || landed.startsWith("/u1/"),
      `escape: req=${JSON.stringify(req)} actual=${JSON.stringify(actual)} landed=${JSON.stringify(landed)}`,
    )
  }
})

test("无 base_path 的用户仍按存储根钳制，且返回规范形式", () => {
  const root = { role: 2, permission: 0, base_path: "/" } as any
  // 规范形式与 resolvePath 的落点一致：meta 覆盖判定与签名计算才能同源
  assert.equal(getActualPath(root, "/a/../../x"), "/x")
  assert.equal(getActualPath(root, "/public/../secret/x.txt"), "/secret/x.txt")
  assert.equal(getActualPath(root, "/a/./b/"), "/a/b")
  assert.equal(getActualPath(root, "/sub"), "/sub")
  assert.equal(getActualPath(root, "/"), "/")
})

test("正常路径不再被保留编码形式，而是与存储落点同源", () => {
  assert.equal(getActualPath(tenant, "/photos/2024"), "/u1/photos/2024")
  // %20 会被解码：resolvePath 本来就会解码，签名/meta 现在看同一个字符串
  assert.equal(getActualPath(tenant, "/a%20b.txt"), "/u1/a b.txt")
  assert.equal(getActualPath(tenant, "/中文/文件.txt"), "/u1/中文/文件.txt")
  // 非法百分号序列解码失败 → 原样保留（不抛错）
  assert.equal(getActualPath(tenant, "/100%.txt"), "/u1/100%.txt")
  assert.equal(getActualPath(tenant, "/"), "/u1")
  assert.equal(getActualPath(tenant, "sub"), "/u1/sub")
})

test("/@s 只在显式声明 share 时才直通，且不得被 .. 弹出分享命名空间", () => {
  // 分享端点：保留 /@s 前缀（不套 base_path），但 `..` 最多折叠回分享根，
  // 绝不会变成 `/other` 这类存储根路径（N-1）。
  assert.equal(getActualPath(tenant, "/@s/abc123", { share: true }), "/@s/abc123")
  assert.equal(getActualPath(tenant, "/@s/../other", { share: true }), "/@s/other")
  assert.equal(
    getActualPath(tenant, "/@s/%2e%2e/%2e%2e/other", { share: true }),
    "/@s/other",
  )
  assert.equal(getActualPath(tenant, "/@s/.../other", { share: true }), "/@s/other")
  // 非分享端点：/@s 退化为 base_path 下的普通段，不能直通存储根。
  assert.equal(getActualPath(tenant, "/@s/abc123"), "/u1/@s/abc123")
  assert.equal(getActualPath(tenant, "/@s/../other"), "/u1/other")
})

test("isWithinUserRoot 与寻址同源：... / 多重编码 / 编码分隔符都不得越界", () => {
  const u = { role: 0, permission: 0, base_path: "/local/u1" } as any
  assert.equal(isWithinUserRoot(u, "/local/u1/a.txt"), true)
  assert.equal(isWithinUserRoot(u, "/local/u1"), true)
  // C-1 / N-3：这些在旧实现里全部返回 true，resolvePath 却落到 /local/u2
  assert.equal(isWithinUserRoot(u, "/local/u1/../u2/secret.txt"), false)
  assert.equal(isWithinUserRoot(u, "/local/u1/%2e%2e/u2/secret.txt"), false)
  assert.equal(isWithinUserRoot(u, "/local/u1/.../u2/secret.txt"), false)
  assert.equal(isWithinUserRoot(u, "/local/u1/%252e%252e/u2/x"), false)
  assert.equal(isWithinUserRoot(u, "/local/u2/../u1/ok.txt"), true)
})

test("深层 base_path 同样只在自己的根内活动", () => {
  const deep = { role: 0, permission: 0, base_path: "/team/a/u1" } as any
  for (const req of HOSTILE) {
    const landed = resolvePathView(getActualPath(deep, req))
    assert.ok(
      landed === "/team/a/u1" || landed.startsWith("/team/a/u1/"),
      `escape: req=${JSON.stringify(req)} landed=${JSON.stringify(landed)}`,
    )
  }
})

test("F-064: base_path 自身含 .. 时，根目录与子路径解析到同一棵树", () => {
  // 之前只有 reqPath="/" 的分支会折叠 base_path 里的 ..，子路径分支把非折叠的
  // base_path 拼进去，导致根列表指向 /photos、子路径落在 /data/photos/...，
  // isWithinUserRoot 随后拒绝一切写入。
  for (const base of ["/data/../photos", "/data/%2e%2e/photos", "/data/.../photos"]) {
    const u = { role: 0, permission: 0, base_path: base } as any
    assert.equal(getActualPath(u, "/"), "/photos", `root for ${base}`)
    const child = getActualPath(u, "/sub/file.txt")
    assert.equal(child, "/photos/sub/file.txt", `child for ${base}`)
    assert.equal(isWithinUserRoot(u, child), true, `containment for ${base}`)
    assert.equal(
      isWithinUserRoot(u, getActualPath(u, "/")),
      true,
      `root containment for ${base}`,
    )
  }
})

test("F-064: 规范化后的 base_path 仍然无法被 .. 逃逸", () => {
  const u = { role: 0, permission: 0, base_path: "/data/../photos" } as any
  for (const req of ["/../x", "/../../x", "/a/../../../x", "/%2e%2e/x"]) {
    const actual = getActualPath(u, req)
    assert.ok(
      actual === "/photos" || actual.startsWith("/photos/"),
      `escape: req=${JSON.stringify(req)} actual=${JSON.stringify(actual)}`,
    )
  }
})

test("SEC-01/02: 解码必须收敛，达到上限且已稳定的路径仍可使用", () => {
  const nested = (n: number) => "/%" + "25".repeat(n - 1) + "41/file.txt"
  const actual = getActualPath(tenant, nested(64))
  assert.equal(actual, "/u1/A/file.txt")
  assert.equal(resolvePathView(actual), actual)
  assert.equal(isWithinUserRoot(tenant, actual), true)
  for (const depth of [65, 66, 128]) {
    const path = nested(depth)
    assert.throws(() => decodePathFully(path), PathDecodingError)
    assert.throws(() => getActualPath(tenant, path), PathDecodingError)
    assert.throws(() => getActualPath(tenant, "/@s/id" + path, { share: true }), PathDecodingError)
    assert.equal(isWithinUserRoot(tenant, "/u1" + path), false)
  }
  assert.equal(decodePathFully("/100%.txt/a%20b/%252525"), "/100%.txt/a b/%")
  assert.throws(() => decodePathFully("/bad%E0%A4"), PathDecodingError)
})
