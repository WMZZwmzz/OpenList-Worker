import assert from "node:assert/strict"
import fs from "node:fs"
import os from "node:os"
import path from "node:path"
import { test } from "node:test"
import { Hono } from "hono"
import { sign } from "hono/jwt"
import { fsRouter } from "./fs"
import { rawRouter } from "./raw"
import { webdavRouter } from "./webdav"
import { s3Router } from "./s3"
import { PermissionBit } from "../pkg/permission"
import { PathDecodingError } from "../pkg/path"
import { LocalDriver } from "../drivers/local"
import { deleteSession, getSession } from "../internal/upload/multipart"
import { getDb, resolvePath, saveDb } from "../internal/model/db"
import { WebdavDriver } from "../drivers/webdav/driver"

/**
 * meta.write_users / read_users 的入口级回归。
 *
 * op 层门禁只覆盖经过 putItem 等封装的路径；分片上传、直传预签名、驱动
 * `other`、seed 与分享浏览都是直接调驱动/直接列举，必须在 handler 层补闸。
 */

const JWT_SECRET = "0123456789abcdef0123456789abcdef"
process.env.JWT_SECRET = JWT_SECRET

const TENANT_ID = 2
const SHARE_PERMISSION = 1 << 14
const WRITE_PERMISSION = 1 << 3
const MOVE_PERMISSION = 1 << 5
const COPY_PERMISSION = 1 << 6
const RENAME_PERMISSION = 1 << 4
const REMOVE_PERMISSION = 1 << 7

function makeRoot(): string {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "openlist-meta-"))
  fs.mkdirSync(path.join(root, "u1", "protected"), { recursive: true })
  fs.mkdirSync(path.join(root, "u1", "restricted"), { recursive: true })
  fs.writeFileSync(path.join(root, "u1", "mine.txt"), "MINE")
  fs.writeFileSync(path.join(root, "u1", "protected", "x.txt"), "PROTECTED")
  fs.writeFileSync(path.join(root, "u1", "restricted", "x.txt"), "RESTRICTED")
  return root
}

const metaBase = {
  id: 1,
  password: "",
  p_sub: true,
  read_users: [] as number[],
  read_users_sub: true,
  write_users: [] as number[],
  write_users_sub: true,
  write: false,
  w_sub: false,
  hide: "",
  h_sub: false,
  readme: "",
  r_sub: false,
  header: "",
  header_sub: false,
}

async function seed(
  root: string,
  metas: any[],
  shares: any[] = [],
  settings: any[] = [],
  permission: number = SHARE_PERMISSION | WRITE_PERMISSION,
): Promise<string> {
  await saveDb(
    {
      settings,
      users: [
        {
          id: TENANT_ID,
          username: "tenant",
          password: "x",
          role: 0,
          permission,
          base_path: "/local/u1",
          disabled: false,
        },
      ],
      storages: [
        {
          id: 1,
          mount_path: "/local",
          driver: "local",
          disabled: false,
          addition: JSON.stringify({ root_folder_path: root }),
        },
      ],
      shares,
      metas,
    },
    {},
  )
  return sign(
    {
      id: TENANT_ID,
      username: "tenant",
      role: 0,
      exp: Math.floor(Date.now() / 1000) + 3600,
      jti: "meta-gate",
    },
    JWT_SECRET,
  )
}

const newApp = () => {
  const a = new Hono()
  a.route("/api/fs", fsRouter)
  a.route("/api/d", rawRouter)
  a.route("/api/sd", rawRouter)
  return a
}

const post = (a: Hono, url: string, body: any, token?: string) =>
  a.request(url, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
    },
    body: JSON.stringify(body),
  })

test("SEC-009: 分片/直传/驱动 other 入口都受 meta.write_users 约束", async () => {
  const root = makeRoot()
  const a = newApp()
  const token = await seed(root, [
    {
      ...metaBase,
      path: "/local/u1/protected",
      write_users: [999],
    },
  ])

  // 注意：TS 专有的 /fs/upload/{create,part,complete} 会话式上传端点已随上游
  // 移除（分片上传对齐 Go 只保留 /fs/multipart/*），故这里不再断言该路径。

  const init = await a.request("/api/fs/multipart/init", {
    method: "POST",
    headers: {
      Authorization: `Bearer ${token}`,
      "File-Path": "/protected/x.bin",
      "X-File-Size": "10",
    },
  })
  assert.equal(init.status, 403, await init.text())

  const direct = await post(
    a,
    "/api/fs/get_direct_upload_info",
    { path: "/protected", file_name: "x.bin", file_size: 10 },
    token,
  )
  assert.equal(direct.status, 403, await direct.text())

  const other = await post(
    a,
    "/api/fs/other",
    { path: "/protected", method: "direct_upload", file_name: "x.bin" },
    token,
  )
  assert.equal(other.status, 403, await other.text())

  // 未受 write_users 限制的目录仍可正常初始化（确保闸门没有误伤）
  const allowed = await post(
    a,
    "/api/fs/get_direct_upload_info",
    { path: "/", file_name: "ok.bin", file_size: 10 },
    token,
  )
  assert.notEqual(allowed.status, 403, await allowed.text())
})

test("directory results include only authorized children, with a usable signature", async (t) => {
  const root = makeRoot()
  t.after(() => fs.rmSync(root, { recursive: true, force: true }))
  fs.writeFileSync(path.join(root, "u1", "password.txt"), "PASSWORD")
  fs.writeFileSync(path.join(root, "u1", "restricted.txt"), "RESTRICTED")
  const token = await seed(root, [
    { ...metaBase, path: "/local/u1/password.txt", password: "test-password" },
    { ...metaBase, id: 2, path: "/local/u1/restricted.txt", read_users: [999] },
  ])
  const a = newApp()
  const res = await post(a, "/api/fs/list", { path: "/" }, token)
  assert.equal(res.status, 200)
  const { content } = (await res.json()).data
  assert.ok(!content.some((item: any) => ["password.txt", "restricted.txt"].includes(item.name)))
  const ownFile = content.find((item: any) => item.name === "mine.txt")
  assert.ok(ownFile?.sign)
  const download = await a.request(`/api/d/local/u1/mine.txt?sign=${ownFile.sign}`)
  assert.equal(download.status, 200)
  assert.equal(await download.text(), "MINE")
  const withPassword = await post(a, "/api/fs/list", { path: "/", password: "test-password" }, token)
  const unlocked = (await withPassword.json()).data.content
  assert.ok(unlocked.find((item: any) => item.name === "password.txt")?.sign)
})

test("directory mutations authorize descendants and rename destinations before writing", async (t) => {
  const root = makeRoot()
  t.after(() => fs.rmSync(root, { recursive: true, force: true }))
  fs.mkdirSync(path.join(root, "u1", "destination"))
  const token = await seed(root, [
    { ...metaBase, path: "/local/u1/restricted/x.txt", read_users: [999], write_users: [999] },
    { ...metaBase, id: 2, path: "/local/u1/locked.txt", write_users: [999] },
  ], [], [], MOVE_PERMISSION | COPY_PERMISSION | RENAME_PERMISSION | REMOVE_PERMISSION)
  const a = newApp()
  for (const method of ["move", "copy", "remove"]) {
    const res = await post(a, `/api/fs/${method}`, {
      dir: "/", src_dir: "/", dst_dir: "/destination", names: ["restricted"],
    }, token)
    assert.equal(res.status, 403, method)
  }
  const rename = await post(a, "/api/fs/rename", { path: "/mine.txt", name: "locked.txt" }, token)
  assert.equal(rename.status, 403)
  assert.equal(fs.readFileSync(path.join(root, "u1", "restricted", "x.txt"), "utf8"), "RESTRICTED")
  assert.deepEqual(fs.readdirSync(path.join(root, "u1", "destination")), [])
})

test("direct upload authorizes the final object and its parent on both routes", async (t) => {
  const root = makeRoot()
  t.after(() => fs.rmSync(root, { recursive: true, force: true }))
  const token = await seed(root, [
    { ...metaBase, path: "/local/u1/locked.bin", write_users: [999], write_users_sub: false },
  ])
  const a = newApp()
  for (const [route, body] of [
    ["get_direct_upload_info", { path: "/", file_name: "locked.bin" }],
    ["other", { path: "/locked.bin", method: "direct_upload" }],
    ["other", { path: "/", method: "direct_upload", file_name: "locked.bin" }],
  ] as const) {
    const res = await post(a, `/api/fs/${route}`, body, token)
    assert.equal(res.status, 403)
  }
})

test("search serializes public file metadata only", async (t) => {
  const root = makeRoot()
  t.after(() => fs.rmSync(root, { recursive: true, force: true }))
  const token = await seed(root, [])
  const db = await getDb()
  await saveDb({ ...db, storages: [{ ...db.storages[0], driver: "WebDav", addition: "{}" }] })
  t.mock.method(WebdavDriver.prototype, "init", async () => {})
  t.mock.method(WebdavDriver.prototype, "list", async () => [{
    name: "result.txt",
    size: 10,
    is_dir: false,
    modified: "2026-01-01T00:00:00Z",
    type: 4,
    sign: "",
    raw_url: "https://storage.example/result.txt",
    raw_url_headers: { Authorization: "Basic test-fixture" },
  }])
  const res = await post(newApp(), "/api/fs/search", { parent: "/", keywords: "result" }, token)
  assert.equal(res.status, 200)
  const { content, total } = (await res.json()).data
  assert.equal(total, 1)
  assert.deepEqual(content[0], {
    parent: "/local/u1", name: "result.txt", size: 10, is_dir: false,
    modified: "2026-01-01T00:00:00Z", type: 4,
  })
})

test("SEC-041: /seed 读取受 meta.read_users 约束", async () => {
  const root = makeRoot()
  const a = newApp()
  const token = await seed(root, [
    {
      ...metaBase,
      path: "/local/u1/protected",
      read_users: [999],
    },
  ])
  const res = await post(
    a,
    "/api/fs/seed/generate",
    { paths: ["/protected/x.txt"], formats: ["oss"] },
    token,
  )
  const body: any = await res.json()
  assert.equal(res.status, 400, JSON.stringify(body))
  assert.match(String(body?.message), /permission denied/i)
})

test("SEC-010: 分享浏览/下载受目录 meta 约束", async () => {
  const root = makeRoot()
  const a = newApp()
  const token = await seed(
    root,
    [
      {
        ...metaBase,
        path: "/local/u1/protected",
        read_users: [TENANT_ID],
      },
    ],
    [
      {
        id: "share1",
        creator: "tenant",
        creator_role: 0,
        files: ["/local/u1/protected/x.txt"],
        pwd: "",
        disabled: false,
        expires: null,
        max_accessed: 0,
        accessed: 0,
      },
    ],
  )

  const got = await post(a, "/api/fs/get", { path: "/@s/share1" })
  assert.equal(got.status, 403, await got.text())

  const listed = await post(a, "/api/fs/list", { path: "/@s/share1" })
  assert.equal(listed.status, 403, await listed.text())

  const downloaded = await a.request("/api/sd/share1")
  assert.equal(downloaded.status, 403, await downloaded.text())

  // 创建者本人满足 read_users 时仍可浏览/下载
  const own = await post(a, "/api/fs/get", { path: "/@s/share1" }, token)
  assert.equal(own.status, 200, await own.text())
})

test("SEC-085: read_users-only 的路径在 /fs/list 会签发下载签名", async () => {
  const root = makeRoot()
  const a = newApp()
  const token = await seed(root, [
    {
      ...metaBase,
      path: "/local/u1/restricted",
      read_users: [TENANT_ID],
    },
  ])

  const listed: any = await (
    await post(a, "/api/fs/list", { path: "/restricted" }, token)
  ).json()
  const item = (listed?.data?.content || []).find(
    (x: any) => x.name === "x.txt",
  )
  assert.ok(item, JSON.stringify(listed))
  assert.ok(item.sign, "read_users-only 路径必须签发 sign")

  const res = await a.request(
    `/api/d/local/u1/restricted/x.txt?sign=${encodeURIComponent(item.sign)}`,
  )
  assert.equal(res.status, 200)
  assert.equal(await res.text(), "RESTRICTED")
})

test("F-009: /fs/copy、/fs/move、/fs/recursive_move 的源路径必须满足读 ACL", async () => {
  const root = makeRoot()
  fs.mkdirSync(path.join(root, "u1", "dst-copy"), { recursive: true })
  fs.mkdirSync(path.join(root, "u1", "dst-move"), { recursive: true })
  fs.mkdirSync(path.join(root, "u1", "dst-rec"), { recursive: true })
  const a = newApp()
  const token = await seed(
    root,
    [
      {
        ...metaBase,
        path: "/local/u1/protected",
        password: "meta-pass",
      },
    ],
    [],
    [],
    COPY_PERMISSION | MOVE_PERMISSION,
  )

  // 不知目录密码：三个搬运端点都必须 403（此前只查目标侧写 ACL，源可被搬走后读取）
  const copyDenied = await post(
    a,
    "/api/fs/copy",
    { src_dir: "/protected", dst_dir: "/dst-copy", names: ["x.txt"] },
    token,
  )
  assert.equal(copyDenied.status, 403, await copyDenied.text())

  const moveDenied = await post(
    a,
    "/api/fs/move",
    { src_dir: "/protected", dst_dir: "/dst-move", names: ["x.txt"] },
    token,
  )
  assert.equal(moveDenied.status, 403, await moveDenied.text())

  const recDenied = await post(
    a,
    "/api/fs/recursive_move",
    { src_dir: "/protected", dst_dir: "/dst-rec" },
    token,
  )
  assert.equal(recDenied.status, 403, await recDenied.text())

  // 源文件没有被搬动：拒绝必须发生在任何写入之前
  assert.equal(
    fs.readFileSync(path.join(root, "u1", "protected", "x.txt"), "utf8"),
    "PROTECTED",
  )

  // 带正确目录密码（与 /fs/list、/fs/get 的 password 字段一致）时放行
  const copyOk = await post(
    a,
    "/api/fs/copy",
    {
      src_dir: "/protected",
      dst_dir: "/dst-copy",
      names: ["x.txt"],
      password: "meta-pass",
    },
    token,
  )
  assert.equal(copyOk.status, 200, await copyOk.text())
  assert.equal(
    fs.readFileSync(path.join(root, "u1", "dst-copy", "x.txt"), "utf8"),
    "PROTECTED",
  )

  // 不带 meta 保护的源路径不受影响（回归：闸门不能误伤普通搬运）
  const plainCopy = await post(
    a,
    "/api/fs/copy",
    { src_dir: "/", dst_dir: "/dst-copy", names: ["mine.txt"] },
    token,
  )
  assert.equal(plainCopy.status, 200, await plainCopy.text())
})

test("SEC-01/02: 文件、归档、上传和协议网关拒绝未收敛的路径", async (t) => {
  const root = makeRoot()
  t.after(() => fs.rmSync(root, { recursive: true, force: true }))
  const a = newApp()
  a.route("/s3", s3Router)
  a.route("/dav", webdavRouter)
  const token = await seed(root, [], [], [], WRITE_PERMISSION |
    (1 << PermissionBit.READ_ARCHIVES) | (1 << PermissionBit.WEBDAV_READ) |
    (1 << PermissionBit.OFFLINE_DOWNLOAD))
  const headers = { Authorization: 'Bearer ' + token }
  const segment = "%" + "25".repeat(64) + "41"
  const file = "/" + segment + "/archive.zip"
  await assert.rejects(resolvePath(file), PathDecodingError)
  for (const method of ["get", "dirs", "list", "archive/meta", "archive/list"]) {
    const res = await post(a, "/api/fs/" + method, { path: file }, token)
    assert.equal(res.status, 400, method)
    assert.equal((await res.json()).code, 400)
  }
  for (const method of ["offline_download", "rapid_upload"]) {
    const res = await post(a, "/api/fs/seed/" + method, {
      target_path: "/" + segment,
      seed: { name: "example", files: [{ path: "sample.txt", size: 1 }] },
    }, token)
    assert.equal(res.status, 400, method)
    assert.match((await res.json()).message, /maximum rounds/)
  }
  for (const upload of [file, "/" + segment, "/%2Ffile.txt"]) {
    const res = await a.request("/api/fs/multipart/init", {
      method: "POST",
      headers: { ...headers, "File-Path": encodeURIComponent(upload), "X-File-Size": "1" },
    })
    assert.equal(res.status, 400, upload)
  }
  const encoded = encodeURIComponent(segment)
  assert.equal((await a.request("/s3/bucket/" + encoded, { headers })).status, 403)
  assert.equal((await a.request("/dav/" + encoded, { headers, method: "PROPFIND" })).status, 403)
  const dirs = await post(a, "/api/fs/dirs", { path: "/" }, token)
  assert.equal((await dirs.json()).code, 200)
})

test("SEC-01: 已授权的分享可在访问者个人根目录之外读取", async (t) => {
  const root = makeRoot()
  t.after(() => fs.rmSync(root, { recursive: true, force: true }))
  fs.writeFileSync(path.join(root, "shared.txt"), "shared")
  const token = await seed(root, [], [{ id: "public", creator_id: 3, files: ["/local/shared.txt"] }])
  const db = await getDb()
  db.users.push({ id: 3, username: "publisher", role: 0, base_path: "/local", permission: SHARE_PERMISSION })
  await saveDb(db, {}, { force: true })
  const res = await post(newApp(), "/api/fs/get", { path: "/@s/public" }, token)
  const body = await res.json()
  assert.equal(body.code, 200)
  assert.equal(body.data.name, "shared.txt")
})

test("SEC-02: 分片会话绑定规范目录，改根或收紧 ACL 后不能继续写入", async (t) => {
  const root = makeRoot()
  t.after(() => fs.rmSync(root, { recursive: true, force: true }))
  const token = await seed(root, [])
  const a = newApp()
  const calls: string[] = []
  const proto = LocalDriver.prototype as any
  proto.createUploadSession = async (dir: string) => {
    calls.push(dir)
    return { session: "fixture" }
  }
  proto.uploadPart = async () => { calls.push("chunk") }
  proto.completeUploadSession = async () => { calls.push("complete") }
  t.after(() => {
    delete proto.createUploadSession
    delete proto.uploadPart
    delete proto.completeUploadSession
  })
  const auth = { Authorization: "Bearer " + token }
  const init = async (file: string) => {
    const res = await a.request("/api/fs/multipart/init", {
      method: "POST",
      headers: { ...auth, "File-Path": encodeURIComponent(file), "X-File-Size": "1" },
    })
    assert.equal(res.status, 200)
    return (await res.json()).data
  }
  const first = await init("/./protected//a.txt")
  t.after(() => deleteSession(first.upload_id))
  assert.equal(getSession(first.upload_id)?.path, "/protected/a.txt")
  assert.equal((await init("/protected/a.txt")).resumed, true)
  const chunk = (id = first.upload_id) => a.request("/api/fs/multipart/chunk", {
    method: "PUT", body: "x",
    headers: { ...auth, "X-Upload-Id": id, "X-Chunk-Index": "0" },
  })
  const complete = (id = first.upload_id) => a.request("/api/fs/multipart/complete", {
    method: "POST", headers: { ...auth, "X-Upload-Id": id },
  })
  assert.equal((await chunk()).status, 200)
  const db = await getDb()
  db.metas = [{ ...metaBase, path: "/local/u1/protected/a.txt", write_users: [999] }]
  await saveDb(db, {}, { force: true })
  assert.equal((await chunk()).status, 403)
  assert.equal((await complete()).status, 403)
  db.metas = []
  db.users.find((u: any) => u.id === TENANT_ID).base_path = "/local/u1/restricted"
  await saveDb(db, {}, { force: true })
  assert.equal((await chunk()).status, 404)
  assert.equal((await complete()).status, 404)
  const second = await init("/protected/a.txt")
  t.after(() => deleteSession(second.upload_id))
  assert.notEqual(second.upload_id, first.upload_id)
  assert.equal((await chunk(second.upload_id)).status, 200)
  assert.equal((await complete(second.upload_id)).status, 200)
  assert.equal(getSession(second.upload_id), undefined)
  assert.deepEqual(calls, [
    "/local/u1/protected", "chunk",
    "/local/u1/restricted/protected", "chunk", "complete",
  ])
})
