import assert from "node:assert/strict"
import { test } from "node:test"
import { Hono } from "hono"
import { getUserFromContext } from "./middlewares"
import { authRouter, hashPasswordSHA256 } from "./auth"
import { fsRouter } from "./fs"
import { publicRouter } from "./public"
import { rawRouter } from "./raw"
import { saveDb } from "../internal/model/db"

test("Security: getUserFromContext returns null when guest is deleted or disabled and no token is provided", async () => {
  // Setup DB with only admin (guest deleted)
  const env: any = {}
  const adminHash = await hashPasswordSHA256("admin123")
  const dbOnlyAdmin = {
    settings: [],
    users: [
      {
        id: 1,
        username: "admin",
        password: adminHash,
        role: 2,
        permission: 0,
        base_path: "/",
        disabled: false,
      },
    ],
    storages: [],
    shares: [],
  }
  await saveDb(dbOnlyAdmin, env)

  const dummyContextNoToken: any = {
    req: {
      header: (name: string) => undefined,
      query: (name: string) => undefined,
    },
    env,
  }

  const user = await getUserFromContext(dummyContextNoToken)
  assert.equal(user, null, "User should be null when guest account is deleted")

  // Setup DB with guest disabled
  const dbGuestDisabled = {
    settings: [],
    users: [
      {
        id: 1,
        username: "admin",
        password: adminHash,
        role: 2,
        permission: 0,
        base_path: "/",
        disabled: false,
      },
      {
        id: 2,
        username: "guest",
        password: "",
        role: 1,
        permission: 0,
        base_path: "/",
        disabled: true,
      },
    ],
    storages: [],
    shares: [],
  }
  await saveDb(dbGuestDisabled, env)

  const userDisabled = await getUserFromContext(dummyContextNoToken)
  assert.equal(
    userDisabled,
    null,
    "User should be null when guest account is disabled",
  )
})

test("Security: /api/me returns 401 when unauthenticated and guest is deleted or disabled", async () => {
  const env: any = {}
  const adminHash = await hashPasswordSHA256("admin123")
  await saveDb(
    {
      settings: [],
      users: [
        {
          id: 1,
          username: "admin",
          password: adminHash,
          role: 2,
          permission: 0,
          base_path: "/",
          disabled: false,
        },
      ],
      storages: [],
      shares: [],
    },
    env,
  )

  const app = new Hono()
  app.route("/api/me", authRouter)

  const res = await app.request("/api/me/me", {
    method: "GET",
  })
  assert.equal(res.status, 401, "Expected HTTP 401 for anonymous /api/me")
  const json: any = await res.json()
  assert.equal(json.code, 401)
})

test("Security: /api/public/settings does not expose allow_guest (parity with Go)", async () => {
  const env: any = {}
  await saveDb(
    {
      settings: [],
      users: [
        {
          id: 1,
          username: "admin",
          password: "xxx",
          role: 2,
          permission: 0,
          base_path: "/",
          disabled: false,
        },
      ],
      storages: [],
      shares: [],
    },
    env,
  )

  const app = new Hono()
  app.route("/api/public", publicRouter)

  const res = await app.request("/api/public/settings", { method: "GET" })
  assert.equal(res.status, 200)
  const json: any = await res.json()
  assert.equal(
    json.data.allow_guest,
    undefined,
    "Go 版公开设置里没有 allow_guest，这里也不应输出",
  )
})

test("Security: /api/fs/list returns 401 when unauthenticated and guest is deleted or disabled", async () => {
  const env: any = {}
  await saveDb(
    {
      settings: [],
      users: [
        {
          id: 1,
          username: "admin",
          password: "xxx",
          role: 2,
          permission: 0,
          base_path: "/",
          disabled: false,
        },
      ],
      storages: [],
      shares: [],
    },
    env,
  )

  const app = new Hono()
  app.route("/api/fs", fsRouter)

  const res = await app.request("/api/fs/list", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ path: "/" }),
  })
  assert.equal(res.status, 401, "Expected HTTP 401 for anonymous /api/fs/list")
  const json: any = await res.json()
  assert.equal(json.code, 401)
})

test("download aliases require a signature when the guest account is unavailable", async () => {
  const env: any = {}
  await saveDb(
    {
      settings: [],
      users: [
        {
          id: 1,
          username: "admin",
          password: "xxx",
          role: 2,
          permission: 0,
          base_path: "/",
          disabled: false,
        },
      ],
      storages: [],
      shares: [],
    },
    env,
  )

  const app = new Hono()
  for (const prefix of ["/d", "/p", "/api/d", "/api/p", "/api/raw"]) {
    app.route(prefix, rawRouter)
  }
  for (const prefix of ["/d", "/p", "/api/d", "/api/p", "/api/raw"]) {
    const res = await app.request(`${prefix}/some/file.txt`, {}, env)
    assert.equal(res.status, 401, prefix)
    assert.equal(res.headers.get("Cache-Control"), "private, no-store")
  }
})

test("/raw/* returns 401 without sign when sign_all is enabled (parity with Go needSign)", async () => {
  const env: any = {}
  await saveDb(
    {
      settings: [{ key: "sign_all", value: "true" }],
      users: [
        {
          id: 1,
          username: "admin",
          password: "xxx",
          role: 2,
          permission: 0,
          base_path: "/",
          disabled: false,
        },
      ],
      storages: [],
      shares: [],
    },
    env,
  )

  const app = new Hono()
  app.route("/raw", rawRouter)

  const res = await app.request("/raw/some/file.txt", { method: "GET" })
  assert.equal(res.status, 401, "sign_all enabled must require a valid sign")
})

