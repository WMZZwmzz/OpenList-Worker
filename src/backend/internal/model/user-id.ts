import { readPersistedSecretStrict, writePersistedSecret } from "./store/json"

const retiredUserKey = (id: number) => `openlist_retired_user_${id}`

export async function allocateUserId(db: any, env: any): Promise<number> {
  let maxId = 2
  for (const user of db.users || []) maxId = Math.max(maxId, Number(user.id) || 0)
  for (const meta of db.metas || []) {
    for (const acl of [meta.read_users, meta.write_users]) {
      if (!Array.isArray(acl)) continue
      for (const id of acl) maxId = Math.max(maxId, Number(id) || 0)
    }
  }
  let id = maxId + 1
  while (Number.isSafeInteger(id) && id <= 2_147_483_647) {
    if (!(await readPersistedSecretStrict(env, retiredUserKey(id)))) return id
    id++
  }
  throw new Error("User ID space exhausted")
}

export function retireUserId(env: any, id: number): Promise<boolean> {
  return writePersistedSecret(env, retiredUserKey(id), "1")
}
