// Three freecode accounts at once: separate usage, separate slots, one account's
// 401, renewal or timeout never touches the others, and a renewal is spent
// only once.
//
//   node test-multi.mjs

import assert from "node:assert/strict"
import { AsyncLocalStorage } from "node:async_hooks"
import { createServer } from "node:http"
import { FreeCodePlugin } from "./index.mjs"

let failures = 0
async function check(name, fn) {
  try {
    await fn()
    console.log(`ok   ${name}`)
  } catch (error) {
    failures += 1
    console.log(`FAIL ${name}: ${error?.message ?? error}`)
  }
}

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms))
const json = (res, status, body) => {
  res.writeHead(status, { "content-type": "application/json" })
  res.end(JSON.stringify(body))
}

const state = {
  seq: 0,
  login: 0,
  accounts: {},
  refreshCalls: { a: 0, b: 0, c: 0 },
  revoked: new Set(),
  barrier: [],
  slowUsage: "",
  delayUsage: 0,
  requireNonce: false,
  nonces: new Map(),
  nonceChallenges: 0,
}

function dpopNonceFor(req) {
  const proof = String(req.headers.dpop ?? "")
  const claims = JSON.parse(Buffer.from(proof.split(".")[1], "base64url").toString("utf8"))
  return claims.nonce ?? ""
}

function checkNonce(req, res) {
  if (!state.requireNonce) return false
  const expected = state.nonces.get(req.headers["x-freecode-key"] ?? "") ?? state.nonces.get("") ?? ""
  if (dpopNonceFor(req) === expected && expected !== "") return false
  state.nonceChallenges += 1
  const nonce = `nonce_${state.nonceChallenges}`
  state.nonces.set("", nonce)
  res.writeHead(400, { "content-type": "application/json", "DPoP-Nonce": nonce, "www-authenticate": 'DPoP error="use_dpop_nonce"' })
  res.end(JSON.stringify({ error: "invalid_dpop_proof" }))
  return true
}

function issue(account) {
  state.seq += 1
  const access = `access_${state.seq}_${account}`
  const refresh = `refresh_${state.seq}_${account}`
  state.accounts[account] = { access, refresh }
  state.revoked.delete(account)
  return { access, refresh }
}

function accountOfHeader(header) {
  const value = String(header ?? "")
  if (!value.startsWith("DPoP ")) return undefined
  const token = value.slice("DPoP ".length)
  for (const [account, tokens] of Object.entries(state.accounts)) {
    if (tokens.access === token && !state.revoked.has(account)) return account
  }
  return undefined
}

function message(account) {
  return {
    id: `msg_${account}`,
    type: "message",
    role: "assistant",
    model: "free",
    content: [{ type: "text", text: `ok ${account}` }],
    stop_reason: "end_turn",
    usage: { input_tokens: 1, output_tokens: 1 },
  }
}

const server = createServer(async (req, res) => {
  const url = new URL(req.url, "http://127.0.0.1")
  let body = ""
  for await (const chunk of req) body += chunk

  if (url.pathname === "/api/auth/device/code") {
    state.login += 1
    return json(res, 200, {
      device_code: `dc_${state.login}`,
      user_code: `CODE${state.login}`,
      verification_uri: "https://freecode.sh/activate",
      verification_uri_complete: `https://freecode.sh/activate?user_code=CODE${state.login}`,
      expires_in: 900,
      interval: 0.2,
    })
  }

  if (url.pathname === "/oauth2/token" || url.pathname.startsWith("/api/auth/oauth2/token")) {
    if (checkNonce(req, res)) return
    const form = new URLSearchParams(body)
    if (form.get("grant_type") === "urn:ietf:params:oauth:grant-type:device_code") {
      const seq = Number(String(form.get("device_code")).split("_")[1])
      const account = seq === 1 ? "a" : seq === 2 ? "b" : "c"
      const tokens = issue(account)
      return json(res, 200, {
        access_token: tokens.access,
        refresh_token: tokens.refresh,
        expires_in: 3600,
        token_type: "DPoP",
        id_token: `x.${Buffer.from(JSON.stringify({ email: `${account}@example.com` })).toString("base64url")}.y`,
      })
    }
    if (form.get("grant_type") === "refresh_token") {
      const refresh = String(form.get("refresh_token"))
      const account = ["a", "b", "c"].find((name) => refresh.endsWith(`_${name}`)) ?? ""
      await sleep(40)
      if (!account || state.accounts[account]?.refresh !== refresh) {
        return json(res, 400, { error: "invalid_grant" })
      }
      state.refreshCalls[account] += 1
      const tokens = issue(account)
      return json(res, 200, {
        access_token: tokens.access,
        refresh_token: tokens.refresh,
        expires_in: 3600,
        token_type: "DPoP",
      })
    }
    return json(res, 400, { error: "unsupported_grant_type" })
  }

  if (url.pathname === "/api/workspace/usage") {
    if (checkNonce(req, res)) return
    const account = accountOfHeader(req.headers.authorization)
    if (!account) return json(res, 401, { error: "unauthorized" })
    if (state.slowUsage === account) {
      await sleep(state.delayUsage)
      if (res.writableEnded) return
    }
    return json(res, 200, {
      usage: {
        today: {
          usedRatio: account === "a" ? 0.1 : account === "b" ? 0.5 : 0.8,
          resetsAt: new Date(Date.now() + 3600_000).toISOString(),
        },
      },
    })
  }

  if (url.pathname === "/api/workspace/funded-models") {
    if (checkNonce(req, res)) return
    const account = accountOfHeader(req.headers.authorization)
    if (!account) return json(res, 401, { error: "unauthorized" })
    return json(res, 200, { models: [{ id: "free", label: `Model ${account.toUpperCase()}` }] })
  }

  if (url.pathname === "/api/workspace/inference/v1/messages") {
    if (checkNonce(req, res)) return
    const account = accountOfHeader(req.headers.authorization)
    if (!account) return json(res, 401, { error: "unauthorized" })
    let parsed = {}
    try {
      parsed = JSON.parse(body)
    } catch {
      /* empty */
    }
    if (parsed.model === "barrier") {
      state.barrier.push({ res, account })
      if (state.barrier.length === 3) {
        const both = state.barrier.splice(0)
        for (const waiter of both) json(waiter.res, 200, message(waiter.account))
      } else {
        setTimeout(() => {
          const index = state.barrier.findIndex((waiter) => waiter.res === res)
          if (index >= 0) {
            state.barrier.splice(index, 1)
            json(res, 504, { error: "the other account was held behind this one" })
          }
        }, 1200)
      }
      return
    }
    return json(res, 200, message(account))
  }

  if (url.pathname === "/api/workspace/account-slots/turn") {
    let parsed = {}
    try {
      parsed = JSON.parse(body)
    } catch {
      /* empty */
    }
    return json(res, 200, { active: parsed.action !== "release" })
  }

  json(res, 404, { error: "no route" })
})

const port = await new Promise((resolve) => {
  server.listen(0, "127.0.0.1", () => resolve(server.address().port))
})
const origin = `http://127.0.0.1:${port}`

// What magpie gives a plugin: a renewal lock per account and an auth.set that
// writes to the account whose hook is running (magpie does this with a scope,
// mirrored here with AsyncLocalStorage).
const scope = new AsyncLocalStorage()
const store = new Map()
const locks = new Map()
const failSaveFor = new Set()

const client = {
  app: { log() {} },
  auth: {
    async set(opts) {
      const id = scope.getStore()?.accountId
      if (!id) throw new Error("auth.set ran outside an account scope")
      if (opts.body?.accountId !== id) {
        throw new Error(`auth.set wrote ${opts.body?.accountId} into ${id}`)
      }
      if (failSaveFor.has(id)) throw new Error("plugin-auth.json is busy")
      store.set(id, opts.body)
      return { data: true }
    },
    async lock(_opts, fn) {
      const id = scope.getStore()?.accountId
      if (!id) return fn(undefined)
      const previous = locks.get(id) ?? Promise.resolve()
      let release
      const gate = new Promise((resolve) => {
        release = resolve
      })
      locks.set(id, previous.then(() => gate))
      await previous
      try {
        return await fn(store.get(id))
      } finally {
        release()
      }
    },
  },
}

const plugin = await FreeCodePlugin({ client }, { api: origin, auth: origin })

async function signIn() {
  const started = await plugin.auth.methods[0].authorize()
  const result = await started.callback(undefined, {})
  assert.equal(result.type, "success")
  return result
}

const a = await signIn()
const b = await signIn()
const c = await signIn()
store.set(a.accountId, a)
store.set(b.accountId, b)
store.set(c.accountId, c)

const as = (accountId, fn) => scope.run({ accountId }, fn)
const loaderFor = (accountId) =>
  plugin.auth.loader(async () => store.get(accountId))

await check("three accounts sign in separately", async () => {
  assert.equal(a.accountId, "a@example.com")
  assert.equal(b.accountId, "b@example.com")
  assert.equal(c.accountId, "c@example.com")
  assert.notEqual(a.access, b.access)
  assert.notEqual(a.refresh, b.refresh)
  assert.notEqual(a.dpop.x, b.dpop.x)
  assert.notEqual(a.dpop.x, c.dpop.x)
})

await check("each account shows its own usage", async () => {
  const [usageA, usageB, usageC] = await Promise.all([
    as("a@example.com", () => plugin.auth.usage(async () => store.get("a@example.com"))),
    as("b@example.com", () => plugin.auth.usage(async () => store.get("b@example.com"))),
    as("c@example.com", () => plugin.auth.usage(async () => store.get("c@example.com"))),
  ])
  assert.equal(usageA.windows[0].used, 10)
  assert.equal(usageB.windows[0].used, 50)
  assert.equal(usageC.windows[0].used, 80)
  assert.equal(usageA.user, "a@example.com")
  assert.equal(usageB.user, "b@example.com")
  assert.equal(usageC.user, "c@example.com")
})

await check("each account gets its own funded models", async () => {
  const [modelsA, modelsB, modelsC] = await Promise.all([
    as("a@example.com", () => plugin.provider.models({ models: {} }, { auth: store.get("a@example.com") })),
    as("b@example.com", () => plugin.provider.models({ models: {} }, { auth: store.get("b@example.com") })),
    as("c@example.com", () => plugin.provider.models({ models: {} }, { auth: store.get("c@example.com") })),
  ])
  assert.equal(modelsA.free.name, "Model A")
  assert.equal(modelsB.free.name, "Model B")
  assert.equal(modelsC.free.name, "Model C")
})

await check("all three accounts run inference at the same time", async () => {
  const [loaderA, loaderB, loaderC] = await Promise.all([
    loaderFor("a@example.com"),
    loaderFor("b@example.com"),
    loaderFor("c@example.com"),
  ])
  const started = Date.now()
  const [responseA, responseB, responseC] = await Promise.all([
    as("a@example.com", () =>
      loaderA.fetch(`${loaderA.baseURL}/messages`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ model: "barrier", max_tokens: 8, messages: [] }),
      }),
    ),
    as("b@example.com", () =>
      loaderB.fetch(`${loaderB.baseURL}/messages`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ model: "barrier", max_tokens: 8, messages: [] }),
      }),
    ),
    as("c@example.com", () =>
      loaderC.fetch(`${loaderC.baseURL}/messages`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ model: "barrier", max_tokens: 8, messages: [] }),
      }),
    ),
  ])
  assert.equal(responseA.status, 200, "account A was not held behind B or C")
  assert.equal(responseB.status, 200, "account B was not held behind A or C")
  assert.equal(responseC.status, 200, "account C was not held behind A or B")
  assert.equal((await responseA.json()).content[0].text, "ok a")
  assert.equal((await responseB.json()).content[0].text, "ok b")
  assert.equal((await responseC.json()).content[0].text, "ok c")
  assert.ok(Date.now() - started < 1000, "the two requests overlapped")
})

await check("a 401 renews only the refused account", async () => {
  state.revoked.add("a")
  const beforeA = state.refreshCalls.a
  const beforeB = state.refreshCalls.b
  const beforeC = state.refreshCalls.c
  const beforeStoredB = store.get("b@example.com")
  const usageA = await as("a@example.com", () =>
    plugin.auth.usage(async () => store.get("a@example.com")),
  )
  assert.equal(usageA.windows[0].used, 10, "A renewed and answered")
  assert.equal(state.refreshCalls.a, beforeA + 1)
  assert.equal(state.refreshCalls.b, beforeB, "B was not renewed")
  assert.equal(state.refreshCalls.c, beforeC, "C was not renewed")
  assert.equal(store.get("b@example.com"), beforeStoredB, "B's sign-in was not touched")
  assert.equal(store.get("a@example.com").refresh, state.accounts.a.refresh)
})

await check("two calls for one due account spend its refresh token once", async () => {
  const due = { ...store.get("a@example.com"), expires: Date.now() + 1000 }
  store.set("a@example.com", due)
  const before = state.refreshCalls.a
  const [first, second] = await Promise.all([
    as("a@example.com", () => plugin.auth.usage(async () => store.get("a@example.com"))),
    as("a@example.com", () => plugin.auth.usage(async () => store.get("a@example.com"))),
  ])
  assert.equal(first.windows[0].used, 10)
  assert.equal(second.windows[0].used, 10)
  assert.equal(state.refreshCalls.a, before + 1)
})

await check("a rotated token survives a failed save and is saved later", async () => {
  const current = store.get("a@example.com")
  store.set("a@example.com", { ...current, expires: Date.now() + 1000 })
  failSaveFor.add("a@example.com")
  const before = state.refreshCalls.a
  const first = await as("a@example.com", () =>
    plugin.auth.usage(async () => store.get("a@example.com")),
  )
  assert.equal(first.windows[0].used, 10)
  assert.equal(state.refreshCalls.a, before + 1)
  const spent = store.get("a@example.com").refresh

  // The store still holds the token freecode just spent. The next call takes
  // what the renewal gave instead of spending it again.
  const second = await as("a@example.com", () =>
    plugin.auth.usage(async () => store.get("a@example.com")),
  )
  assert.equal(second.windows[0].used, 10)
  assert.equal(state.refreshCalls.a, before + 1, "the spent refresh token was not sent again")
  assert.equal(store.get("a@example.com").refresh, spent)

  failSaveFor.delete("a@example.com")
  const third = await as("a@example.com", () =>
    plugin.auth.usage(async () => store.get("a@example.com")),
  )
  assert.equal(third.windows[0].used, 10)
  assert.equal(store.get("a@example.com").refresh, state.accounts.a.refresh, "the kept renewal was saved")
})

await check("a hung account gives up inside the usage budget without delaying others", async () => {
  state.slowUsage = "a"
  state.delayUsage = 20_000
  const started = Date.now()
  const [usageA, usageB, usageC] = await Promise.all([
    as("a@example.com", () => plugin.auth.usage(async () => store.get("a@example.com"))),
    as("b@example.com", () => plugin.auth.usage(async () => store.get("b@example.com"))),
    as("c@example.com", () => plugin.auth.usage(async () => store.get("c@example.com"))),
  ])
  const elapsed = Date.now() - started
  state.slowUsage = ""
  state.delayUsage = 0
  assert.ok(elapsed < 15_000, `usage answered within the budget (${elapsed}ms)`)
  assert.equal(usageA.windows.length, 0)
  assert.match(usageA.error ?? "", /超时/)
  assert.equal(usageB.windows[0].used, 50)
  assert.equal(usageC.windows[0].used, 80)
})

await check("a magpie cancellation aborts usage promptly", async () => {
  state.slowUsage = "a"
  state.delayUsage = 10_000
  const controller = new AbortController()
  const pending = as("a@example.com", () =>
    plugin.auth.usage(async () => store.get("a@example.com"), undefined, { signal: controller.signal }),
  )
  await sleep(30)
  controller.abort()
  const started = Date.now()
  const usage = await pending
  state.slowUsage = ""
  state.delayUsage = 0
  assert.ok(Date.now() - started < 1000, "abort ended the usage call")
  assert.equal(usage.windows.length, 0)
})

await check("a DPoP-Nonce challenge is answered on login, refresh, models, usage and inference", async () => {
  state.requireNonce = true
  const beforeChallenges = state.nonceChallenges
  const signed = await signIn()
  store.set(signed.accountId, signed)

  const models = await as(signed.accountId, () =>
    plugin.provider.models({ models: {} }, { auth: store.get(signed.accountId) }),
  )
  assert.ok(models.free, "models were fetched after answering the nonce")

  const usage = await as(signed.accountId, () =>
    plugin.auth.usage(async () => store.get(signed.accountId)),
  )
  assert.equal(usage.windows.length, 1, "usage was fetched after answering the nonce")

  store.set(signed.accountId, { ...store.get(signed.accountId), expires: Date.now() + 1000 })
  const refreshed = await as(signed.accountId, () =>
    plugin.auth.usage(async () => store.get(signed.accountId)),
  )
  assert.equal(refreshed.windows.length, 1, "refresh answered the nonce")

  const loader = await loaderFor(signed.accountId)
  const response = await as(signed.accountId, () =>
    loader.fetch(`${loader.baseURL}/messages`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ model: "free", max_tokens: 8, messages: [] }),
    }),
  )
  assert.equal(response.status, 200, "inference answered the nonce")
  await response.json()
  assert.ok(state.nonceChallenges > beforeChallenges, "the server did challenge at least once")
  state.requireNonce = false
})

console.log(failures === 0 ? "\nall multi-account checks passed" : `\n${failures} check(s) failed`)
await new Promise((resolve) => server.close(resolve))
process.exitCode = failures === 0 ? 0 : 1
