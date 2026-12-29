// End-to-end check of magpie-freecode-auth against stand-ins for freecode's
// auth and API servers.
//
//   node test.mjs
//
// Self-contained: two servers on ephemeral ports, pointed at through the
// plugin's own options, and a sign-in finished the way a browser approval does.

import assert from "node:assert/strict"
import { createServer } from "node:http"
import { FreeCodePlugin, _internal } from "./index.mjs"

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

const json = (res, status, body) => {
  res.writeHead(status, { "content-type": "application/json" })
  res.end(JSON.stringify(body))
}

const state = {
  polled: 0,
  issued: 0,
  lastAuth: undefined,
  lastDpop: undefined,
  lastIdentity: undefined,
  turns: [],
  lastHeaders: {},
  busyOnce: false,
  quotaOnce: false,
  messageRequests: 0,
  omitIdToken: false,
  deviceDpop: undefined,
  invalidGrantOnce: false,
  serverSkewMs: -10_000,
  requireServerClock: true,
  serverTimeSyncs: 0,
  rejectedDpopClocks: 0,
  deviceProofServerNow: 0,
}
const validAccess = () => `access_${state.issued}`
const validRefresh = () => `refresh_${state.issued}`
const serverNow = () => Date.now() + state.serverSkewMs

function checkDpopClock(req, res) {
  if (!state.requireServerClock || !req.headers.dpop) return false
  const proof = JSON.parse(Buffer.from(String(req.headers.dpop).split(".")[1], "base64url").toString())
  if (Math.abs(proof.iat * 1000 - serverNow()) <= 2_000) return false
  state.rejectedDpopClocks += 1
  res.writeHead(400, {
    "content-type": "application/json",
    "x-freecode-server-time": String(serverNow()),
  })
  res.end(JSON.stringify({
    error: "invalid_dpop_proof",
    dpop_reason: "clock_skew",
    error_description: "iat is outside the accepted window",
  }))
  return true
}

const server = createServer((req, res) => {
  const url = new URL(req.url, "http://127.0.0.1")
  let body = ""
  req.on("data", (chunk) => { body += chunk })
  req.on("end", () => {
    if (url.pathname === "/api/auth/freecode/time") {
      state.serverTimeSyncs += 1
      res.writeHead(200, { "x-freecode-server-time": String(serverNow()) })
      return res.end()
    }

    if (url.pathname === "/api/auth/device/code") {
      if (checkDpopClock(req, res)) return
      state.deviceDpop = req.headers.dpop
      state.deviceProofServerNow = serverNow()
      return json(res, 200, {
        device_code: "dc_test",
        user_code: "TESTCODE",
        verification_uri: "https://freecode.sh/activate",
        verification_uri_complete: "https://freecode.sh/activate?user_code=TESTCODE",
        expires_in: 900,
        interval: 1,
      })
    }

    if (url.pathname === "/oauth2/token" || url.pathname.startsWith("/api/auth/oauth2/token")) {
      if (checkDpopClock(req, res)) return
      const form = new URLSearchParams(body)
      state.lastDpop = req.headers.dpop
      if (form.get("grant_type") === "urn:ietf:params:oauth:grant-type:device_code") {
        state.polled += 1
        if (state.polled === 1) return json(res, 400, { error: "authorization_pending" })
        if (state.invalidGrantOnce) {
          state.invalidGrantOnce = false
          return json(res, 400, { error: "invalid_grant" })
        }
        state.issued += 1
        if (state.omitIdToken) {
          return json(res, 200, {
            access_token: validAccess(),
            refresh_token: validRefresh(),
            expires_in: 3600,
            token_type: "DPoP",
          })
        }
        return json(res, 200, {
          access_token: validAccess(),
          refresh_token: validRefresh(),
          expires_in: 3600,
          token_type: "DPoP",
          id_token: `x.${Buffer.from(JSON.stringify({ email: "test@example.com" })).toString("base64url")}.y`,
        })
      }
      if (form.get("grant_type") === "refresh_token") {
        if (form.get("refresh_token") !== validRefresh()) {
          return json(res, 400, { error: "invalid_grant" })
        }
        state.issued += 1
        return json(res, 200, {
          access_token: validAccess(),
          refresh_token: validRefresh(),
          expires_in: 3600,
          token_type: "DPoP",
        })
      }
      return json(res, 400, { error: "unsupported_grant_type" })
    }

    if (url.pathname === "/api/workspace/funded-models") {
      state.lastAuth = req.headers.authorization
      state.lastDpop = req.headers.dpop
      if (req.headers.authorization !== `DPoP ${validAccess()}`) return json(res, 401, { error: "unauthorized" })
      return json(res, 200, {
        models: [
          { id: "free", label: "DeepSeek 4.1 Flash 12-14" },
          { id: "muse-ember", label: "Muse Ember 1.1" },
        ],
        defaultModel: "free",
      })
    }

    if (url.pathname === "/api/auth/get-session") {
      state.lastAuth = req.headers.authorization
      if (!state.omitIdToken) return json(res, 404, { error: "no route" })
      return json(res, 200, {
        user: { id: "user_from_session", email: "session@example.com" },
      })
    }

    if (url.pathname === "/api/workspace/inference/v1/messages") {
      state.lastAuth = req.headers.authorization
      state.lastDpop = req.headers.dpop
      state.lastIdentity = req.headers["x-freecode-machine-identity"]
      state.lastHeaders = req.headers
      if (req.headers.authorization !== `DPoP ${validAccess()}`) return json(res, 401, { error: "unauthorized" })
      state.messageRequests += 1
      if (state.quotaOnce) {
        state.quotaOnce = false
        return json(res, 429, {
          type: "error",
          error: { type: "quota_exceeded", message: "Today's free quota is exhausted." },
          retry_after_seconds: 0.05,
        })
      }
      if (state.busyOnce) {
        state.busyOnce = false
        return json(res, 429, {
          type: "error",
          error: { type: "rate_limit_error", message: "All runs are busy." },
          retry_after_seconds: 0.05,
        })
      }
      return json(res, 200, {
        id: "msg_test",
        type: "message",
        role: "assistant",
        model: "free",
        content: [{ type: "text", text: "mock ok" }],
        stop_reason: "end_turn",
        usage: { input_tokens: 3, output_tokens: 2 },
      })
    }

    if (url.pathname === "/api/workspace/account-slots/turn") {
      let parsed = {}
      try {
        parsed = JSON.parse(body)
      } catch {
        /* empty */
      }
      state.turns.push(parsed)
      return json(res, 200, { active: parsed.action !== "release" })
    }

    json(res, 404, { error: "no route" })
  })
})

const port = await new Promise((resolve) => {
  server.listen(0, "127.0.0.1", () => resolve(server.address().port))
})
const origin = `http://127.0.0.1:${port}`

const host = { client: { app: { log() {} } } }
const plugin = await FreeCodePlugin(host, { api: origin, auth: origin })

await check("config declares the provider and its seed models", async () => {
  const cfg = { provider: {} }
  await plugin.config(cfg)
  const provider = cfg.provider.freecode
  assert.equal(provider.name, "freecode")
  assert.equal(provider.npm, "@ai-sdk/anthropic")
  assert.equal(provider.api, `${origin}/api/workspace/inference/v1`)
  assert.ok(provider.models.free)
})

let signedIn
await check("sign-in asks for a device code, then finishes by itself", async () => {
  const method = plugin.auth.methods[0]
  assert.equal(method.type, "oauth")
  const started = await method.authorize()
  assert.equal(started.url, "https://freecode.sh/activate?user_code=TESTCODE")
  assert.equal(started.method, "auto")
  assert.match(started.instructions, /TESTCODE/)

  signedIn = await started.callback(undefined, {})
  assert.equal(signedIn.type, "success")
  assert.equal(signedIn.access, validAccess())
  assert.equal(signedIn.refresh, validRefresh())
  assert.equal(signedIn.accountId, "test@example.com")
  assert.ok(signedIn.dpop?.d, "a DPoP key is kept with the sign-in")
  assert.ok(signedIn.expires > Date.now())
  const deviceHeader = JSON.parse(Buffer.from(state.deviceDpop.split(".")[0], "base64url").toString())
  const deviceClaims = JSON.parse(Buffer.from(state.deviceDpop.split(".")[1], "base64url").toString())
  const tokenHeader = JSON.parse(Buffer.from(state.lastDpop.split(".")[0], "base64url").toString())
  assert.equal(deviceHeader.jwk.x, tokenHeader.jwk.x, "the device code and its token use one DPoP key")
  assert.ok(state.serverTimeSyncs > 0, "the device flow calibrated its clock first")
  assert.ok(
    Math.abs(deviceClaims.iat * 1000 - state.deviceProofServerNow) <= 2_000,
    `DPoP used freecode's clock (proof ${deviceClaims.iat * 1000}, server ${state.deviceProofServerNow})`,
  )
  assert.ok(Math.abs(deviceClaims.iat * 1000 - Date.now()) > 5_000, "the system clock was actually ahead")
  assert.equal(state.rejectedDpopClocks, 0, "no proof was sent with the skewed system clock")
})

await check("the funded list and the region-locked models are both listed", async () => {
  const provider = { models: { free: { id: "free", name: "seed" } } }
  const models = await plugin.provider.models(provider, { auth: signedIn })
  // freecode funds muse-ember and gemini-neon everywhere but only serves them
  // in some regions: they stay listed, tagged, and a 403 is the vendor's answer.
  assert.deepEqual(Object.keys(models).sort(), ["free", "gemini-neon", "muse-ember"])
  assert.equal(models.free.name, "DeepSeek 4.1 Flash 12-14")
  assert.equal(models["muse-ember"].free, true)
  assert.equal(models["muse-ember"].tag, "需海外网络")
})

await check("a request carries DPoP, ath and the machine identity", async () => {
  const loaded = await plugin.auth.loader(async () => signedIn)
  const response = await loaded.fetch(`${loaded.baseURL}/messages`, {
    method: "POST",
    headers: { "content-type": "application/json", "x-api-key": "stale", authorization: "Bearer stale" },
    body: JSON.stringify({ model: "free", max_tokens: 8, messages: [] }),
  })
  assert.equal(response.status, 200)
  assert.equal(state.lastAuth, `DPoP ${validAccess()}`)
  assert.ok(state.lastDpop, "a DPoP proof was sent")
  const claims = JSON.parse(Buffer.from(state.lastDpop.split(".")[1], "base64url").toString())
  assert.equal(claims.htm, "POST")
  assert.match(claims.htu, /\/api\/workspace\/inference\/v1\/messages$/)
  assert.ok(claims.ath, "the proof is bound to the access token")
  assert.ok(state.lastIdentity, "the machine identity header was sent")
  assert.equal((await response.json()).content[0].text, "mock ok")
})

await check("the request looks like the desktop client", async () => {
  const h = state.lastHeaders
  assert.match(h["user-agent"], /^FreeCode\/\d+\.\d+\.\d+/)
  assert.equal(h["x-freecode-version"], h["user-agent"].slice("FreeCode/".length))
  assert.ok(h["x-freecode-platform"])
  assert.ok(h["x-freecode-architecture"])
  assert.match(h["x-freecode-device-label"], /^Free Code/)
  assert.ok(h["x-freecode-timezone"])
  assert.equal(h["x-freecode-surface"], "desktop")
  assert.equal(h["x-freecode-desktop-funded-catalog"], "1")
  assert.match(h["x-freecode-installation"], /^h1_[a-f0-9]{64}$/)
  assert.match(h["x-freecode-conversation"], /^[\da-f]{8}-/)
  assert.equal(h["x-freecode-resume-id"], undefined, "no resume headers on a fresh turn")
  assert.ok(Number(h["x-freecode-conversation-created-at"]) > 0)
  assert.match(h["x-freecode-account-turn"], /^[\da-f]{8}-[\da-f]{4}-4[\da-f]{3}-[89ab][\da-f]{3}-[\da-f]{12}$/)
})

await check("the account turn is released when the reply ends", async () => {
  await new Promise((resolve) => setTimeout(resolve, 30))
  const released = state.turns.filter((t) => t.action === "release")
  assert.ok(released.length > 0, "a release was sent")
  assert.match(released.at(-1).turn, /^[\da-f]{8}-[\da-f]{4}-4[\da-f]{3}-/)
})

await check("a 429 is retried after its retry_after_seconds", async () => {
  state.busyOnce = true
  const loaded = await plugin.auth.loader(async () => signedIn)
  const started = Date.now()
  const response = await loaded.fetch(`${loaded.baseURL}/messages`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ model: "free", max_tokens: 8, messages: [] }),
  })
  assert.equal(response.status, 200, "the retry went through")
  assert.ok(Date.now() - started >= 40, "it waited the hint it was given")
})

await check("an exhausted-quota 429 is returned instead of retried", async () => {
  state.quotaOnce = true
  const loaded = await plugin.auth.loader(async () => signedIn)
  const before = state.messageRequests
  const response = await loaded.fetch(`${loaded.baseURL}/messages`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ model: "free", max_tokens: 8, messages: [] }),
  })
  assert.equal(response.status, 429, "the quota error reaches the gateway")
  assert.equal(state.messageRequests - before, 1, "no hidden retry on the same account")
  const body = await response.json()
  assert.match(body.error.message, /quota/)
})

await check("the conversation stays one per magpie session", async () => {
  const headers = {}
  await plugin["chat.headers"]({ model: { providerID: "freecode" }, sessionID: "ses_a" }, { headers })
  const first = headers["x-freecode-conversation"]
  const other = {}
  await plugin["chat.headers"]({ model: { providerID: "freecode" }, sessionID: "ses_a" }, { headers: other })
  const again = {}
  await plugin["chat.headers"]({ model: { providerID: "freecode" }, sessionID: "ses_b" }, { headers: again })
  assert.equal(other["x-freecode-conversation"], first, "same session, same conversation")
  assert.notEqual(again["x-freecode-conversation"], first, "another session, another conversation")
})

await check("a revoked access token is renewed and the request retried", async () => {
  const stale = { ...signedIn, access: "access_stale", expires: 0 }
  const loaded = await plugin.auth.loader(async () => stale)
  const response = await loaded.fetch(`${loaded.baseURL}/messages`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ model: "free", max_tokens: 8, messages: [] }),
  })
  assert.equal(response.status, 200, "refreshed, then answered")
})

await check("refresh rotates the token pair", async () => {
  // The retry above already rotated the pair, so sign in again for this one.
  const fresh = await (async () => {
    const started = await plugin.auth.methods[0].authorize()
    return started.callback(undefined, {})
  })()
  const renewed = await plugin.auth.refresh(fresh)
  assert.equal(renewed.access, validAccess())
  assert.equal(renewed.refresh, validRefresh())
  assert.ok(renewed.expires > Date.now())
})

await check("a revoked sign-in is reported as expired", async () => {
  await assert.rejects(
    () => plugin.auth.refresh({ ...signedIn, refresh: "refresh_gone" }),
    (error) => error?.signIn === "expired",
  )
})

await check("the machine identity is stable and well-formed", async () => {
  const first = await _internal.machineIdentity()
  const second = await _internal.machineIdentity()
  assert.equal(first, second)
  const decoded = JSON.parse(Buffer.from(first, "base64url").toString())
  assert.equal(decoded.v, 1)
  assert.match(decoded.f, /^[A-Za-z0-9_-]{43}$/)
  assert.ok(["strong", "medium", "weak"].includes(decoded.q))
})

await check("sign-in identifies the account when the token response has no id_token", async () => {
  state.omitIdToken = true
  state.polled = 0
  const started = await plugin.auth.methods[0].authorize()
  const result = await started.callback(undefined, {})
  state.omitIdToken = false
  assert.equal(result.type, "success")
  assert.equal(result.accountId, "user_from_session")
  assert.equal(result.email, "session@example.com")
  assert.equal(state.lastAuth, `DPoP ${result.access}`)
})

await check("a rejected browser approval explains the real cause", async () => {
  state.invalidGrantOnce = true
  state.polled = 0
  const started = await plugin.auth.methods[0].authorize()
  const result = await started.callback(undefined, {})
  assert.equal(result.type, "failed")
  assert.match(result.error, /网页端没有批准/)
  assert.match(result.error, /freecode\.sh\/app/)
  assert.doesNotMatch(result.error, /account\/settings#privacy-heading/)
  assert.match(result.error, /不是本地时钟或隐私选项的问题/)
})

console.log(failures === 0 ? "\nall checks passed" : `\n${failures} check(s) failed`)
await new Promise((resolve) => server.close(resolve))
process.exitCode = failures === 0 ? 0 : 1
