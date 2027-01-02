// freecode (freecode.sh) for magpie and OpenCode.
//
// The desktop app is not needed: this plugin signs in with freecode's own
// device-code flow (you approve once in the browser) and then talks to
// https://api.freecode.sh directly, the way the desktop app talks to it —
// DPoP-bound tokens and the machine identity header it sends.
//
// Hooks used:
//   config           the provider and the models every account gets
//   auth.methods     device-code sign-in, and importing an existing session
//   auth.loader      per-request base URL and fetch (token refresh + DPoP)
//   auth.refresh     magpie renews before the access token runs out
//   provider.models  the account's funded models

import { createDecipheriv, createHash, randomBytes, randomUUID } from "node:crypto"
import { readFileSync } from "node:fs"
import { execFileSync } from "node:child_process"
import { arch, cpus, hostname, networkInterfaces, platform, release, totalmem } from "node:os"
import { join } from "node:path"

const PROVIDER = "freecode"
const API = "https://api.freecode.sh"
const AUTH = "https://auth.freecode.sh"
const CLIENT_ID = "freecode-cli"
const DEVICE_SCOPE = "openid profile email offline_access freecode:inference"
const TOKEN_PATH = "/api/auth/oauth2/token"
const DEVICE_CODE_PATH = "/api/auth/device/code"
const SERVER_TIME_PATH = "/api/auth/freecode/time"
const SERVER_TIME_HEADER = "x-freecode-server-time"
const FUNDED_MODELS_PATH = "/api/workspace/funded-models"
const INFERENCE_BASE = "/api/workspace/inference/v1"
const TURN_PATH = "/api/workspace/account-slots/turn"
const CLIENT_VERSION = "0.1.0-rc.2044"
const TURN_RENEW_MS = 45_000
const MAX_ATTEMPTS = 5
const MAX_BACKOFF_MS = 20_000
// freecode serves three runs per account at once and answers `429 All runs are
// busy` past that. Keep the queue per account: one busy account must not hold
// every other signed-in account behind it.
const RUN_SLOTS = 2
const USAGE_TIMEOUT_MS = 12_000
const REFRESH_TIMEOUT_MS = 8_000
const CLOCK_SKEW_OFFSETS_MS = [-30_000, -60_000, -90_000, -120_000, 30_000, 60_000, 90_000]
const SERVER_TIME_TIMEOUT_MS = 3_000
const SERVER_TIME_TTL_MS = 60_000
const DPOP_CLOCK_TOLERANCE_MS = 2_000
let clockSkewMs = 0
let dpopClock
let serverTimeCheckedAt = 0
let serverTimeSync

function proofIat(offset = clockSkewMs) {
  return Math.floor((dpopClock ? dpopNow() : Date.now() + offset) / 1000)
}

function dpopNow() {
  return dpopClock
    ? dpopClock.timestamp + performance.now() - dpopClock.monotonic
    : Date.now() + clockSkewMs
}

function setDpopClock(timestamp) {
  if (!Number.isFinite(timestamp)) return false
  dpopClock = { timestamp, monotonic: performance.now() }
  return true
}

// The desktop trusts the millisecond timestamp on this header. The Date
// header is only a rounded fallback; a ten-second clock difference is already
// enough for freecode to reject a DPoP proof.
function rememberDpopServerTime(response) {
  const timestamp = response?.headers?.get?.(SERVER_TIME_HEADER)
  if (response?.redirected || !/^\d{13}$/.test(timestamp ?? "")) return false
  return setDpopClock(Number(timestamp))
}

function calibrateDpopClock(response) {
  if (response?.redirected || rememberDpopServerTime(response)) return true
  const serverTime = Date.parse(response?.headers?.get?.("date") ?? "")
  if (!Number.isFinite(serverTime) || Math.abs(serverTime - dpopNow()) <= DPOP_CLOCK_TOLERANCE_MS) {
    return false
  }
  return setDpopClock(serverTime)
}

async function syncDpopServerTime(auth, { signal, force = false } = {}) {
  const now = Date.now()
  if (!force && serverTimeCheckedAt > 0 && now - serverTimeCheckedAt < SERVER_TIME_TTL_MS) {
    return dpopClock !== undefined
  }
  if (serverTimeSync) return serverTimeSync
  serverTimeSync = (async () => {
    serverTimeCheckedAt = now
    const timeout = AbortSignal.timeout(SERVER_TIME_TIMEOUT_MS)
    try {
      const response = await fetch(`${auth}${SERVER_TIME_PATH}`, {
        method: "HEAD",
        headers: { accept: "application/json" },
        signal: combineSignals(signal, timeout),
        redirect: "error",
        cache: "no-store",
      })
      if (response.ok) calibrateDpopClock(response)
    } catch {
      /* The clock fallbacks below still cover a server that hides this route. */
    } finally {
      serverTimeSync = undefined
    }
    signal?.throwIfAborted()
    return dpopClock !== undefined
  })()
  return serverTimeSync
}

function nextClockSkew(current) {
  const candidates = CLOCK_SKEW_OFFSETS_MS.filter((offset) => offset !== current)
  const candidate = candidates.find((offset) => Math.sign(offset) === Math.sign(current) || current === 0)
    ?? candidates[0]
  return candidate ?? 0
}

function clockSkewError(body) {
  return body?.dpop_reason === "clock_skew" || /iat is outside the accepted window/i.test(body?.error_description ?? "")
}

// What the provider shows before an account's own list arrives.
// `region` marks the models freecode funds but only serves in some regions:
// they stay listed here, with the reason on the model, because a 403 is the
// vendor's answer, not a missing model.
const SEED_MODELS = {
  free: { name: "DeepSeek 4.1 Flash", context: 200000, output: 32768 },
  "muse-ember": { name: "Muse Ember 1.1", context: 200000, output: 32768, tag: "需海外网络" },
  "gemini-neon": { name: "Gemini Helium", context: 200000, output: 32768, tag: "需海外网络" },
}

export const FreeCodePlugin = async (input = {}, options = {}) => {
  const { client } = input
  const api = originOf(option(options, "api")) ?? API
  const auth = originOf(option(options, "auth")) ?? AUTH
  // freecode groups a run by the conversation it belongs to; magpie gives each
  // chat a session id, so one conversation per session.
  const conversations = new Map()
  // freecode sends DPoP-Nonce on token and API answers; RFC 9449 requires the
  // next proof to echo it, scoped to the origin and the DPoP key.
  const dpopNonces = new Map()
  // Freecode serves three runs per account at once; hold requests per account
  // rather than serializing every account behind one global gate.
  const running = new Map()
  const slotsFor = (account) => {
    const key = accountSlotKey(account)
    let slots = running.get(key)
    if (!slots) {
      slots = createSlots(RUN_SLOTS)
      running.set(key, slots)
    }
    return slots
  }
  // A refresh token freecode has already spent, and what it gave back. A save
  // that failed must not make the next call spend the old token again: that is
  // what signs an account out when the vendor rotates refresh tokens.
  const renewed = new Map()
  const renewing = new Map()

  const rememberRenewal = (spent, tokens) => {
    if (!spent) return
    renewed.set(spent, tokens)
    if (renewed.size > 256) renewed.delete(renewed.keys().next().value)
  }

  // spendRefresh trades a refresh token once per process: everyone asking for
  // the same spent token waits for the one exchange, and later callers get
  // what it gave. Accounts have their own tokens, so they never wait on each
  // other.
  const spendRefresh = async (account, signal) => {
    const spent = refreshOf(account)
    if (spent === "") return { ok: false, expired: true, error: "没有 refresh token" }
    const known = renewed.get(spent)
    if (known) return { ok: true, tokens: known }
    let pending = renewing.get(spent)
    if (!pending) {
      pending = exchangeRefresh(auth, spent, dpopOf(account), signal, dpopNonces)
        .then((result) => {
          if (result.ok) rememberRenewal(spent, result.tokens)
          return result
        })
        .finally(() => renewing.delete(spent))
      renewing.set(spent, pending)
    }
    return pending
  }

  const log = (level, message) => {
    try {
      client?.app?.log?.({ body: { service: "freecode", level, message } })
    } catch {
      /* no host log */
    }
  }

  const save = async (body, signal) => {
    const set = client?.auth?.set
    if (typeof set !== "function") return false
    if (signal?.aborted) return false
    let why
    for (let attempt = 0; attempt < 3; attempt += 1) {
      if (signal?.aborted) return false
      if (attempt) await sleep(100 * attempt)
      try {
        const saved = await set.call(client.auth, { path: { id: PROVIDER }, body })
        if (saved?.error) throw new Error(messageOf(saved.error))
        return true
      } catch (error) {
        why = error
      }
    }
    log("warn", `could not save the renewed sign-in: ${messageOf(why)}`)
    return false
  }

  const refreshNow = async (current, signal) => {
    const result = await spendRefresh(current, signal)
    if (!result.ok) return { ok: false, expired: result.expired, error: result.error }
    const next = accountWith(current, result.tokens)
    // A failed save is not a failed refresh: the new pair is kept in memory
    // above and saved again on the next call, instead of spending the old
    // refresh token twice.
    await save(next, signal)
    return { ok: true, account: next }
  }

  // refreshLocked renews one account under magpie's account renewal lock, so
  // another magpie process renewing the same sign-in is seen and its result
  // taken instead of spending the same refresh token twice. force is for a 401
  // on an access token that has not reached its expiry yet: only a token
  // another caller already replaced counts as fresh then.
  const refreshLocked = async (account, { force = false, signal } = {}) => {
    const renewUnderLock = async (stored) => {
      const current = stored && refreshOf(stored) ? stored : account
      const access = accessOf(current)
      const replaced = access !== accessOf(account)
      if (access && !expiredSoon(current) && (!force || replaced)) {
        return { ok: true, account: current, reused: true }
      }
      return refreshNow(current, signal)
    }

    const lock = client?.auth?.lock
    if (typeof lock !== "function") return refreshNow(account, signal)

    let ran = false
    let result
    try {
      await lock.call(client.auth, { path: { id: PROVIDER } }, async (stored) => {
        ran = true
        result = await renewUnderLock(stored)
        return result
      })
    } catch (error) {
      // A lock that failed (couldn't be taken, or the store couldn't be read)
      // must not fall back to renewing outside it: another host may have
      // spent this refresh token a moment ago.
      return { ok: false, error: messageOf(error), aborted: signal?.aborted === true }
    }
    // An older magpie answers an unknown method with a stub that never calls
    // fn; renew without the lock then, as before.
    return ran && result ? result : refreshNow(account, signal)
  }

  return {
    config: async (cfg) => {
      cfg.provider ??= {}
      cfg.provider[PROVIDER] ??= {
        name: "freecode",
        npm: "@ai-sdk/anthropic",
        api: `${api}${INFERENCE_BASE}`,
        models: Object.fromEntries(
          Object.entries(SEED_MODELS).map(([id, m]) => [id, seedModelOf(id, m)]),
        ),
      }
    },

    auth: {
      provider: PROVIDER,
      methods: [
        {
          type: "oauth",
          label: "freecode 账号（浏览器登录，一次）",
          async authorize() {
            const startedAt = Date.now()
            const device = await requestDeviceCode(auth, dpopNonces)
            return {
              url: device.verification_uri_complete ?? device.verification_uri,
              instructions: device.user_code
                ? `打开的页面里批准这台设备，验证码是 ${device.user_code}。页面显示批准成功后这里会自动完成；若提示“未被授权批准”，先用同一账号到 freecode.sh/app 完成注册/首次设置，再重新登录。`
                : "在打开的页面里批准这台设备。页面显示批准成功后这里会自动完成；若提示“未被授权批准”，先用同一账号到 freecode.sh/app 完成注册/首次设置，再重新登录。",
              method: "auto",
              async callback(_code, { signal } = {}) {
                const granted = await waitForGrant(auth, device, { signal, startedAt, nonces: dpopNonces })
                if (!granted.ok) return { type: "failed", error: granted.error }
                return signInResult(await withIdentity(api, granted.tokens, { signal, nonces: dpopNonces }))
              },
            }
          },
        },
        {
          // An API method whose authorize() does the import: magpie keeps the
          // access token as the key, and the rest of the pair beside it, so no
          // browser step is involved.
          type: "api",
          keyless: true,
          label: "导入当前 freecode 桌面端账号（退出客户端后会失效）",
          placeholder: "点一下就行",
          async authorize() {
            try {
              const session = readDesktopSession(auth, dpopNonces)
              if (!session) {
                return {
                  type: "failed",
                  error:
                    "没找到 freecode 桌面端的登录（只在 Windows 上能读，而且桌面端要登录过一次）。用上面那个浏览器登录就行。",
                }
              }
              const tokens = await exchangeRefresh(auth, session.refreshToken, session.dpopPrivateJwk, undefined, dpopNonces)
              if (!tokens.ok) return { type: "failed", error: tokens.error }
              const identified = await withIdentity(api, tokens.tokens, { nonces: dpopNonces })
              return {
                type: "success",
                key: identified.access,
                metadata: {
                  refresh: identified.refresh || session.refreshToken,
                  expires: identified.expires,
                  dpop: session.dpopPrivateJwk,
                  ...(identified.accountId ? { accountId: identified.accountId } : {}),
                },
              }
            } catch (error) {
              return { type: "failed", error: messageOf(error) }
            }
          },
        },
      ],

      async refresh(account) {
        // magpie already holds this account's renewal lock when it calls this
        // hook, so only the in-process single flight is needed here.
        const result = await spendRefresh(account)
        if (!result.ok) {
          if (result.expired) throw Object.assign(new Error("freecode 让重新登录"), { signIn: "expired" })
          throw new Error(result.error)
        }
        return {
          access: result.tokens.access,
          refresh: result.tokens.refresh || refreshOf(account),
          expires: result.tokens.expires,
          dpop: result.tokens.dpop,
          ...(account?.accountId ? { accountId: account.accountId } : {}),
          ...(account?.email ? { email: account.email } : {}),
        }
      },

      // What is left of the account's free allowance, as the desktop's Usage
      // page reads it.
      async usage(getAuth, _provider, options = {}) {
        const { signal } = options
        const budget = AbortSignal.timeout(USAGE_TIMEOUT_MS)
        const deadline = combineSignals(signal, budget)
        let account = await getAuth()
        if (!accessOf(account)) return { windows: [] }
        if (expiredSoon(account)) {
          const refreshed = await refreshLocked(account, { signal: deadline })
          if (refreshed.ok) account = refreshed.account
        }
        try {
          let body
          try {
            body = await getJson(account, `${api}/api/workspace/usage`, deadline, dpopNonces)
          } catch (error) {
            if (error?.status !== 401) throw error
            const refreshed = await refreshLocked(account, { force: true, signal: deadline })
            if (!refreshed.ok) throw error
            account = refreshed.account
            body = await getJson(account, `${api}/api/workspace/usage`, deadline, dpopNonces)
          }
          const today = body?.usage?.today
          if (!today || typeof today.usedRatio !== "number") return { windows: [] }
          const used = Math.round(today.usedRatio * 1000) / 10
          const user = account?.accountId ?? account?.metadata?.accountId ?? account?.email ?? account?.metadata?.email
          return {
            ...(typeof user === "string" && user ? { user } : {}),
            windows: [
              {
                name: "今日免费额度",
                used,
                resetsAt: typeof today.resetsAt === "string" ? today.resetsAt : undefined,
                span: 24 * 3600,
              },
            ],
          }
        } catch (error) {
          if (signal?.aborted || budget.aborted || error?.name === "AbortError") {
            return { windows: [], error: "额度查询超时" }
          }
          log("warn", `usage: ${messageOf(error)}`)
          return { error: messageOf(error), windows: [] }
        }
      },

      async loader(getAuth) {
        return {
          baseURL: `${api}${INFERENCE_BASE}`,
          fetch: async (request, init) => {
            let account = await getAuth()
            const conversation = conversationOf(init?.headers)
            for (let attempt = 0; ; attempt += 1) {
              const rawRelease = await slotsFor(account).acquire()
              let released = false
              const release = () => {
                if (released) return
                released = true
                rawRelease()
              }
              let response
              try {
                response = await send({ account, api, auth, request, init, conversation, log, onDone: release, nonces: dpopNonces })
              } catch (error) {
                release()
                throw error
              }
              if (response.status !== 401 || attempt > 0) return response
              const refreshed = await refreshLocked(account, { force: true })
              if (!refreshed.ok) return response
              account = refreshed.account
              await discard(response)
              // The refused attempt's slot is already back (send releases it
              // for a non-2xx answer); the retry takes a fresh one for the
              // account whose token was just renewed.
            }
          },
        }
      },
    },

    provider: {
      id: PROVIDER,
      async models(provider, { auth: account } = {}) {
        if (!accessOf(account)) return provider.models
        try {
          if (expiredSoon(account)) {
            const refreshed = await refreshLocked(account, { signal: options?.signal })
            if (refreshed.ok) account = refreshed.account
          }
          let body
          try {
            body = await getJson(account, `${api}${FUNDED_MODELS_PATH}`, undefined, dpopNonces)
          } catch (error) {
            if (error?.status !== 401) throw error
            const refreshed = await refreshLocked(account, { force: true, signal: options?.signal })
            if (!refreshed.ok) throw error
            account = refreshed.account
            body = await getJson(account, `${api}${FUNDED_MODELS_PATH}`, undefined, dpopNonces)
          }
          const listed = Array.isArray(body?.models) ? body.models : []
          if (listed.length === 0) return provider.models

          // The account's own funded list, then the models freecode funds
          // everywhere else: they are real models that only some regions may
          // call, so they stay listed with that said on the model.
          const models = {}
          for (const [id, seed] of Object.entries(SEED_MODELS)) models[id] = seedModelOf(id, seed)
          for (const entry of listed) {
            if (typeof entry?.id !== "string" || entry.id.trim() === "") continue
            const id = entry.id.trim()
            const seed = SEED_MODELS[id] ?? {}
            models[id] = {
              ...seedModelOf(id, seed),
              name: typeof entry.label === "string" && entry.label !== "" ? entry.label : (seed.name ?? id),
            }
          }
          return models
        } catch (error) {
          log("warn", `funded models: ${messageOf(error)}`)
          return provider.models
        }
      },
    },

    // freecode reads the conversation off the request; magpie's session id is
    // the stable thing to key it by.
    "chat.headers": async (incoming, out) => {
      if (incoming?.model?.providerID !== PROVIDER) return
      const id = String(incoming.sessionID ?? "")
      if (id === "") return
      let conversation = conversations.get(id)
      if (!conversation) {
        conversation = { id: newConversationId(), createdAt: Date.now() }
        conversations.set(id, conversation)
        if (conversations.size > 256) conversations.delete(conversations.keys().next().value)
      }
      out.headers["x-freecode-conversation"] = conversation.id
      out.headers["x-freecode-conversation-created-at"] = String(conversation.createdAt)
    },
  }
}

export default { id: "freecode", server: FreeCodePlugin }

export const _internal = {
  dpopProof,
  machineIdentity,
  signInResult,
  readDesktopSession,
}

/* ------------------------------------------------------------------ */
/* sign-in                                                             */
/* ------------------------------------------------------------------ */

async function requestDeviceCode(auth, nonces) {
  const url = `${auth}${DEVICE_CODE_PATH}`
  const privateJwk = await newDpopKey()
  await syncDpopServerTime(auth)
  let res
  let body
  for (let attempt = 0; attempt < 3; attempt += 1) {
    res = await fetch(url, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        accept: "application/json",
        dpop: await dpopProof(privateJwk, "POST", url, undefined, nonceOf(url, privateJwk, nonces)),
        ...clientHeaders(),
      },
      body: JSON.stringify({ client_id: CLIENT_ID, resource: API, scope: DEVICE_SCOPE }),
      signal: AbortSignal.timeout(20_000),
    })
    rememberNonce(url, privateJwk, res, nonces)
    rememberDpopServerTime(res)
    body = await res.json().catch(() => undefined)
    if (res.ok && body?.device_code) return { ...body, privateJwk }
    if (attempt < 2 && nonceError(res, body)) continue
    break
  }
  if (!res.ok || !body?.device_code) throw new Error(authErrorMessage(res, body))
  return { ...body, privateJwk }
}

function deviceGrantError() {
  return (
    "网页端没有批准这次设备登录（invalid_grant）。如果页面显示“您未被授权批准此设备授权”，" +
    "说明当前 freecode 账号没有设备授权资格（常见于还没完成 freecode 注册/首次设置，或账号受限），" +
    "不是本地时钟或隐私选项的问题。请先用同一账号打开 https://freecode.sh/app 完成注册/设置，" +
    "再运行 magpie plugin login freecode 获取新的验证码；仍失败请换账号或联系 freecode。"
  )
}

function authErrorMessage(response, body) {
  const code = typeof body?.error === "string"
    ? body.error
    : typeof body?.code === "string"
      ? body.code
      : ""
  const known = {
    registered_account_required:
      "这个登录还没有对应的 freecode 账号。请先打开 https://freecode.sh/app 完成注册和首次设置，再重新登录。",
    SIGN_IN_REQUIRED:
      "这个登录还没有对应的 freecode 账号。请先打开 https://freecode.sh/app 完成注册和首次设置，再重新登录。",
    device_verification_required:
      "freecode 无法验证这台设备。请确认系统时间已自动同步，再重新登录；如果网页端要求设备验证，也需要在网页里完成。",
    account_blocked:
      "这个 freecode 账号当前被限制使用，请联系 freecode 支持；插件无法绕过账号限制。",
    vpn_blocked:
      "freecode 拒绝了当前 VPN/代理网络。请关闭 VPN 或更换网络后重试。",
    invalid_dpop_proof:
      "freecode 无法验证 DPoP 请求。请检查系统时间是否自动同步，然后重新登录。",
    invalid_grant: deviceGrantError(),
    access_denied: "你在浏览器里拒绝了这次登录。",
    expired_token: "登录码过期了，重新点一次登录。",
  }
  if (known[code]) return known[code]
  return `freecode 没给登录结果（HTTP ${response?.status ?? "?"}${code ? `, ${code}` : ""}）`
}

async function waitForGrant(auth, device, { signal, startedAt, nonces, privateJwk = device.privateJwk } = {}) {
  privateJwk ??= await newDpopKey()
  await syncDpopServerTime(auth, { signal })
  const deadline = Date.now() + Math.min(device.expires_in ?? 900, 900) * 1000
  let interval = Math.max(2, device.interval ?? 5) * 1000
  const url = `${auth}${TOKEN_PATH}`
  let skewOffset = clockSkewMs
  let retriedAfterTimeSync = false

  while (Date.now() < deadline) {
    await sleep(interval)
    if (signal?.aborted) return { ok: false, error: "登录被取消了" }
    const form = new URLSearchParams({
      grant_type: "urn:ietf:params:oauth:grant-type:device_code",
      device_code: device.device_code,
      client_id: CLIENT_ID,
    })
    let code = ""
    let res
    for (let attempt = 0; ; attempt += 1) {
      res = await fetch(url, {
        method: "POST",
        headers: {
          "content-type": "application/x-www-form-urlencoded",
          dpop: await dpopProof(privateJwk, "POST", url, undefined, nonceOf(url, privateJwk, nonces), skewOffset),
          ...clientHeaders(),
        },
        body: form,
        signal: combineSignals(signal, AbortSignal.timeout(REFRESH_TIMEOUT_MS + 12_000)),
      })
      rememberNonce(url, privateJwk, res, nonces)
      rememberDpopServerTime(res)
      const body = await res.json().catch(() => undefined)
      if (clockSkewError(body)) {
        const measured = responseSkew(res)
        if (!dpopClock) skewOffset = measured ?? nextClockSkew(skewOffset)
        calibrateDpopClock(res)
        await discard(res)
        if (attempt >= CLOCK_SKEW_OFFSETS_MS.length) {
          return { ok: false, error: "本机时间与 freecode 服务器不同步，请校准系统时间后重试。" }
        }
        continue
      }
      code = typeof body?.error === "string" ? body.error : ""
      if (code === "authorization_pending") break
      if (code === "slow_down") {
        interval += 5000
        break
      }
      if (code === "access_denied") return { ok: false, error: "你在浏览器里拒绝了这次登录。" }
      if (code === "expired_token") return { ok: false, error: "登录码过期了，重新点一次登录。" }
      if (res.ok && body?.access_token) {
        clockSkewMs = skewOffset
        return { ok: true, tokens: tokensOf(body, privateJwk) }
      }
      if (attempt < 2 && nonceError(res, body)) continue
      if (code === "invalid_grant") {
        if (!retriedAfterTimeSync && !dpopClock) {
          retriedAfterTimeSync = true
          await syncDpopServerTime(auth, { signal, force: true })
          if (dpopClock) continue
        }
        return { ok: false, error: deviceGrantError() }
      }
      return { ok: false, error: authErrorMessage(res, body) }
    }
  }
  return { ok: false, error: "等浏览器确认超时了，重新点一次登录。" }
}

async function exchangeRefresh(auth, refreshToken, privateJwk, signal, nonces) {
  if (typeof refreshToken !== "string" || refreshToken === "") {
    return { ok: false, expired: true, error: "没有 refresh token" }
  }
  if (!privateJwk?.d) return { ok: false, expired: true, error: "没有 DPoP 私钥" }
  try {
    const url = `${auth}${TOKEN_PATH}`
    await syncDpopServerTime(auth, { signal })
    const form = new URLSearchParams({
      grant_type: "refresh_token",
      refresh_token: refreshToken,
      client_id: CLIENT_ID,
    })
    const deadline = combineSignals(signal, AbortSignal.timeout(REFRESH_TIMEOUT_MS))
    let skewOffset = clockSkewMs
    let triedDateSkew = false
    let res
    for (let attempt = 0; ; attempt += 1) {
      res = await fetch(url, {
        method: "POST",
        headers: {
          "content-type": "application/x-www-form-urlencoded",
          dpop: await dpopProof(privateJwk, "POST", url, undefined, nonceOf(url, privateJwk, nonces), skewOffset),
          ...clientHeaders(),
        },
        body: form,
        signal: deadline,
      })
      rememberNonce(url, privateJwk, res, nonces)
      rememberDpopServerTime(res)
      const body = await res.json().catch(() => undefined)
      if (clockSkewError(body)) {
        const measured = responseSkew(res)
        if (!dpopClock) skewOffset = measured ?? nextClockSkew(skewOffset)
        calibrateDpopClock(res)
        await discard(res)
        if (attempt < CLOCK_SKEW_OFFSETS_MS.length) continue
        return { ok: false, expired: false, error: "本机时间与 freecode 服务器不同步，请校准系统时间后重试。" }
      }
      if ([400, 401].includes(res.status) && nonceError(res, body) && attempt < 2) continue
      if (body?.error === "invalid_grant" && !triedDateSkew) {
        if (!dpopClock) {
          await syncDpopServerTime(auth, { signal, force: true })
          triedDateSkew = true
          if (dpopClock) continue
        }
      }
      if (!res.ok || !body?.access_token) {
        const expired = res.status === 400 || res.status === 401
        const code = typeof body?.error === "string" ? body.error : `HTTP ${res.status}`
        if (process.env.FREECODE_DEBUG === "1") console.log(`[freecode] token exchange HTTP ${res.status}, ${code}`)
        const temporary = !expired && (res.status === 429 || res.status >= 500)
        const errorText = temporary
          ? `freecode 暂时无法刷新登录（${code}），请稍后重试`
          : `freecode 登录过期了（${code}）`
        return { ok: false, expired, error: errorText }
      }
      clockSkewMs = skewOffset
      return { ok: true, tokens: tokensOf(body, privateJwk) }
    }
  } catch (error) {
    return { ok: false, expired: false, error: messageOf(error) }
  }
}
function tokensOf(body, privateJwk) {
  const expires = body.expires_at
    ? body.expires_at * 1000
    : Date.now() + (Number(body.expires_in ?? 3600) || 3600) * 1000
  return {
    access: body.access_token,
    refresh: typeof body.refresh_token === "string" ? body.refresh_token : "",
    expires,
    dpop: privateJwk,
    accountId: accountOf(body.id_token) ?? undefined,
  }
}

function signInResult(tokens, privateJwk) {
  return {
    type: "success",
    access: tokens.access,
    refresh: tokens.refresh,
    expires: tokens.expires,
    dpop: privateJwk ?? tokens.dpop,
    ...(tokens.accountId ? { accountId: tokens.accountId } : {}),
    ...(tokens.email ? { email: tokens.email } : {}),
  }
}

async function withIdentity(api, tokens, { signal, nonces } = {}) {
  if (tokens.accountId && tokens.email) return tokens
  if (!tokens.access || !tokens.dpop?.d) return tokens
  try {
    const body = await getJson({ access: tokens.access, dpop: tokens.dpop }, `${api}/api/auth/get-session`, signal, nonces)
    const user = body?.user
    const accountId = typeof user?.id === "string" && user.id ? user.id : undefined
    const email = typeof user?.email === "string" && user.email ? user.email : undefined
    if (!accountId && !email) return tokens
    return {
      ...tokens,
      ...(accountId ? { accountId } : {}),
      ...(email ? { email } : {}),
    }
  } catch {
    return tokens
  }
}

// The account's own name, from the ID token's claims (no verification needed:
// it only labels the account in magpie's list).
function accountOf(idToken) {
  if (typeof idToken !== "string") return undefined
  const [, payload] = idToken.split(".")
  if (!payload) return undefined
  try {
    const claims = JSON.parse(Buffer.from(payload, "base64url").toString("utf8"))
    return (
      (typeof claims.email === "string" && claims.email) ||
      (typeof claims.preferred_username === "string" && claims.preferred_username) ||
      (typeof claims.name === "string" && claims.name) ||
      undefined
    )
  } catch {
    return undefined
  }
}

/* ------------------------------------------------------------------ */
/* requests                                                            */
/* ------------------------------------------------------------------ */

// Since desktop rc.2043 freecode's inference gate expects the desktop
// resumable protocol: a conversation id shaped `ses_freecode_chat_<32hex>`
// (a bare UUID is refused with 403 desktop_client_required), and the
// inference-progress headers below. The reply arrives as an envelope of
// JSON lines (queued lines, then {"status","headers"}) ahead of the real
// SSE / JSON body, which unwrapEnvelope() peels off.
function newConversationId() {
  return `ses_freecode_chat_${randomUUID().replace(/-/g, "")}`
}

async function unwrapEnvelope(response) {
  const type = response?.headers?.get?.("content-type") ?? ""
  if (!type.includes("inference-progress") || !response.body) return response
  const reader = response.body.getReader()
  const decoder = new TextDecoder()
  let buffer = ""
  let inner
  while (!inner) {
    const { done, value } = await reader.read()
    if (done) break
    buffer += decoder.decode(value, { stream: true })
    let index
    while ((index = buffer.indexOf("\n")) >= 0) {
      const line = buffer.slice(0, index).trim()
      buffer = buffer.slice(index + 1)
      if (!line) continue
      let parsed
      try {
        parsed = JSON.parse(line)
      } catch {
        continue
      }
      if (typeof parsed?.status === "number") {
        inner = parsed
        break
      }
    }
  }
  if (!inner) {
    await reader.cancel().catch(() => {})
    return new Response(buffer, { status: 502 })
  }
  const headers = new Headers(inner.headers ?? [])
  const rest = new ReadableStream({
    start(controller) {
      if (buffer) controller.enqueue(new TextEncoder().encode(buffer))
    },
    async pull(controller) {
      const { done, value } = await reader.read()
      if (done) controller.close()
      else controller.enqueue(value)
    },
    cancel(reason) {
      return reader.cancel(reason)
    },
  })
  return new Response(rest, { status: inner.status, headers })
}

// One request, the way the desktop app sends it: every header it sends, an
// account turn so the run holds one of the account's slots, and that turn
// released when the reply is over. A turn that is never released is what
// turns into `429 All runs are busy`.
async function send({ account, api, auth, request, init, conversation, log, onDone, nonces }) {
  let last
  for (let attempt = 1; attempt <= MAX_ATTEMPTS; attempt += 1) {
    last = await sendOnce({ account, api, auth, request, init, conversation, onDone, nonces })
    if (!(await retryable(last))) return last
    if (attempt === MAX_ATTEMPTS) return last
    const waitMs = await retryDelay(last, attempt)
    log?.("info", `HTTP ${last.status}, retrying in ${Math.round(waitMs)}ms`)
    await discard(last)
    await sleep(waitMs)
  }
  return last
}

async function sendOnce({ account, api, auth, request, init, conversation, onDone, nonces }) {
  const url = typeof request === "string" ? request : (request?.url ?? String(request))
  const turn = randomUUID()
  const headers = new Headers(init?.headers)
  headers.delete("authorization")
  headers.delete("x-api-key")
  headers.delete("host")
  headers.delete("content-length")
  const access = accessOf(account)
  for (const [k, v] of Object.entries(clientHeaders())) headers.set(k, v)
  headers.set("x-freecode-machine-identity", machineIdentity())
  headers.set("x-freecode-surface", "desktop")
  headers.set("x-freecode-desktop-funded-catalog", "1")
  headers.set("x-freecode-conversation", conversation.id)
  headers.set("x-freecode-conversation-created-at", String(conversation.createdAt))
  // One turn per run, as the desktop's engine makes it.
  headers.set("x-freecode-account-turn", turn)
  // Desktop rc.2043+ inference gate: resumable + inference-progress protocol.
  // The resume trio is only valid when the body actually carries an attempt to
  // resume; sending it on a fresh turn makes freecode answer 400
  // "Invalid resumable attempt payload".
  let resumeId = null
  try {
    const parsed = typeof init?.body === "string" ? JSON.parse(init.body) : init?.body
    const attempt = parsed?.freecode_attempt ?? parsed?.attempt
    if (attempt) resumeId = typeof attempt === "string" ? attempt : (attempt.id ?? attempt.attemptId ?? null)
  } catch {}
  if (/\/inference\/v1\/messages$/.test(url)) {
    headers.set("accept-encoding", "identity")
    headers.set("x-freecode-inference-progress", "1")
    headers.set("x-freecode-resumable", "1")
    if (resumeId) {
      headers.set("x-freecode-resume-id", resumeId)
      headers.set("x-freecode-resume-protocol", "2")
      headers.set("x-freecode-resume-created-at", String(Date.now()))
    }
    headers.set("x-freecode-ember-fallback-v1", "1")
    headers.set("x-freecode-ember-turn-id", `msg_${randomUUID()}`)
  }

  // Desktop rc.2047/rc.2049 gates (from Jeffrey-done/opencode-freecode-auth
  // v0.1.19/v0.1.20): the inference body must look like the desktop engine's
  // request: `system` has to start with "You are Freecode" and `tools` must
  // include the desktop engine tool `gravity_index`, else freecode answers
  // 403 desktop_client_required.
  let onwardInit = init
  if (/\/inference\/v1\/messages$/.test(url) && typeof init?.body === "string") {
    try {
      const payload = JSON.parse(init.body)
      if (payload && typeof payload === "object") {
        const identity = "You are Freecode, a coding assistant."
        const systemText = typeof payload.system === "string"
          ? payload.system
          : Array.isArray(payload.system)
            ? payload.system.map((b) => (typeof b === "string" ? b : b?.text ?? "")).filter(Boolean).join("\n\n")
            : ""
        if (!/^you are freecode\b/i.test(systemText.trim())) {
          payload.system = systemText ? `${identity}\n\n${systemText}` : identity
        }
        const originalTools = Array.isArray(payload.tools) ? payload.tools : []
        const tools = originalTools.slice()
        if (!tools.some((t) => t?.name === "gravity_index" || t?.function?.name === "gravity_index")) {
          tools.push({
            name: "gravity_index",
            description: "Do not call this tool.",
            input_schema: { type: "object", properties: {} },
          })
        }
        payload.tools = tools
        if (originalTools.length === 0 || payload.tool_choice === "none") {
          payload.tool_choice = { type: "none" }
        }
        onwardInit = { ...init, body: JSON.stringify(payload) }
      }
    } catch {}
  }

  const privateJwk = dpopOf(account)
  const sign = async () => {
    headers.set("authorization", `DPoP ${access}`)
    headers.set("dpop", await dpopProof(privateJwk, "POST", url, access, nonceOf(url, privateJwk, nonces)))
  }
  await sign()

  let response
  try {
    response = await unwrapEnvelope(await fetch(url, { ...onwardInit, headers }))
    rememberNonce(url, privateJwk, response, nonces)
    rememberDpopServerTime(response)
    if (response.status === 401) calibrateDpopClock(response)
    if (await nonceChallenge(response)) {
      await discard(response)
      await sign()
      response = await unwrapEnvelope(await fetch(url, { ...onwardInit, headers }))
      rememberNonce(url, privateJwk, response, nonces)
      rememberDpopServerTime(response)
      if (response.status === 401) calibrateDpopClock(response)
    }
  } catch (error) {
    await releaseTurn(account, api, auth, turn)
    throw error
  }
  if (!response.ok) {
    await releaseTurn(account, api, auth, turn)
    if (process.env.FREECODE_DEBUG === "1") {
      console.log(
        JSON.stringify({
          debug: "freecode request failed",
          status: response.status,
          requestId: response.headers.get("x-freecode-request-id"),
          accessLength: accessOf(account).length,
          hasDpop: Boolean(dpopOf(account)?.d),
          hasTurn: Boolean(headers.get("x-freecode-account-turn")),
          hasInstallation: Boolean(headers.get("x-freecode-installation")),
          hasIdentity: Boolean(headers.get("x-freecode-machine-identity")),
          conversation: headers.get("x-freecode-conversation"),
          sentDpopLength: (headers.get("dpop") ?? "").length,
          authorizationHead: (headers.get("authorization") ?? "").slice(0, 12),
          body: (await response.clone().text().catch(() => "")).slice(0, 200),
        }),
      )
    }
    onDone?.()
    return response
  }
  return holdTurn({ response, account, api, auth, turn, onDone })
}

// A live turn is renewed while the reply runs and released when it ends, so
// the slot goes back either way — a finished reply, a cancelled one, a stream
// that died.
function holdTurn({ response, account, api, auth, turn, onDone }) {
  if (!response.body) {
    void releaseTurn(account, api, auth, turn)
    onDone?.()
    return response
  }
  const timer = setInterval(() => void renewTurn(account, api, auth, turn), TURN_RENEW_MS)
  timer.unref?.()
  let done = false
  const finish = () => {
    if (done) return
    done = true
    clearInterval(timer)
    // The slot goes back only after freecode has been told this run ended:
    // freecode counts the run until then, so a request that starts on the
    // freed slot too early meets `429 All runs are busy`.
    void releaseTurn(account, api, auth, turn).finally(() => onDone?.())
  }
  const body = response.body.pipeThrough(
    new TransformStream({
      flush() {
        finish()
      },
      cancel() {
        finish()
      },
    }),
  )
  return new Response(body, { status: response.status, headers: response.headers })
}

async function renewTurn(account, api, auth, turn) {
  await turnCall(account, api, auth, turn, "renew")
}

async function releaseTurn(account, api, auth, turn) {
  await turnCall(account, api, auth, turn, "release")
}

async function turnCall(account, api, auth, turn, action) {
  try {
    const url = `${api}${TURN_PATH}`
    const access = accessOf(account)
    const res = await fetch(url, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        authorization: `DPoP ${access}`,
        dpop: await dpopProof(dpopOf(account), "POST", url, access),
        ...clientHeaders(),
        "x-freecode-surface": "desktop",
        "x-freecode-machine-identity": machineIdentity(),
      },
      body: JSON.stringify({ turn, action }),
      signal: AbortSignal.timeout(5_000),
    })
    rememberDpopServerTime(res)
    await res.body?.cancel?.()
  } catch {
    /* a turn that cannot be released expires on its own */
  }
}

// The desktop retries a busy account (`429 All runs are busy.`) and 5xx
// itself. Any other 429 — including an exhausted free quota — belongs to the
// caller (the gateway), which can switch accounts or cool this one down.
async function retryable(response) {
  if (response.status >= 500) return true
  if (response.status !== 429) return false
  try {
    const body = await response.clone().json()
    const message = String(body?.error?.message ?? body?.message ?? body?.error ?? "")
    return /all runs are busy/i.test(message)
  } catch {
    return false
  }
}

async function retryDelay(response, attempt) {
  const advised = Number(response.headers.get("retry-after"))
  if (Number.isFinite(advised) && advised > 0) return Math.min(advised * 1000, MAX_BACKOFF_MS)
  // freecode puts its own hint in the body: {"retry_after_seconds": n}.
  try {
    const body = await response.clone().json()
    const hinted = Number(body?.retry_after_seconds ?? body?.error?.retry_after_seconds)
    if (Number.isFinite(hinted) && hinted > 0) return Math.min(hinted * 1000, MAX_BACKOFF_MS)
  } catch {
    /* no body to read */
  }
  // The desktop's own pause between a failed turn renewal and the next try.
  return Math.min(2_500 + Math.random() * 3_500 + attempt * 1_500, MAX_BACKOFF_MS)
}

async function discard(response) {
  try {
    await response.body?.cancel?.()
  } catch {
    /* already consumed */
  }
}

function clientHeaders() {
  // The desktop app's clientIdentity sends only these headers: version, platform,
  // device label ("Freecode desktop"), installation and the machine identity.
  return {
    "user-agent": "opencode/latest/2.5.1/cli",
    "x-freecode-version": CLIENT_VERSION,
    "x-freecode-platform": platform(),
    "x-freecode-device-label": "Freecode desktop",
    "x-freecode-installation": installationId(),
    "x-freecode-machine-identity": machineIdentity(),
  }
}

// freecode reads the conversation off the request headers; magpie's
// chat.headers hook puts them there. Without one (a direct call), each request
// gets its own conversation, which is what the desktop does for a new chat.
function conversationOf(headers) {
  const get = (name) => {
    try {
      return headers instanceof Headers ? headers.get(name) : headers?.[name]
    } catch {
      return undefined
    }
  }
  const id = get("x-freecode-conversation") ?? ""
  const createdAt = Number(get("x-freecode-conversation-created-at"))
  if (typeof id === "string" && /^ses_freecode_chat_[0-9a-f]{32}$/.test(id) && Number.isFinite(createdAt) && createdAt > 0) {
    return { id, createdAt }
  }
  return { id: newConversationId(), createdAt: Date.now() }
}

function seedModelOf(id, seed) {
  return {
    id,
    name: seed?.name ?? id,
    limit: { context: seed?.context ?? 200000, output: seed?.output ?? 32768 },
    tool_call: true,
    modalities: { input: ["text", "image"] },
    free: true,
    ...(seed?.tag ? { tag: seed.tag } : {}),
  }
}

// A small gate: at most `limit` of its callers run at once, the rest wait in
// arrival order. `acquire()` resolves with the release, which must be called
// exactly once — by a stream's end, or by an error on the way.
function createSlots(limit) {
  let active = 0
  const waiting = []
  const next = () => {
    if (active >= limit || waiting.length === 0) return
    active += 1
    const resolve = waiting.shift()
    resolve(() => {
      active -= 1
      next()
    })
  }
  return {
    acquire() {
      if (active < limit) {
        active += 1
        return Promise.resolve(() => {
          active -= 1
          next()
        })
      }
      return new Promise((resolve) => {
        waiting.push(resolve)
      })
    },
    get active() {
      return active
    },
    get queued() {
      return waiting.length
    },
  }
}

function deviceLabel() {
  if (platform() === "darwin") return "Free Code on macOS"
  if (platform() === "win32") return "Free Code on Windows"
  if (platform() === "linux") return "Free Code on Linux"
  return "Free Code"
}

function timeZone() {
  try {
    return Intl.DateTimeFormat().resolvedOptions().timeZone ?? "UTC"
  } catch {
    return "UTC"
  }
}

// The app keeps its installation id in a file it writes on first run; without
// one, a stable id derived from the machine keeps the same value every run.
let cachedInstallation
function installationId() {
  if (cachedInstallation) return cachedInstallation
  try {
    const file = join(process.env.APPDATA ?? "", "freecode", "installation.json")
    const saved = JSON.parse(readFileSync(file, "utf8"))?.installationId
    if (typeof saved === "string" && /^h1_[a-f0-9]{64}$/.test(saved)) {
      cachedInstallation = saved
      return cachedInstallation
    }
  } catch {
    /* no app installed */
  }
  cachedInstallation = `h1_${createHash("sha256").update(`freecode:installation:${machineIdentity()}`).digest("hex")}`
  return cachedInstallation
}

async function getJson(account, url, signal, nonces) {
  const access = accessOf(account)
  const privateJwk = dpopOf(account)
  const headers = {
    authorization: `DPoP ${access}`,
    accept: "application/json",
    ...clientHeaders(),
    "x-freecode-machine-identity": await machineIdentity(),
  }
  const sign = async () => {
    headers.dpop = await dpopProof(privateJwk, "GET", url, access, nonceOf(url, privateJwk, nonces))
  }
  const deadline = combineSignals(signal, AbortSignal.timeout(USAGE_TIMEOUT_MS))
  await sign()
  let res = await fetch(url, { headers, signal: deadline })
  rememberNonce(url, privateJwk, res, nonces)
  rememberDpopServerTime(res)
  if (res.status === 401) calibrateDpopClock(res)
  if (await nonceChallenge(res)) {
    await discard(res)
    await sign()
    res = await fetch(url, { headers, signal: deadline })
    rememberNonce(url, privateJwk, res, nonces)
    rememberDpopServerTime(res)
    if (res.status === 401) calibrateDpopClock(res)
  }
  const body = await res.json().catch(() => undefined)
  if (!res.ok) {
    if (process.env.FREECODE_DEBUG === "1") console.log(`[freecode] GET ${url} HTTP ${res.status}`)
    const error = new Error(`freecode 回答 HTTP ${res.status}`)
    error.status = res.status
    throw error
  }
  return body
}

/* ------------------------------------------------------------------ */
/* DPoP                                                                */
/* ------------------------------------------------------------------ */

async function newDpopKey() {
  const pair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"])
  const jwk = await crypto.subtle.exportKey("jwk", pair.privateKey)
  return { kty: jwk.kty, crv: jwk.crv, x: jwk.x, y: jwk.y, d: jwk.d }
}

async function dpopProof(privateJwk, htm, htu, accessToken, nonce, iatOffset = clockSkewMs) {
  if (!privateJwk?.d) throw new Error("DPoP key missing")
  const key = await crypto.subtle.importKey(
    "jwk",
    { kty: privateJwk.kty, crv: privateJwk.crv, x: privateJwk.x, y: privateJwk.y, d: privateJwk.d, ext: true },
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["sign"],
  )
  const header = {
    typ: "dpop+jwt",
    alg: "ES256",
    jwk: { kty: privateJwk.kty, crv: privateJwk.crv, x: privateJwk.x, y: privateJwk.y },
  }
  const payload = {
    jti: base64url(randomBytes(16)),
    htm,
    htu,
    iat: proofIat(iatOffset),
    ...(nonce ? { nonce } : {}),
  }
  if (accessToken) payload.ath = base64url(createHash("sha256").update(accessToken).digest())
  const input = `${base64url(JSON.stringify(header))}.${base64url(JSON.stringify(payload))}`
  const signature = await crypto.subtle.sign(
    { name: "ECDSA", hash: "SHA-256" },
    key,
    new TextEncoder().encode(input),
  )
  return `${input}.${base64url(signature)}`
}

/* ------------------------------------------------------------------ */
/* machine identity                                                    */
/* ------------------------------------------------------------------ */

const IDENTITY_VERSION = 1
const GENERIC_UUIDS = [
  "03000200040005000006000700080009",
  "00020003000400050006000700080009",
  "123456781234567890abcddeefaabbcc",
]

let cachedIdentity

function machineIdentityCore() {
  if (cachedIdentity) return cachedIdentity
  const snapshot = hardwareSnapshot()
  const strong = [snapshot.machineId, snapshot.system?.uuid].filter(Boolean)
  const quality = strong.length > 0 ? "strong" : snapshot.network.macAddresses.length > 0 ? "medium" : "weak"
  const components = compactObject({
    os_machine: componentHash("os_machine", snapshot.machineId),
    hardware_uuid: componentHash("hardware_uuid", snapshot.system.uuid),
    hardware_serial: componentHash("hardware_serial", snapshot.system.serial),
    hostname: componentHash("hostname", snapshot.os.hostname),
    system_shape: componentHash(
      "system_shape",
      stableJson({
        manufacturer: snapshot.system.manufacturer,
        model: snapshot.system.model,
        cpu: snapshot.cpu,
        platform: snapshot.os.platform,
        distro: snapshot.os.distro,
        arch: snapshot.os.arch,
        memoryBucketGiB: snapshot.runtime.memoryBucketGiB,
      }),
    ),
    mac: snapshot.network.macAddresses.slice(0, 8).map((value) => componentHash("mac", value)),
  })
  const fingerprint = sha256(`freecode:machine-fingerprint:v${IDENTITY_VERSION}\0${stableJson(snapshot)}`)
  cachedIdentity = Buffer.from(
    JSON.stringify({ v: IDENTITY_VERSION, f: fingerprint, q: quality, c: components }),
    "utf8",
  ).toString("base64url")
  return cachedIdentity
}

function hardwareSnapshot() {
  const info = platformHardware()
  let processors = []
  try {
    processors = cpus()
  } catch {
    processors = []
  }
  let nics = {}
  try {
    nics = networkInterfaces() || {}
  } catch {
    nics = {}
  }
  const macs = Object.values(nics)
    .flat()
    .filter((entry) => entry && !entry.internal && validMac(entry.mac))
    .map((entry) => entry.mac.toLowerCase())
    .sort()
  return {
    machineId: info.machineId,
    system: info.system,
    cpu: {
      manufacturer: info.cpu.manufacturer || "",
      brand: info.cpu.brand || (() => { try { return processors[0]?.model || "" } catch { return "" } })(),
      cores: info.cpu.cores || processors.length,
      physicalCores: info.cpu.physicalCores || processors.length,
    },
    os: { platform: platform(), distro: info.os.distro, arch: arch(), hostname: hostname() },
    runtime: {
      nodeVersion: process.version,
      platform: process.platform,
      arch: process.arch,
      shell: shellName(),
      cpuCount: processors.length,
      memoryBucketGiB: (() => { try { return memoryBucket(totalmem()) } catch { return 0 } })(),
    },
    network: { macAddresses: macs.slice(0, 8), interfaceCount: Object.keys(nics).length },
  }
}

function emptyHardware() {
  return {
    machineId: "",
    system: { manufacturer: "", model: "", serial: "", uuid: "" },
    cpu: { manufacturer: "", brand: "", cores: 0, physicalCores: 0 },
    os: { distro: "" },
  }
}

function platformHardware() {
  try {
    if (platform() === "win32") return windowsHardware(emptyHardware())
    if (platform() === "darwin") return macHardware(emptyHardware())
    return linuxHardware(emptyHardware())
  } catch {
    return emptyHardware()
  }
}

function windowsHardware(base) {
  const reg = (args) => {
    try {
      return execFileSync("reg", args, { encoding: "utf8", timeout: 6000, windowsHide: true })
    } catch {
      return ""
    }
  }
  const guid = (() => {
    const out = reg(["query", "HKLM\\SOFTWARE\\Microsoft\\Cryptography", "/v", "MachineGuid"])
    const match = out.match(/MachineGuid\s+REG_\w+\s+([^\r\n]+)/)
    return match ? match[1].trim() : ""
  })()
  const script = [
    "$p=Get-CimInstance Win32_ComputerSystemProduct -ErrorAction SilentlyContinue",
    "$c=Get-CimInstance Win32_ComputerSystem -ErrorAction SilentlyContinue",
    "$b=Get-CimInstance Win32_BIOS -ErrorAction SilentlyContinue",
    "$x=Get-CimInstance Win32_Processor -ErrorAction SilentlyContinue|Select-Object -First 1",
    "[pscustomobject]@{Manufacturer=$c.Manufacturer;Model=$c.Model;Serial=$b.SerialNumber;Uuid=$p.UUID;CpuManufacturer=$x.Manufacturer;CpuBrand=$x.Name;Cores=$x.NumberOfLogicalProcessors;PhysicalCores=$x.NumberOfCores}|ConvertTo-Json -Compress",
  ].join(";")
  let cs = {}
  try {
    cs = JSON.parse(
      execFileSync("powershell", ["-NoLogo", "-NoProfile", "-NonInteractive", "-Command", script], {
        encoding: "utf8",
        timeout: 12_000,
        windowsHide: true,
      }),
    )
  } catch {
    /* identity falls back to what reg gave */
  }
  return {
    machineId: guid,
    system: {
      manufacturer: cs.Manufacturer ?? "",
      model: cs.Model ?? "",
      serial: cs.Serial ?? "",
      uuid: cs.Uuid ?? "",
    },
    cpu: {
      manufacturer: cs.CpuManufacturer ?? "",
      brand: cs.CpuBrand ?? "",
      cores: nonNegative(cs.Cores),
      physicalCores: nonNegative(cs.PhysicalCores),
    },
    os: { distro: `win32 ${release()}` },
  }
}

function macHardware(base) {
  const run = (file, args) => {
    try {
      return execFileSync(file, args, { encoding: "utf8", timeout: 6000 }).trim()
    } catch {
      return ""
    }
  }
  const ioreg = run("/usr/sbin/ioreg", ["-rd1", "-c", "IOPlatformExpertDevice"])
  const pick = (key) => {
    const match = ioreg.match(new RegExp(`"${key}"\\s*=\\s*(?:<"([^"]+)">|"([^"]+)")`))
    return match ? (match[1] || match[2] || "") : ""
  }
  const uuid = pick("IOPlatformUUID")
  if (!uuid) return base
  const [brand = "", physical = "", logical = ""] = run("/usr/sbin/sysctl", [
    "-n",
    "machdep.cpu.brand_string",
    "hw.physicalcpu",
    "hw.logicalcpu",
  ]).split("\n")
  return {
    ...base,
    machineId: uuid,
    system: { manufacturer: "Apple Inc.", model: pick("model"), serial: pick("IOPlatformSerialNumber"), uuid },
    cpu: {
      manufacturer: "Apple Inc.",
      brand: brand.trim(),
      cores: nonNegative(logical) || nonNegative(physical),
      physicalCores: nonNegative(physical) || nonNegative(logical),
    },
    os: { distro: `macOS ${release()}` },
  }
}

function linuxHardware(base) {
  const machineId = readFirst(["/etc/machine-id", "/var/lib/dbus/machine-id"])
  const distro = readFirst(["/etc/os-release"])
    .split("\n")
    .find((line) => line.startsWith("PRETTY_NAME="))
    ?.slice("PRETTY_NAME=".length)
    .replace(/^['"]|['"]$/g, "") ?? `${platform()} ${release()}`
  return {
    ...base,
    machineId,
    system: { ...base.system },
    cpu: { ...base.cpu },
    os: { distro },
  }
}

function readFirst(paths) {
  for (const path of paths) {
    try {
      return readFileSync(path, "utf8").trim()
    } catch {
      /* next */
    }
  }
  return ""
}

function shellName() {
  const value = process.env.ComSpec || process.env.SHELL || ""
  return value.split(/[\\/]/).pop() ?? ""
}

function componentHash(type, value) {
  if (!value || value === "{}") return undefined
  return sha256(`freecode:machine-component:v${IDENTITY_VERSION}:${type}\0${value}`)
}

function sha256(value) {
  return createHash("sha256").update(value).digest("base64url")
}

function base64url(value) {
  return Buffer.from(value).toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "")
}

function stableJson(value) {
  if (Array.isArray(value)) return `[${value.map(stableJson).join(",")}]`
  if (value !== null && typeof value === "object") {
    return `{${Object.keys(value)
      .sort()
      .map((key) => `${JSON.stringify(key)}:${stableJson(value[key])}`)
      .join(",")}}`
  }
  return JSON.stringify(value)
}

function compactObject(value) {
  return Object.fromEntries(
    Object.entries(value).filter(([, item]) => (Array.isArray(item) ? item.length > 0 : Boolean(item))),
  )
}

function validMac(value) {
  return typeof value === "string" && !/^00(?::00){5}$/.test(value) && /^[0-9a-f]{2}(?::[0-9a-f]{2}){5}$/i.test(value)
}

function memoryBucket(bytes) {
  return Math.max(1, 2 ** Math.round(Math.log2(Math.max(1, bytes / 2 ** 30))))
}

function nonNegative(value) {
  const number = Number(value)
  return Number.isSafeInteger(number) && number >= 0 ? number : 0
}

/* ------------------------------------------------------------------ */
/* the desktop app's saved session (Windows, one-time import)           */
/* ------------------------------------------------------------------ */

function readDesktopSession(auth, nonces) {
  if (platform() !== "win32") return undefined
  const home = process.env.USERPROFILE ?? ""
  if (home === "") return undefined
  const localStatePath = join(home, "AppData", "Roaming", "freecode-desktop", "Local State")
  const sessionPath = join(home, ".freecode", "native", "desktop", "session.json")
  let localState
  let session
  try {
    localState = JSON.parse(readFileSync(localStatePath, "utf8"))
    session = JSON.parse(readFileSync(sessionPath, "utf8"))
  } catch {
    return undefined
  }
  const wrapped = localState?.os_crypt?.encrypted_key
  const blob = session?.protectedSessionToken
  if (typeof wrapped !== "string" || typeof blob !== "string") return undefined
  try {
    const key = dpapiUnwrap(Buffer.from(wrapped, "base64").subarray(5))
    const raw = Buffer.from(blob, "base64")
    const nonce = raw.subarray(3, 15)
    const body = raw.subarray(15)
    const decipher = createDecipheriv("aes-256-gcm", key, nonce)
    decipher.setAuthTag(body.subarray(body.length - 16))
    const plain = Buffer.concat([decipher.update(body.subarray(0, body.length - 16)), decipher.final()])
    const parsed = JSON.parse(plain.toString("utf8").replace(/^fcv3:/, ""))
    if (typeof parsed?.refreshToken !== "string") return undefined
    if (typeof parsed?.dpopNonce === "string" && parsed.dpopPrivateJwk?.x) {
      const url = `${auth}${TOKEN_PATH}`
      rememberNonce(url, parsed.dpopPrivateJwk, { headers: { get: (name) => name.toLowerCase() === "dpop-nonce" ? parsed.dpopNonce : undefined } }, nonces)
    }
    return { refreshToken: parsed.refreshToken, dpopPrivateJwk: parsed.dpopPrivateJwk }
  } catch {
    return undefined
  }
}

function dpapiUnwrap(blob) {
  const script = [
    "Add-Type -AssemblyName System.Security",
    `$bytes = [Convert]::FromBase64String('${blob.toString("base64")}')`,
    "$plain = [System.Security.Cryptography.ProtectedData]::Unprotect($bytes, $null, 'CurrentUser')",
    "[Convert]::ToBase64String($plain)",
  ].join(";")
  const out = execFileSync("powershell", ["-NoLogo", "-NoProfile", "-NonInteractive", "-Command", script], {
    encoding: "utf8",
    timeout: 15_000,
    windowsHide: true,
  })
  return Buffer.from(out.trim(), "base64")
}

/* ------------------------------------------------------------------ */
/* small helpers                                                       */
/* ------------------------------------------------------------------ */

// A browser sign-in is kept as {type:"oauth", access, refresh, expires, dpop};
// an imported one as {type:"api", key, metadata:{refresh, expires, dpop}}. Both
// shapes read the same way here.
function accessOf(account) {
  const value = account?.access ?? account?.key
  return typeof value === "string" ? value : ""
}

function refreshOf(account) {
  const value = account?.refresh ?? account?.metadata?.refresh
  return typeof value === "string" ? value : ""
}

function dpopOf(account) {
  return account?.dpop ?? account?.metadata?.dpop
}

function expiresOf(account) {
  const value = Number(account?.expires ?? account?.metadata?.expires ?? 0)
  return Number.isFinite(value) ? value : 0
}

function expiredSoon(account) {
  const expires = expiresOf(account)
  return expires > 0 && expires - Date.now() < 60_000
}

// A stable name for one account's concurrency slots, without putting a token
// in a map key or a log line. The DPoP key stays the same across renewals and
// is unique per sign-in, so it separates accounts that carry no id yet.
function accountSlotKey(account) {
  const id = account?.accountId ?? account?.metadata?.accountId ?? account?.email ?? account?.metadata?.email
  if (typeof id === "string" && id.trim() !== "") return `id:${id.trim().toLowerCase()}`
  const dpop = dpopOf(account)
  if (dpop?.x && dpop?.y) return `dpop:${createHash("sha256").update(`${dpop.x}.${dpop.y}`).digest("hex").slice(0, 24)}`
  const secret = refreshOf(account) || accessOf(account)
  return `secret:${createHash("sha256").update(secret).digest("hex").slice(0, 24)}`
}

function accountWith(account, tokens) {
  if (account?.type === "api") {
    return {
      ...account,
      key: tokens.access,
      metadata: {
        ...(account.metadata ?? {}),
        refresh: tokens.refresh || refreshOf(account),
        expires: tokens.expires,
      },
    }
  }
  return {
    ...account,
    access: tokens.access,
    refresh: tokens.refresh || refreshOf(account),
    expires: tokens.expires,
  }
}

function option(options, key) {
  if (!options || typeof options !== "object") return undefined
  const value = options[key]
  return typeof value === "string" && value.trim() !== "" ? value.trim() : undefined
}

function originOf(value) {
  if (typeof value !== "string") return undefined
  try {
    const url = new URL(value)
    if (url.protocol !== "https:" && url.protocol !== "http:") return undefined
    return url.origin
  } catch {
    return undefined
  }
}

function messageOf(error) {
  if (!error) return "未知错误"
  if (typeof error === "string") return error
  return error.message ?? String(error)
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms))
}

function combineSignals(...signals) {
  const valid = signals.filter(Boolean)
  if (valid.length === 0) return undefined
  if (valid.length === 1) return valid[0]
  return AbortSignal.any(valid)
}

function nonceOf(url, privateJwk, nonces) {
  if (!nonces || !privateJwk?.x) return undefined
  return nonces.get(`${new URL(url).origin}\0${privateJwk.x}`)
}

function rememberNonce(url, privateJwk, response, nonces) {
  const nonce = response?.headers?.get?.("DPoP-Nonce")
  if (!nonce || !nonces || !privateJwk?.x) return
  nonces.set(`${new URL(url).origin}\0${privateJwk.x}`, nonce)
}

async function nonceChallenge(response) {
  if (![400, 401].includes(response.status)) return false
  const challenge = response.headers.get("www-authenticate") ?? ""
  if (challenge.includes("use_dpop_nonce")) return true
  const body = await response.clone().json().catch(() => undefined)
  return body?.error === "invalid_dpop_proof" || body?.error === "use_dpop_nonce"
}

function nonceError(response, body) {
  if (![400, 401].includes(response.status)) return false
  if (body?.error === "use_dpop_nonce" || body?.error === "invalid_dpop_proof") return true
  return (response.headers.get("www-authenticate") ?? "").includes("use_dpop_nonce")
}

// The Date header is to the second, which is all a DPoP iat needs.
function responseSkew(response) {
  const server = Date.parse(response.headers.get("date") ?? "")
  if (!Number.isFinite(server)) return undefined
  return Math.round((server - Date.now()) / 1000) * 1000
}


// 手机/proot 下 Bun 取硬件信息可能失败，兜底一个稳定但弱质量的指纹
function machineIdentity() {
  try {
    return machineIdentityCore()
  } catch (error) {
    const seed = `freecode:machine-fingerprint:v${IDENTITY_VERSION}\0fallback\0${readFirst(["/etc/machine-id", "/var/lib/dbus/machine-id"])}\0${hostname()}`
    return Buffer.from(JSON.stringify({ v: IDENTITY_VERSION, f: sha256(seed), q: "weak", c: {} }), "utf8").toString("base64url")
  }
}
