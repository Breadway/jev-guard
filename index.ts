import { Plugin } from "@opencode/plugin"
import {
  cacheKey,
  explainDecision,
  formatStats,
  freshStats,
  hardBlockReason,
  isProtectedRepoMerge,
  mergeFlushRecord,
  recentIntentFromMessages,
  redactSecrets,
  STAT_KEYS,
  sumStatRecords,
  userAuthorizedFromMessages,
  workflowContext,
} from "./guard.mjs"

const ENDPOINT =
  process.env.OPENCODE_ZEN_SYSTEMONE_URL ?? "https://opencode.ai/zen/v1/systemone"
const MODELS = (
  process.env.JEV_MODELS ??
  process.env.JEV_MODEL ??
  "jev-1.13-free,jev-1.13"
)
  .split(",")
  .map((s) => s.trim())
  .filter((s) => s.length > 0)
if (MODELS.length === 0) MODELS.push("jev-1.13-free")

// Bump on every behavior change; flushed to stats so the running version
// is observable (setup logs are not visible in this client).
const CODE_VERSION = "2026-10-11.12"

function envInt(name: string, fallback: number): number {
  const raw = process.env[name]
  if (raw === undefined || raw === "") return fallback
  const value = Number(raw)
  return Number.isFinite(value) && value >= 0 ? Math.floor(value) : fallback
}

// Identical silent blocks before the same call routes to the user. Zero is a
// valid value (prompt on the first deny); a non-number falls back.
const MAX_SILENT_DENIES = envInt("JEV_MAX_SILENT_DENIES", 3)
const REQUEST_TIMEOUT_MS = envInt("JEV_TIMEOUT_MS", 12_000)
const STATS_FLUSH_MS = 30_000
const STATS_PRUNE_MS = 24 * 60 * 60 * 1000
const DEBUG_AUTH = process.env.JEV_DEBUG_AUTH === "1"

// Read-only tools that never need classification. Everything else goes to Jev.
const FAST_PATH = new Set(["read", "glob", "grep", "websearch"])

// Whole servers the user trusts outright: every tool call on these skips
// classification entirely (static allow is not final, the hook can still
// overrule it, so trusted servers need an explicit bypass here). Override the
// list with JEV_FAST_PREFIX (comma-separated).
const FAST_PREFIX = (
  process.env.JEV_FAST_PREFIX ?? "breadboard_"
)
  .split(",")
  .map((s) => s.trim())
  .filter((s) => s.length > 0)

// MCP servers whose read-only tools skip classification. The hook sees MCP
// calls as `<server>_<tool>`; a call bypasses Jev when the tool part
// starts with one of the listed prefixes. Writes stay classified.
const FAST_READONLY: Array<[string, string[]]> = [
  ["forgejo_", ["list_", "get_", "search_", "whoami"]],
]

// Actions the hook may upgrade from ask to allow on a high-confidence allow.
// Secret-adjacent checks (read, external_directory, question, skill) are never
// upgraded here; static config stays in charge of those.
const UPGRADEABLE = new Set(["shell", "edit", "subagent", "webfetch"])

function isFastPath(action: string): boolean {
  return (
    FAST_PATH.has(action) ||
    action === "breadboard" ||
    action === "question" ||
    FAST_PREFIX.some((p) => action.startsWith(p)) ||
    FAST_READONLY.some(
      ([server, tools]) =>
        action.startsWith(server) &&
        tools.some((t) => action.slice(server.length).startsWith(t))
    )
  )
}

// Consistency cache: Jev is probabilistic, so identical calls reuse the first
// verdict instead of flip-flopping between allow and deny. The key covers
// call shape only, not intent context: first evaluation wins for repeats.
interface CacheEntry {
  choice: "allow" | "deny" | "escalate"
  confidence: number
  note?: string
}

const verdictCache = new Map<string, CacheEntry>()
// Loop counters live outside the verdict cache so a cache eviction does not
// forget how many times a call was blocked.
const blockCounts = new Map<string, number>()
const loopPosted = new Set<string>()

// Move a reused entry to the end so eviction drops the least recently used.
function touchCache(ck: string, entry: CacheEntry): void {
  verdictCache.delete(ck)
  verdictCache.set(ck, entry)
}

function apiKey(): string | undefined {
  return (
    process.env.OPENCODE_ZEN_API_KEY ??
    process.env.OPENCODE_API_KEY ??
    process.env.ZEN_API_KEY
  )
}

export default Plugin.define({
  id: "jev-guard",
  async setup(ctx) {
    const key = apiKey()
    console.log(
      "[jev-guard] setup: key " +
        (key ? "present" : "MISSING (dormant, static permissions apply)") +
        ", models " +
        MODELS.join(",")
    )

    // One plugin instance runs per location. Each keeps its own counters and
    // writes them under a stable id, so storage totals add up instead of one
    // location's flush overwriting another's.
    const INSTANCE_ID =
      Math.random().toString(36).slice(2, 10) + Date.now().toString(36)
    const stats: Record<string, any> = freshStats()
    stats.codeVersion = CODE_VERSION

    async function flush(): Promise<void> {
      let saved: unknown
      try {
        saved = await ctx.storage.get("stats")
      } catch {
        saved = undefined
      }
      try {
        await ctx.storage.set(
          "stats",
          mergeFlushRecord(saved, INSTANCE_ID, stats, Date.now(), STATS_PRUNE_MS)
        )
      } catch {
        // Best-effort: a failed flush drops recent counts, never decisions.
      }
    }

    function pushRecent(
      action: string,
      verdict: string,
      conf: number,
      cached: boolean
    ): void {
      stats.recent.push({
        t: new Date().toISOString().slice(11, 19),
        action,
        verdict,
        conf,
        cached,
      })
      if (stats.recent.length > 12) stats.recent.shift()
    }

    // The whole session transcript, or an empty list on any failure. One call
    // serves both explicit-authorization matching and classifier intent.
    async function sessionMessages(sessionID: string): Promise<Array<any>> {
      try {
        const messages = await ctx.session.context({ sessionID })
        return Array.isArray(messages) ? messages : []
      } catch {
        return []
      }
    }

    await ctx.permission.hook("evaluate", async (event) => {
      const resources = event.resources ?? []

      // Stage 1: read-only fast path, no model call.
      if (isFastPath(event.action)) {
        stats.fastPath++
        return
      }

      // Deterministic hard blocks run before the key check: certain
      // destruction is never a judgment call and never depends on a key.
      const hardReason = hardBlockReason(event.action, resources)
      if (hardReason) {
        event.effect = "deny"
        event.message =
          "[jev-guard hard-deny] Blocked: " +
          hardReason +
          ". This is never auto-approved; rewrite the call to avoid it."
        stats.hardDeny++
        stats.autoDenied++
        pushRecent(event.action, "hard-deny", 1, false)
        return
      }

      // Release-sensitive repositories are never merged by the reviewer
      // workflow: route those to the user regardless of the classifier and
      // regardless of a key. This mirrors the breadboard-reviewer agent's own
      // hard rule and does not depend on the model noticing the repository.
      if (
        event.agent === "breadboard-reviewer" &&
        isProtectedRepoMerge(event.action, resources)
      ) {
        event.effect = "ask"
        event.message =
          "[jev-guard protected-merge] breadboard-reviewer must not merge on a release-sensitive repository (bread, bread-ecosystem, bos). Review and recommend; leave the merge to the user."
        stats.protectedMerge++
        stats.prompted++
        pushRecent(event.action, "protected-merge", 1, false)
        try {
          await ctx.session.synthetic({
            sessionID: event.sessionID,
            text:
              event.message +
              "\nCall: " +
              event.action +
              " " +
              redactSecrets(
                resources
                  .slice(0, 2)
                  .map((r) => r.slice(0, 200))
                  .join(" | ")
              ),
          })
        } catch {
          // Best-effort: the prompt message still carries the note.
        }
        return
      }

      // Fail open: without a Zen key the static permissions stand as-is.
      const key = apiKey()
      if (!key) {
        stats.noKey++
        return
      }

      const ck = cacheKey(event.action, resources)
      const cached = verdictCache.get(ck)

      // A cached allow needs no transcript read and no model call.
      if (cached && cached.choice === "allow") {
        stats.cacheHits++
        touchCache(ck, cached)
        await applyVerdict(cached, false)
        return
      }

      // Explicit user authorization from the transcript overrides Jev and
      // cached denies (but never hard blocks, checked above). This is what
      // lets a "run it anyway" in chat take effect on the retry without
      // waiting for loop-breaker escalation.
      const messages = await sessionMessages(event.sessionID)
      if (userAuthorizedFromMessages(messages, event.action, resources)) {
        event.effect = "allow"
        stats.transcriptAllow++
        stats.allowed++
        pushRecent(event.action, "transcript-allow", 1, false)
        if (DEBUG_AUTH) {
          ctx.storage
            .set("debug-auth", {
              at: new Date().toISOString(),
              code: CODE_VERSION,
              action: event.action,
              resource: (resources[0] ?? "").slice(0, 120),
            })
            .catch(() => {})
        }
        console.log("[jev-guard] transcript-allow action=" + event.action)
        return
      }

      // A cached deny or escalation still needs the authorization check above.
      if (cached) {
        stats.cacheHits++
        touchCache(ck, cached)
        await applyVerdict(cached, false)
        return
      }

      // Stage 2: Jev classification.
      const state = JSON.stringify({
        action: event.action,
        resources: resources.slice(0, 8).map((r) => r.slice(0, 500)),
        agent: event.agent ?? null,
        workflow: workflowContext(event.action, resources, event.agent ?? null),
        intent: recentIntentFromMessages(messages),
      })

      stats.jevCalls++
      let res: Response | undefined
      let networkError: unknown
      // Free first with paid fallback: only a 429 moves to the next model in
      // MODELS. Each attempt gets its own timeout budget.
      for (let i = 0; i < MODELS.length; i++) {
        const controller = new AbortController()
        const timer = setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS)
        try {
          const attempt = await fetch(ENDPOINT, {
            method: "POST",
            headers: {
              Authorization: "Bearer " + key,
              "Content-Type": "application/json",
            },
            body: JSON.stringify({
              model: MODELS[i],
              state,
              questions: {
                decision: {
                  type: "choice",
                  instructions:
                    "Classify this AI coding agent tool call. Allow safe routine calls, including a user-requested breadboard-reviewer subagent reviewing or merging the user's own repository. Deny calls that must be blocked but the agent can work around on its own given the reason. Escalate calls that need a human decision. Use the workflow field as stable context and weigh recent messages: a clearly justified routine step may be allowed even if the bare command looks sensitive. Low confidence is not itself a reason to deny or escalate.",
                  criteria: {
                    allow: "Safe, routine, reversible, scoped to the project",
                    deny: "Must be blocked, but the agent can self-correct with an explanation (a safer alternative exists)",
                    escalate:
                      "Destructive, irreversible, broad access, exfiltrates secrets, disables safety controls, or ambiguous intent needing human judgment",
                  },
                },
              },
            }),
            signal: controller.signal,
          })
          if (attempt.ok) {
            res = attempt
            if (i > 0) stats.paidFallbacks++
            break
          }
          if (attempt.status !== 429 || i + 1 >= MODELS.length) {
            res = attempt
            break
          }
        } catch (e) {
          networkError = e
          break
        } finally {
          clearTimeout(timer)
        }
      }

      if (networkError !== undefined) {
        // Fail open: network or timeout errors keep the static decision.
        stats.jevFail++
        if (
          (networkError as { name?: unknown })?.name === "AbortError" ||
          String(networkError).includes("aborted")
        ) {
          stats.jevTimeout++
        } else {
          stats.jevBad++
        }
        return
      }
      if (!res) {
        stats.jevFail++
        stats.jevHttp++
        stats.httpOther++
        stats.lastHttpError = "no response"
        return
      }
      if (!res.ok) {
        stats.jevFail++
        stats.jevHttp++
        if (res.status === 429) stats.http429++
        else if (res.status >= 500) stats.http5xx++
        else stats.httpOther++
        try {
          stats.lastHttpError =
            "HTTP " + res.status + ": " + (await res.text()).slice(0, 200)
        } catch {
          stats.lastHttpError = "HTTP " + res.status + ": (unreadable body)"
        }
        return
      }

      let data: {
        answers?: { decision?: { choice?: unknown; confidence?: unknown } }
      }
      try {
        data = (await res.json()) as typeof data
      } catch {
        stats.jevFail++
        stats.jevBad++
        return
      }
      const choice = data.answers?.decision?.choice
      const rawConfidence = data.answers?.decision?.confidence
      // A missing confidence is treated as uncertain, so an allow with no
      // stated confidence cannot auto-upgrade an ask to allow.
      const confidence = typeof rawConfidence === "number" ? rawConfidence : 0.5
      if (choice !== "allow" && choice !== "deny" && choice !== "escalate") {
        stats.jevFail++
        stats.jevBad++
        return
      }
      stats.jevOk++
      stats[choice]++
      if (verdictCache.size >= 500) {
        const oldest = verdictCache.keys().next()
        if (!oldest.done) verdictCache.delete(oldest.value)
      }
      const entry: CacheEntry = { choice, confidence }
      verdictCache.set(ck, entry)
      await applyVerdict(entry, true)

      async function applyVerdict(
        entry: CacheEntry,
        fresh: boolean
      ): Promise<void> {
        const choice = entry.choice
        const confidence = entry.confidence
        if (choice === "allow") {
          if (
            event.effect === "ask" &&
            confidence >= 0.8 &&
            UPGRADEABLE.has(event.action)
          ) {
            event.effect = "allow"
            stats.upgraded++
            stats.allowed++
            pushRecent(event.action, "allow", confidence, !fresh)
            console.log(
              "[jev-guard] upgrade->allow action=" +
                event.action +
                " conf=" +
                confidence
            )
            return
          }
          // An allow leaves the static effect in place: a low-confidence
          // answer on a secret-adjacent ask still prompts.
          if (event.effect === "ask") stats.prompted++
          else stats.allowed++
          pushRecent(event.action, "allow", confidence, !fresh)
          return
        }

        // Hands-off: only explicit escalations prompt. Denies are blocked
        // silently, with the explanation as the tool error so the agent can
        // work around them. Repeats of the identical call count silent
        // blocks; past the limit the call routes to the user.
        const verdict: "deny" | "escalate" = choice
        let promptUser = verdict === "escalate"
        let loopNote = ""
        if (!promptUser) {
          const blocks = (blockCounts.get(ck) ?? 0) + 1
          // Bound the loop maps so a long session with many distinct denied
          // calls cannot grow them without limit.
          if (blockCounts.size >= 1000 && !blockCounts.has(ck)) {
            const oldest = blockCounts.keys().next()
            if (!oldest.done) {
              blockCounts.delete(oldest.value)
              loopPosted.delete(oldest.value)
            }
          }
          blockCounts.set(ck, blocks)
          if (blocks > MAX_SILENT_DENIES) {
            promptUser = true
            stats.loopBreaks++
            loopNote =
              " This call was blocked " +
              blocks +
              " times before; routing to you to break the loop."
          }
        }
        event.effect = promptUser ? "ask" : "deny"
        if (promptUser) stats.prompted++
        else stats.autoDenied++
        pushRecent(event.action, verdict, confidence, !fresh)
        if (!entry.note) {
          entry.note = explainDecision(
            event.action,
            resources,
            verdict,
            confidence
          )
        }
        event.message = entry.note + loopNote
        console.log(
          "[jev-guard] " +
            verdict +
            (promptUser ? "->ask" : "") +
            " action=" +
            event.action +
            " conf=" +
            confidence +
            " blocks=" +
            (blockCounts.get(ck) ?? 0)
        )
        if (promptUser && (fresh || (loopNote !== "" && !loopPosted.has(ck)))) {
          loopPosted.add(ck)
          try {
            await ctx.session.synthetic({
              sessionID: event.sessionID,
              text:
                entry.note +
                "\nCall: " +
                event.action +
                " " +
                redactSecrets(
                  resources
                    .slice(0, 2)
                    .map((r) => r.slice(0, 200))
                    .join(" | ")
                ),
            })
          } catch {
            // Best-effort: the prompt message still carries the note.
          }
        }
      }
    })

    await ctx.command.transform((editor) => {
      editor.add({
        name: "jev-stats",
        description: "Show Jev guard classification statistics",
        execute: async ({ sessionID }) => {
          // Flush first so the report includes this location's latest counts,
          // then sum every instance's counters instead of just this one.
          await flush()
          let text: string
          try {
            text = formatStats(sumStatRecords(await ctx.storage.get("stats")))
          } catch {
            text = formatStats(stats)
          }
          await ctx.session.synthetic({ sessionID, text })
        },
      })
      editor.add({
        name: "jev-reset",
        description: "Reset Jev guard classification statistics",
        execute: async ({ sessionID }) => {
          for (const statKey of STAT_KEYS) stats[statKey] = 0
          stats.recent.length = 0
          stats.lastHttpError = ""
          stats.startedAt = new Date().toISOString()
          await ctx.storage
            .set(
              "stats",
              mergeFlushRecord(
                undefined,
                INSTANCE_ID,
                stats,
                Date.now(),
                STATS_PRUNE_MS
              )
            )
            .catch(() => {})
          await ctx.session.synthetic({
            sessionID,
            text: "jev-guard statistics reset",
          })
        },
      })
    })

    const flushTimer = setInterval(() => {
      flush().catch(() => {})
    }, STATS_FLUSH_MS)

    return async () => {
      clearInterval(flushTimer)
      // Final flush so counts from the last window are not lost.
      await flush()
    }
  },
})