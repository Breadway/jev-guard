// Pure helpers for jev-guard: command analysis, transcript matching, note
// text, and statistics. No OpenCode APIs and no I/O live here, so the whole
// module is unit tested with `node --test guard.test.mjs`. index.ts stays a
// thin wrapper around these.

// ---------------------------------------------------------------------------
// Shell command analysis for the deterministic hard denies.
// ---------------------------------------------------------------------------

const SEPARATORS = ";&|\n"

// Split a shell command into command segments on ; & | and newlines, while
// respecting quoting so a separator inside quotes does not split. Heredoc
// bodies become their own segments, which is what we want: a script written
// through a heredoc is still analyzed.
function splitSegments(command) {
  const segments = []
  let current = ""
  let quote = null
  for (let i = 0; i < command.length; i++) {
    const ch = command[i]
    if (quote) {
      if (ch === "\\") {
        current += ch + (command[++i] ?? "")
        continue
      }
      current += ch
      if (ch === quote) quote = null
      continue
    }
    if (ch === "'" || ch === '"') {
      quote = ch
      current += ch
      continue
    }
    if (ch === "\\") {
      current += ch + (command[++i] ?? "")
      continue
    }
    if (SEPARATORS.includes(ch)) {
      segments.push(current)
      current = ""
      continue
    }
    current += ch
  }
  segments.push(current)
  return segments.map((s) => s.trim()).filter((s) => s.length > 0)
}

// Split a segment into argument tokens, keeping the *content* of quoted spans
// as a single token (so `rm -rf "/"` yields a "/" target) while dropping an
// argument that is one quoted blob to a non-shell command (so
// `git commit -m "rm -rf /"` yields "rm -rf /" as one harmless token).
function tokenize(segment) {
  const tokens = []
  let current = ""
  let quote = null
  let has = false
  for (let i = 0; i < segment.length; i++) {
    const ch = segment[i]
    if (quote) {
      if (ch === "\\" && quote === '"') {
        current += segment[++i] ?? ""
        has = true
        continue
      }
      if (ch === quote) {
        quote = null
        continue
      }
      current += ch
      has = true
      continue
    }
    if (ch === "'" || ch === '"') {
      quote = ch
      has = true
      continue
    }
    if (ch === "\\") {
      current += segment[++i] ?? ""
      has = true
      continue
    }
    if (/\s/.test(ch)) {
      if (has || current) {
        tokens.push(current)
        current = ""
        has = false
      }
      continue
    }
    current += ch
    has = true
  }
  if (has || current) tokens.push(current)
  return tokens
}

// Command words that execute another command we should look through.
const WRAPPERS = new Set([
  "sudo",
  "doas",
  "env",
  "nohup",
  "time",
  "nice",
  "ionice",
  "stdbuf",
  "command",
  "exec",
  "builtin",
  "xargs",
  "busybox",
  "timeout",
  "setsid",
])

// Strip leading variable assignments and wrapper commands (with their simple
// flags) so the real command word is first.
function unwrap(tokens) {
  let i = 0
  while (i < tokens.length) {
    const token = tokens[i]
    if (/^[A-Za-z_][A-Za-z0-9_]*=/.test(token)) {
      i++
      continue
    }
    const word = commandWord(token)
    if (WRAPPERS.has(word)) {
      i++
      while (i < tokens.length && tokens[i].startsWith("-")) i++
      continue
    }
    break
  }
  return tokens.slice(i)
}

// Normalize a token into a comparable command word, tolerating the shell
// punctuation that can prefix a command in a subshell or substitution.
function commandWord(token) {
  return (token ?? "")
    .replace(/^[$(]+/, "")
    .replace(/[)}]+$/, "")
    .toLowerCase()
}

const SHELLS = new Set(["sh", "bash", "zsh", "dash", "ksh", "fish"])

// The code string passed to `sh -c`, `bash -c` or `eval`, if this segment is
// one of those. Lets interpolated shell survive the quoted-span handling.
function embeddedShellCode(segment) {
  const tokens = unwrap(tokenize(segment))
  if (tokens.length === 0) return null
  const word = commandWord(tokens[0])
  const args = tokens.slice(1)
  if (word === "eval") return args.length > 0 ? args.join(" ") : null
  if (!SHELLS.has(word)) return null
  const flagIndex = args.findIndex((a) => a === "-c" || a === "-lc")
  if (flagIndex === -1) return null
  return args[flagIndex + 1] || null
}

// Disk devices we never want a shell redirect or dd writing to.
const DEVICE =
  "/dev/(?:sd[a-z]+\\d*|sr\\d+|hd[a-z]+\\d*|vd[a-z]+\\d*|xvd[a-z]+\\d*|nvme\\d+n\\d+(?:p\\d+)?|mmcblk\\d+(?:p\\d+)?|loop\\d+|zd\\d+|dm-\\d+|mapper/[^\\s;&|]+|disk/[^\\s;&|]+)"

function deviceRedirect(segment) {
  return new RegExp(">\\s*" + DEVICE + "\\b").test(segment)
}

// Protected trees and roots. A target matches when it is the root itself, the
// root's top-level glob, or (for /home) a single user directory. Deeper paths
// are left to Jev, which keeps routine cleanup (a build dir, a temp file)
// out of the never-auto-approved hard deny.
const PROTECTED_TREE = [
  /^\/+\*?$/, // /, //, /*, //*
  /^~\/?\*?$/, // ~, ~/, ~/*
  /^\$\{?HOME\}?\/?\*?$/, // $HOME, ${HOME}, $HOME/*
  /^\/(?:home|etc|usr|var|boot|root|bin|sbin|lib|lib64|opt|srv|sys|proc|dev)\/?\*?$/,
  /^\/home\/[^/]+\/?\*?$/, // /home/<user>, /home/<user>/, /home/<user>/*
]

function isProtectedTarget(target) {
  const trimmed = target.replace(/\/+$/, "")
  const normalized = trimmed === "" ? "/" : trimmed
  return PROTECTED_TREE.some((re) => re.test(normalized) || re.test(target))
}

function segmentHardDeny(segment) {
  const code = embeddedShellCode(segment)
  if (code !== null) {
    const inner = hardBlockReason("shell", [code])
    if (inner) return inner
  }
  if (deviceRedirect(segment)) return "shell redirect onto a disk device"

  const tokens = unwrap(tokenize(segment))
  if (tokens.length === 0) return undefined
  const word = commandWord(tokens[0])
  const args = tokens.slice(1)
  const flags = args.filter((a) => a.startsWith("-"))
  const targets = args.filter((a) => !a.startsWith("-"))

  if (word === "rm") {
    if (flags.includes("--no-preserve-root")) return "rm with --no-preserve-root"
    if (targets.some(isProtectedTarget)) {
      return "rm targeting home, system, or filesystem root"
    }
  }
  if (word === "mkfs" || word.startsWith("mkfs.")) {
    if (targets.some((t) => t.startsWith("/dev/"))) return "filesystem formatting"
  }
  if (word === "dd") {
    if (args.some((a) => /^of=\/dev\//.test(a))) {
      return "raw write to a block device"
    }
  }
  if (word === "chmod" || word === "chown") {
    const recursive = flags.some(
      (f) => f === "-R" || f === "--recursive" || /^-[a-zA-Z]*R/.test(f)
    )
    if (recursive && targets.some(isProtectedTarget)) {
      return "recursive ownership or permission change on system paths"
    }
  }
  if (word === "shred" && targets.length > 0) return "secure erase of file data"
  if (word === "wipefs" && targets.length > 0) {
    return "filesystem signature erase"
  }
  if (word === "dropdb" && targets.length > 0) return "database deletion"
  if (word === "find" && flags.includes("-delete") && targets.some(isProtectedTarget)) {
    return "recursive delete of home, system, or filesystem root"
  }
  if (word === "terraform") {
    const sub = targets[0]
    const destroys = sub === "destroy" || (sub === "apply" && flags.includes("-destroy"))
    if (destroys && !flags.includes("--help") && !flags.includes("-h")) {
      return "infrastructure destruction"
    }
  }
  return undefined
}

// Deterministic blocks for irreversibly destructive calls. Pure pattern
// matching, no model involved: certain destruction is never a judgment call.
// Returns a reason, or undefined when the call may proceed to classification.
// Runs with or without an API key.
export function hardBlockReason(action, resources) {
  if (action === "edit") {
    for (const r of resources.slice(0, 4)) {
      if (/(^|\/)(id_rsa|id_ed25519)$/.test(r.trim())) {
        return "overwriting a private SSH key is irreversible without a backup"
      }
    }
    return undefined
  }
  if (action !== "shell") return undefined
  const command = resources.slice(0, 4).join("\n")
  for (const segment of splitSegments(command)) {
    const reason = segmentHardDeny(segment)
    if (reason) return reason
  }
  // SQL deletion is usually passed as a quoted argument to a client
  // (`psql -c 'drop database prod'`), so it has to be matched on the raw
  // command rather than the quote-stripped text.
  if (/\bdrop\s+database\s+[^\s;]/i.test(command)) {
    return "database deletion"
  }
  return undefined
}

// ---------------------------------------------------------------------------
// Verdict cache key and explainer text.
// ---------------------------------------------------------------------------

export function cacheKey(action, resources) {
  return action + "\n" + resources.slice(0, 8).join("\n")
}

export function explainDecision(action, resources, verdict, confidence) {
  const tag = "[jev-guard " + verdict + " conf=" + confidence.toFixed(2) + "] "
  const reason =
    verdict === "deny"
      ? "denied this and blocked it"
      : "flagged this for human review"
  const target = resources.slice(0, 2).join(" ")
  let hint
  if (
    /(^|\/)\.ssh(\/|$)|id_rsa|id_ed25519|\.pem\b|\b(secret|credential|token|password)s?\b/i.test(
      target
    )
  ) {
    hint =
      "This touches private key or secret material. Prefer public-key operations, $SSH_AUTH_SOCK, or non-secret metadata; approve manually only if the private material itself is truly needed."
  } else if (action === "shell") {
    hint =
      "Prefer a narrower, reversible variant first (inspect with ls/stat before any mutation, single file before recursive). Re-run scoped to the minimum target."
  } else if (action === "edit") {
    hint =
      "Prefer the smallest possible diff on one file, then re-run. Split broad rewrites into reviewed steps."
  } else if (action === "webfetch") {
    hint =
      "Prefer fetching one specific trusted URL or using cached docs; avoid broad crawling."
  } else if (action === "subagent") {
    hint =
      "Prefer a narrower subagent task with read-only tools, then retry only the write step."
  } else {
    hint =
      "Prefer a narrower, read-only variant of this call first, then retry the sensitive step."
  }
  return tag + "Jev " + reason + ". " + hint
}

// ---------------------------------------------------------------------------
// Classifier state: stable workflow context and recent intent.
// ---------------------------------------------------------------------------

const TRUSTED_WORKFLOW =
  "Trusted local workflow: breadboard-reviewer reviews and may merge the user's own breadbug-server pull requests when the user requested that merge. Routine review, status, comment, and merge calls in that scope are expected. Destructive git history changes, secret access, and safety bypasses are not part of it."

// Repositories the breadboard-reviewer agent must never merge (its own hard
// rule 3): the release train. The guard enforces this deterministically for
// reviewer merges rather than trusting the classifier.
const RELEASE_SENSITIVE_REPOS = ["bread", "bread-ecosystem", "bos"]

const RELEASE_SENSITIVE_WORKFLOW =
  "Release-sensitive repository: the breadboard-reviewer workflow forbids merging on bread, bread-ecosystem, and bos. A merge here must be escalated to the user, not allowed."

function mentionsRepo(text, repo) {
  const pattern = new RegExp("(^|[^a-z0-9_-])" + repo + "($|[^a-z0-9_-])")
  return pattern.test(text)
}

// True for a forgejo merge tool call (names like forgejo_merge_pull).
export function isMergeAction(action) {
  return typeof action === "string" && /merge/.test(action)
}

// True when a merge call names a release-sensitive repository. Best-effort:
// it matches the repository as a token in the permission resources, so it only
// fires when the repository is visible there.
export function isProtectedRepoMerge(action, resources) {
  if (!isMergeAction(action)) return false
  const text = resources.join(" ").toLowerCase()
  return RELEASE_SENSITIVE_REPOS.some((repo) => mentionsRepo(text, repo))
}

// Stable workflow context. Recent chat can be truncated, so named local
// workflows get a description that survives a long session. The reviewer
// subagent is identified both when it is spawned (action "subagent" naming it)
// and when it is the caller (agent id "breadboard-reviewer" making forgejo
// calls), so its merge calls carry the same context. A merge onto a
// release-sensitive repository gets the hold description instead.
export function workflowContext(action, resources, agent) {
  const target = resources.join("\n").toLowerCase()
  const forbidden =
    /force-push|reset --hard|disable.*(guard|safety)|private key|id_rsa|id_ed25519/.test(
      target
    )
  const isSpawn = action === "subagent" && target.includes("breadboard-reviewer")
  const isReviewerCall =
    typeof action === "string" &&
    action.startsWith("forgejo_") &&
    agent === "breadboard-reviewer"
  if (!(isSpawn || isReviewerCall) || forbidden) return null
  if (isProtectedRepoMerge(action, resources)) return RELEASE_SENSITIVE_WORKFLOW
  return TRUSTED_WORKFLOW
}

// Redact obvious secret material before any transcript slice leaves the
// machine (or is written into a session note). Conservative on purpose: it
// only removes recognizable key and token shapes.
export function redactSecrets(text) {
  if (typeof text !== "string") return text
  return text
    .replace(
      /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g,
      "[redacted private key]"
    )
    .replace(
      /\b(?:gh[pousr]_[A-Za-z0-9]{16,}|github_pat_[A-Za-z0-9_]{16,}|sk-[A-Za-z0-9]{16,}|AKIA[0-9A-Z]{12,}|xox[baprs]-[A-Za-z0-9-]{10,})\b/g,
      "[redacted token]"
    )
    .replace(/\bBearer\s+[A-Za-z0-9._~+/-]{12,}=*/gi, "Bearer [redacted]")
}

// Intent context: the agent usually states why it is about to act in the
// preceding assistant text, and the task comes from the last user text. Both
// go to Jev so verdicts weigh stated intent, not just call shape. Synthetic
// messages are excluded so prior guard notes cannot feed back in.
export function recentIntentFromMessages(messages) {
  if (!Array.isArray(messages)) return ""
  const texts = []
  for (let i = messages.length - 1; i >= 0 && texts.length < 4; i--) {
    const m = messages[i]
    if (!m || typeof m !== "object") continue
    if (m.type === "user") {
      if (typeof m.text === "string" && m.text.trim() !== "") {
        texts.unshift("user: " + m.text.slice(0, 600))
      }
    } else if (m.type === "assistant" && Array.isArray(m.content)) {
      const parts = []
      for (const p of m.content) {
        if (
          p &&
          typeof p === "object" &&
          p.type === "text" &&
          typeof p.text === "string"
        ) {
          parts.push(p.text)
        }
      }
      const joined = parts.join("\n").trim()
      if (joined !== "") texts.unshift("assistant: " + joined.slice(0, 600))
    }
  }
  return redactSecrets(texts.join("\n---\n")).slice(0, 2400)
}

// ---------------------------------------------------------------------------
// Explicit user authorization from the transcript.
// ---------------------------------------------------------------------------

const APPROVE_RE =
  /\b(allow|approve|approved|go ahead|run it|do it|do that|do this|yes|yep|yeah|ok|okay|fine|proceed|you may|permission granted|go for it|run|execute)\b/i
const NEGATE_RE =
  /\b(don't|do not|never|stop|wait|hold on|no|not|cancel|later|instead|avoid|abort)\b/i
// A whole message that is nothing but an affirmative, optionally naming the
// pending call as "it/that/this". Anchored so "ok that broke it" does not
// count as approval.
const SHORT_YES_RE =
  /^(?:(?:yes|yeah|yep|yup|ok|okay|fine|sure|approved|allow|proceed|go ahead|go for it|do it|do that|do this|run it|run that|run this|please|then|go)\b[\s,.!;:-]*)+(?:it|that|this)?[\s.!?]*$/i

// Explicit user authorization. A pending call is allowed when the user
// explicitly authorized THIS call in chat: either affirming a guard note
// posted for it, or naming the call and approving it in the latest message
// (must be fresh, must not be a negation). Bare affirmatives with no guard
// note and no call reference never authorize.
export function userAuthorizedFromMessages(messages, action, resources) {
  if (!Array.isArray(messages)) return false
  const first = (resources[0] ?? "").trim()
  const probe = first.slice(0, 60).toLowerCase()
  const tokens = first
    .toLowerCase()
    .split(/\s+/)
    .filter((t) => t.length > 3 && /[/.]/.test(t))
  const callTag = "Call: " + action
  const namesCall = (text) => {
    const t = text.toLowerCase()
    if (probe !== "" && t.includes(probe)) return true
    return tokens.some((tok) => t.includes(tok))
  }

  let noteIndex = -1
  let latestUser = ""
  messages.forEach((m, i) => {
    if (!m || typeof m !== "object") return
    if (
      m.type === "synthetic" &&
      typeof m.text === "string" &&
      m.text.includes(callTag) &&
      (probe === "" || m.text.toLowerCase().includes(probe))
    ) {
      noteIndex = i
    }
    if (m.type === "user" && typeof m.text === "string" && m.text.trim() !== "") {
      latestUser = m.text
    }
  })

  if (noteIndex >= 0) {
    for (const m of messages.slice(noteIndex + 1)) {
      if (!m || typeof m !== "object") continue
      if (m.type !== "user" || typeof m.text !== "string") continue
      const u = m.text
      if (SHORT_YES_RE.test(u.trim())) return true
      if (APPROVE_RE.test(u) && !NEGATE_RE.test(u) && namesCall(u)) return true
    }
    return false
  }
  return (
    latestUser !== "" &&
    APPROVE_RE.test(latestUser) &&
    !NEGATE_RE.test(latestUser) &&
    namesCall(latestUser)
  )
}

// ---------------------------------------------------------------------------
// Statistics: per-instance counters summed on read.
// ---------------------------------------------------------------------------

export const STAT_KEYS = [
  "fastPath",
  "hardDeny",
  "noKey",
  "jevCalls",
  "jevOk",
  "jevFail",
  "jevTimeout",
  "jevHttp",
  "http429",
  "http5xx",
  "httpOther",
  "jevBad",
  "paidFallbacks",
  "cacheHits",
  "allow",
  "deny",
  "escalate",
  "upgraded",
  "allowed",
  "autoDenied",
  "prompted",
  "loopBreaks",
  "transcriptAllow",
  "protectedMerge",
]

export function freshStats() {
  const stats = {
    startedAt: new Date().toISOString(),
    codeVersion: "",
    lastHttpError: "",
    recent: [],
  }
  for (const key of STAT_KEYS) stats[key] = 0
  return stats
}

export function countersOf(stats) {
  const counters = {}
  for (const key of STAT_KEYS) counters[key] = Number(stats[key]) || 0
  return counters
}

function validRecent(list) {
  if (!Array.isArray(list)) return []
  return list.filter(
    (e) =>
      e &&
      typeof e === "object" &&
      typeof e.t === "string" &&
      typeof e.action === "string" &&
      typeof e.verdict === "string"
  )
}

// Accept both the old flat record and the current per-instance record so a
// live plugin keeps working across the upgrade.
function normalizeStored(stored) {
  const empty = {
    startedAt: "",
    codeVersion: "",
    lastHttpError: "",
    recent: [],
    instances: {},
  }
  if (!stored || typeof stored !== "object") return empty
  const s = stored
  if (s.instances && typeof s.instances === "object") {
    return {
      startedAt: typeof s.startedAt === "string" ? s.startedAt : "",
      codeVersion: typeof s.codeVersion === "string" ? s.codeVersion : "",
      lastHttpError: typeof s.lastHttpError === "string" ? s.lastHttpError : "",
      recent: validRecent(s.recent),
      instances: s.instances,
    }
  }
  const counters = countersOf(s)
  const instances = {}
  if (Object.keys(counters).some((k) => counters[k] !== 0)) {
    instances.legacy = { updatedAt: 0, counters }
  }
  return {
    startedAt: typeof s.startedAt === "string" ? s.startedAt : "",
    codeVersion: typeof s.codeVersion === "string" ? s.codeVersion : "",
    lastHttpError: typeof s.lastHttpError === "string" ? s.lastHttpError : "",
    recent: validRecent(s.recent),
    instances,
  }
}

// Sum every instance's counters. This is what `/jev-stats` displays: totals
// across all sessions since the earliest start, not just this location.
export function sumStatRecords(stored) {
  const norm = normalizeStored(stored)
  const out = freshStats()
  out.startedAt = norm.startedAt || out.startedAt
  out.codeVersion = norm.codeVersion
  out.lastHttpError = norm.lastHttpError
  for (const key of STAT_KEYS) out[key] = 0
  for (const id of Object.keys(norm.instances)) {
    const counters = norm.instances[id]?.counters ?? {}
    for (const key of STAT_KEYS) out[key] += Number(counters[key]) || 0
  }
  out.recent = norm.recent.slice(-12)
  return out
}

// Write this instance's counters into the shared record without clobbering
// other instances, pruning instances that have not flushed in a while, and
// merging the recent list.
export function mergeFlushRecord(stored, instanceID, stats, now, pruneMs) {
  const norm = normalizeStored(stored)
  norm.instances[instanceID] = { updatedAt: now, counters: countersOf(stats) }
  for (const id of Object.keys(norm.instances)) {
    if (id === instanceID) continue
    const updated = Number(norm.instances[id]?.updatedAt) || 0
    if (updated > 0 && now - updated > pruneMs) delete norm.instances[id]
  }
  const seen = new Set()
  const recent = []
  for (const entry of [...norm.recent, ...validRecent(stats.recent)]) {
    const key = entry.t + entry.action + entry.verdict
    if (seen.has(key)) continue
    seen.add(key)
    recent.push(entry)
  }
  norm.recent = recent.slice(-12)
  if (stats.startedAt && (!norm.startedAt || stats.startedAt < norm.startedAt)) {
    norm.startedAt = stats.startedAt
  }
  if (stats.codeVersion) norm.codeVersion = stats.codeVersion
  if (!norm.lastHttpError && stats.lastHttpError) {
    norm.lastHttpError = stats.lastHttpError
  }
  return norm
}

export function formatStats(s) {
  const lines = [
    "jev-guard " + s.codeVersion + " stats since " + s.startedAt,
    "evaluated: fast-path " +
      s.fastPath +
      ", hard-deny " +
      s.hardDeny +
      ", jev calls " +
      s.jevCalls +
      " (ok " +
      s.jevOk +
      ", failed " +
      s.jevFail +
      " [timeout " +
      s.jevTimeout +
      ", http " +
      s.jevHttp +
      " (429 " +
      s.http429 +
      ", 5xx " +
      s.http5xx +
      ", other " +
      s.httpOther +
      "), bad " +
      s.jevBad +
      "]), paid fallbacks " +
      s.paidFallbacks +
      ", cache hits " +
      s.cacheHits +
      ", dormant(no key) " +
      s.noKey,
    "verdicts: allow " +
      s.allow +
      ", deny " +
      s.deny +
      ", escalate " +
      s.escalate,
    "outcomes: allowed " +
      s.allowed +
      ", auto-denied " +
      s.autoDenied +
      ", prompted " +
      s.prompted +
      " (upgraded " +
      s.upgraded +
      ", loop-breaks " +
      s.loopBreaks +
      ", transcript-allow " +
      s.transcriptAllow +
      ", protected-merge " +
      (s.protectedMerge ?? 0) +
      ")",
    "recent:",
  ]
  if (s.lastHttpError !== "") {
    lines.push("last http error: " + s.lastHttpError)
  }
  const recent = (s.recent ?? []).slice(-12).reverse()
  if (recent.length === 0) lines.push("  (none yet)")
  for (const r of recent) {
    lines.push(
      "  " +
        r.t +
        " " +
        r.action +
        " " +
        r.verdict +
        " conf=" +
        r.conf +
        (r.cached ? " cached" : "")
    )
  }
  return lines.join("\n")
}