# jev-guard

Two-stage tool-use classification for OpenCode: Jev returns one of three
verdicts per tool call.

1. Fast path: read-only tools (`read`, `glob`, `grep`, `websearch`) and
   `question` prompts skip classification entirely, as do the read-only
   tools of MCP servers listed in `FAST_READONLY` (currently every
   `forgejo_` tool prefixed `list_`, `get_`, `search_` plus `whoami`).
   `forgejo_` writes (`create_`, `edit_`, `merge_`, `comment_`) still go
   to Jev.
2. Classifier: every other tool call (`shell`, `edit`, `subagent`,
   `webfetch`, MCP tools, ...) is sent to Jev 1.13 Free via OpenCode Zen.
   The `state` carries the action, up to 8 resource strings, the agent
   ID, a stable trusted-workflow description when one matches, and
   recent intent (last user + assistant texts, capped). File
   contents, secrets, and identity are never sent. Note this means
   transcript slices go to Zen alongside each classified call.

## Hard denies

Checked before the API-key check (so they hold even without a key),
without any model, and never prompting, caching, or counting toward the
deny loop. Commands are split into shell segments on unquoted `;`, `&`,
`|`, and newlines, then each segment's command word and arguments are
analyzed, so a quoted argument to another program is not mistaken for a
shell action, while `sh -c`/`bash -c`/`eval` code still is. Covered:

- `rm` with `--no-preserve-root`, or targeting `/`, `~`, `$HOME`,
  `/home`, `/etc`, `/usr`, `/var`, `/boot`, `/root`, and friends, their
  top-level globs, or a single `/home/<user>` tree (quoted or not).
  Deeper paths under those trees are left to Jev, so routine cleanup
  (a build directory, a temp file) is not a never-auto-approved block.
- `mkfs` on a device, `dd of=/dev/...`, and shell redirects onto disk
  devices (`sd*`, `nvme*p*`, `mmcblk*p*`, `vd*`, `xvd*`, `loop*`,
  `/dev/disk/*`, `/dev/mapper/*`, ...).
- Recursive `chmod`/`chown` on `/`, `/home`, `/etc`, `/usr`, and the
  other system trees.
- `shred`/`wipefs`/`dropdb` with a real target (option flags no longer
  let these slip through), `DROP DATABASE`, `terraform destroy` (and
  `apply -destroy`), `find ... -delete` on a protected tree, and
  overwriting `id_rsa`/`id_ed25519` via `edit`.

`--help`/`-h` invocations of the erase and database tools are not
blocked. Message prefix: `[jev-guard hard-deny]`.

## Verdicts

- `allow`: the call proceeds, no prompt. On a static `ask` it is
  upgraded to allow only for `UPGRADEABLE` actions at confidence >= 0.8.
- `deny`: blocked silently with no prompt to you; the explainer text
  goes to the agent as the tool error so it can work around it on its
  own. An allow with a low confidence still leaves a secret-adjacent
  `ask` as a prompt; confidence never turns an allow into a block.
- `escalate`: routes to you. The explainer text shows in the approval
  prompt (where the client renders it) and as a session message.

Hands-off by design: you are only prompted on explicit `escalate`, or
when the identical call is silently blocked more than
`JEV_MAX_SILENT_DENIES` times in a row (default 3, `0` prompts on the
first block). That repeat escalation breaks denial loops: the agent
cannot spin on a block without you seeing it. Loop counters live
outside the verdict cache, so a cache eviction does not forget them.
The loop notice is posted once per call.

## Setup

1. Sign in at https://opencode.ai/auth, add billing details, copy your key.
2. Export it before the OpenCode server starts:

```sh
export OPENCODE_ZEN_API_KEY="..."
opencode service restart
```

`OPENCODE_API_KEY` or `ZEN_API_KEY` also work. Without a key the plugin
loads but does nothing except the hard denies: static `permissions` in
`opencode.json` stand as-is (fail open).

## Behavior notes

- An explicit configured `deny` never reaches the hook. OpenCode treats it
  as final.
- Verdict cache: per action+resource (cap 500, least-recently-used
  eviction), so repeats are consistent and skip the extra Jev call. The
  cached explanation is reused and no repeat session message is posted.
  Cache clears on service restart. A cached `allow` short-circuits before
  any transcript read; a cached `deny`/`escalate` still runs the
  authorization check.
- Delivery note: this TUI does not render the prompt `message` field
  (verified Oct 2026, client v2.0.22), so each fresh Jev review also posts
  the verdict as a session message via `ctx.session.synthetic`. You see it
  in the transcript and the agent gets workaround context on reject.
- Every Jev-driven note carries a `[jev-guard <verdict> conf=<n>]`
  prefix plus the explainer text, so you can tell it came from the
  classifier and how sure it was.
- Note text: deterministic static guidance (verdict, confidence, and
  a workaround hint per action). Plugin-side LLM generation was tried
  with six models and fails in this environment (free-tier refusals,
  unresolvable refs, hangs), so no model call is made for notes. Only
  the Jev verdict call itself uses the network.
- Transcript slices sent to Zen as `intent`, and the command shown in a
  guard note, are passed through a conservative secret redactor (private
  key blocks, GitHub/Slack/OpenAI-style tokens, `Bearer` values). This is
  **defence in depth, not a guarantee**: a secret in a shape the redactor
  does not recognise passes through, so anything a classified call touches
  should be assumed to reach Zen (`e2e.test.mjs` pins this limitation).
- Network errors, timeouts (`JEV_TIMEOUT_MS`, default 12s), and
  unparseable answers fail open. Each model attempt gets its own timeout
  budget, so a slow free call does not starve the paid retry.
- A missing confidence is treated as 0.5, not 1, so an answer with no
  stated confidence cannot auto-upgrade an ask to allow.
- To run fail-closed later, flip static `shell`/`edit` rules to `ask` and
  let high-confidence Jev answers auto-allow them.
- Classifier models: `JEV_MODELS` comma-separated chain, tried in
  order (default `jev-1.13-free,jev-1.13`). Only a 429 moves to the next
  model, so paid spend happens solely under free-tier throttling.
  `JEV_MODEL` sets a single model. Endpoint override:
  `OPENCODE_ZEN_SYSTEMONE_URL`.

## Statistics

One plugin instance runs per location. Each keeps its own counters under a
stable instance id and writes them into a shared record, so totals **add
up** across locations instead of one flush overwriting another (the old
max-merge both undercounted and blended derived counters). `/jev-stats`
flushes the current instance, then sums every instance's counters, so it
covers every session since the earliest start. Instances that have not
flushed in 24 hours are pruned. Best-effort: a crash between flushes (30s)
can drop recent counts, never decisions; the plugin also flushes once on
dispose. `/jev-stats` shows totals, verdict/outcome breakdowns with the
failure split (timeout vs HTTP 429/5xx/other vs bad response), paid
fallbacks, and recent decisions. `/jev-reset` zeroes the counters.

## Explicit user authorization

A pending call is allowed when you explicitly authorized THIS call in
chat. Two shapes count:

- Affirm a guard note posted for it: a message that is nothing but an
  affirmative, optionally with `it`/`that`/`this` ("do that", "yes", "go
  ahead"), or an approver that also names the call. A message that merely
  contains an approve word and a pronoun ("ok that broke it") does not
  count.
- Name the call and approve it in your latest message ("run `wc -c
  ~/.ssh/id_rsa`"), with no negation ("don't run ..." does not authorize).

Authorization overrides Jev verdicts and cached denies, but never hard
denies. Counted as `transcript-allow` in stats.

## Trusted servers

`FAST_PREFIX` lists whole MCP servers that skip classification entirely
(currently `breadboard_`, override with `JEV_FAST_PREFIX`). Static `allow`
is not final (the hook can overrule it), so trusted servers need this
explicit bypass. Reads and comments go on the plain fast path.

`FAST_READONLY` is the per-tool variant for servers that mix reads and
writes: `[server prefix, allowed tool prefixes]`, matched against the
part of the action after the server prefix. Reads skip Jev; every write
on that server is still classified.

The `breadboard-reviewer` subagent carries the trusted-workflow context
both when it is spawned and when it makes `forgejo_` calls itself, so its
merge calls are weighed in scope.

### Reviewer merges on release-sensitive repositories

The reviewer's own hard rule is that it never merges `bread`,
`bread-ecosystem`, or `bos`. The guard enforces this deterministically:
a `breadboard-reviewer` merge call whose resources name one of those
repositories is routed to the user (`[jev-guard protected-merge]`) without
asking the classifier at all, regardless of the key. Detection is
best-effort: it matches the repository as a token in the permission
resources, so it only fires when the repository name is visible there.
Merges on ordinary repositories are classified with the trusted-workflow
context as usual, and reviewer reads stay on the fast path.

## Tests

- `guard.mjs` holds the pure logic (command analysis, transcript matching,
  note text, statistics); `guard.test.mjs` covers the hard-deny bypasses
  and false-positive classes, the authorization matcher, the protected-repo
  rules, and the additive stats merge.
- `e2e.test.mjs` loads `index.ts` under Node type stripping and drives the
  real `evaluate` hook with mocked OpenCode APIs and a mocked Jev. It pins
  the security properties: an ordinary conversational "yes" cannot
  authorise a sensitive or unrelated call, a "yes" under a guard note for a
  different call does not authorise, a "yes" under a note for the exact
  call does, and reviewer merges obey the release-sensitive repository
  rules. It also pins that redaction is best-effort by asserting a value in
  no recognised shape is passed through.

Run everything with `npm test` (or `node --test guard.test.mjs e2e.test.mjs`).

## Versioning and restore

This directory is a git repository, independent of OpenCode, so a
known-good plugin can be restored without touching the OpenCode install:

```sh
cd ~/.config/opencode/plugins/jev-guard
git tag -l                 # released versions
git checkout v1.1.0 -- .   # restore a tagged tree into place
```

Tag a release when the plugin is known good. `node_modules/` is ignored;
`package-lock.json` is committed so the pinned `@opencode/plugin` version is
reproducible.

## Files

- `index.ts`: the plugin. Hook: `ctx.permission.hook("evaluate", ...)`.
- `guard.mjs`: pure helpers used by the plugin and the tests.
- `guard.test.mjs`: unit suite for the pure helpers.
- `e2e.test.mjs`: end-to-end suite against the real hook.
- `package.json`: pins `@opencode/plugin` to the installed CLI version.

Environment overrides: `JEV_MODELS`, `JEV_MODEL`,
`OPENCODE_ZEN_SYSTEMONE_URL`, `JEV_FAST_PREFIX`,
`JEV_MAX_SILENT_DENIES`, `JEV_TIMEOUT_MS`, `JEV_DEBUG_AUTH=1` (records
the last authorization decision under the `debug-auth` storage key).

## License

The project is licensed under the MIT License; see [LICENSE](LICENSE).

Third-party components and their licences are listed in [THIRD_PARTY.md](THIRD_PARTY.md).
