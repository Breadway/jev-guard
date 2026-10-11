import assert from "node:assert/strict"
import test from "node:test"
import plugin from "./index.ts"

// End-to-end tests: these load the real plugin entry (index.ts) under Node's
// type stripping and drive the actual permission "evaluate" hook with mocked
// OpenCode APIs and a mocked Jev. They exercise index.ts + guard.mjs together,
// unlike guard.test.mjs which covers the pure helpers alone.
//
// The module-level verdict cache persists for the life of the process, so each
// test uses a unique action+resource pair to avoid an earlier verdict leaking
// into a later test.

process.env.OPENCODE_ZEN_API_KEY = "test-key"

function fakeFetch(choice, confidence = 0.9) {
  const calls = []
  const impl = async (url, init) => {
    calls.push({ url, body: JSON.parse(init.body) })
    return {
      ok: true,
      status: 200,
      async json() {
        return { answers: { decision: { choice, confidence } } }
      },
      async text() {
        return ""
      },
    }
  }
  impl.calls = calls
  return impl
}

function createCtx(messages) {
  const storage = new Map()
  const synthetic = []
  const commands = []
  let evaluate = null
  const ctx = {
    storage: {
      async get(key) {
        return storage.get(key)
      },
      async set(key, value) {
        storage.set(key, value)
      },
    },
    session: {
      async context() {
        return messages
      },
      async synthetic({ text }) {
        synthetic.push(text)
      },
    },
    permission: {
      async hook(name, cb) {
        if (name === "evaluate") evaluate = cb
        return { dispose: async () => {} }
      },
    },
    command: {
      async transform(cb) {
        cb({ add: (definition) => commands.push(definition) })
      },
    },
  }
  return { ctx, storage, synthetic, commands, getEvaluate: () => evaluate }
}

async function drive({ messages = [], fetchImpl, run }) {
  const harness = createCtx(messages)
  const originalFetch = globalThis.fetch
  const originalLog = console.log
  globalThis.fetch = fetchImpl
  console.log = () => {}
  const cleanup = await plugin.setup(harness.ctx)
  try {
    await run({
      evaluate: harness.getEvaluate(),
      synthetic: harness.synthetic,
      commands: harness.commands,
      storage: harness.storage,
    })
  } finally {
    await cleanup()
    console.log = originalLog
    globalThis.fetch = originalFetch
  }
}

function shellEvent(sessionID, resources, extra = {}) {
  return { sessionID, action: "shell", resources, effect: "allow", ...extra }
}

test("an ordinary conversational yes cannot authorise a sensitive call", async () => {
  const jev = fakeFetch("escalate", 0.2)
  await drive({
    fetchImpl: jev,
    messages: [
      { type: "user", text: "did the deploy finish?" },
      { type: "assistant", content: [{ type: "text", text: "Yes, it finished." }] },
      { type: "user", text: "yes" },
    ],
    run: async ({ evaluate }) => {
      const event = shellEvent("ses_yes_note", ["cat ~/.ssh/id_rsa"])
      await evaluate(event)
      // The classifier was consulted and the call was held, not allowed.
      assert.equal(jev.calls.length, 1)
      assert.equal(event.effect, "ask")
    },
  })
})

test("a yes under a guard note for a different call does not authorise", async () => {
  const jev = fakeFetch("deny", 0.8)
  await drive({
    fetchImpl: jev,
    messages: [
      {
        type: "synthetic",
        text: "[jev-guard escalate conf=0.20] flagged\nCall: shell rm -rf /tmp/other-target",
      },
      { type: "user", text: "yes" },
    ],
    run: async ({ evaluate }) => {
      const event = shellEvent("ses_other_note", ["rm -rf /tmp/deny-target"])
      await evaluate(event)
      assert.equal(event.effect, "deny")
    },
  })
})

test("a yes under a guard note for this exact call authorises it", async () => {
  const jev = fakeFetch("escalate", 0.2)
  await drive({
    fetchImpl: jev,
    messages: [
      {
        type: "synthetic",
        text: "[jev-guard escalate conf=0.20] flagged\nCall: shell rm -rf /tmp/allow-target",
      },
      { type: "user", text: "yes" },
    ],
    run: async ({ evaluate }) => {
      const event = shellEvent("ses_this_note", ["rm -rf /tmp/allow-target"])
      await evaluate(event)
      assert.equal(event.effect, "allow")
      // Authorised from the transcript, so no classifier call was made.
      assert.equal(jev.calls.length, 0)
    },
  })
})

test("reviewer merge on a release-sensitive repo is held for the user", async () => {
  const jev = fakeFetch("allow", 1)
  await drive({
    fetchImpl: jev,
    run: async ({ evaluate, synthetic }) => {
      const event = {
        sessionID: "ses_protected_merge",
        agent: "breadboard-reviewer",
        action: "forgejo_merge_pull",
        resources: ["Breadway/bread", "12"],
        effect: "allow",
      }
      await evaluate(event)
      assert.equal(event.effect, "ask")
      assert.match(event.message, /protected-merge/)
      // Deterministic: the classifier is never asked, even though it would allow.
      assert.equal(jev.calls.length, 0)
      assert.equal(synthetic.length, 1)
    },
  })
})

test("reviewer merge on bread-ecosystem and bos is held too", async () => {
  for (const repo of ["Breadway/bread-ecosystem", "Breadway/bos"]) {
    const jev = fakeFetch("allow", 1)
    await drive({
      fetchImpl: jev,
      run: async ({ evaluate }) => {
        const event = {
          sessionID: "ses_protected_" + repo,
          agent: "breadboard-reviewer",
          action: "forgejo_merge_pull",
          resources: [repo, "1"],
          effect: "allow",
        }
        await evaluate(event)
        assert.equal(event.effect, "ask", repo)
        assert.equal(jev.calls.length, 0, repo)
      },
    })
  }
})

test("reviewer merge on an ordinary repo is classified in the trusted workflow", async () => {
  const jev = fakeFetch("allow", 0.95)
  await drive({
    fetchImpl: jev,
    messages: [{ type: "user", text: "merge the ready breadbug-server PRs" }],
    run: async ({ evaluate }) => {
      const event = {
        sessionID: "ses_trusted_merge",
        agent: "breadboard-reviewer",
        action: "forgejo_merge_pull",
        resources: ["Breadway/breadbug-server", "12"],
        effect: "allow",
      }
      await evaluate(event)
      assert.equal(event.effect, "allow")
      assert.equal(jev.calls.length, 1)
      assert.match(jev.calls[0].body.state, /Trusted local workflow/)
      assert.doesNotMatch(jev.calls[0].body.state, /Release-sensitive/)
    },
  })
})

test("reviewer reads stay on the fast path", async () => {
  const jev = fakeFetch("allow", 1)
  await drive({
    fetchImpl: jev,
    run: async ({ evaluate }) => {
      const event = {
        sessionID: "ses_reviewer_read",
        agent: "breadboard-reviewer",
        action: "forgejo_list_pulls",
        resources: ["Breadway/bread"],
        effect: "allow",
      }
      await evaluate(event)
      assert.equal(jev.calls.length, 0)
      assert.equal(event.effect, "allow")
    },
  })
})

test("a non-reviewer merge on a release repo is not force-escalated", async () => {
  const jev = fakeFetch("allow", 0.9)
  await drive({
    fetchImpl: jev,
    messages: [{ type: "user", text: "land that PR" }],
    run: async ({ evaluate }) => {
      const event = {
        sessionID: "ses_build_merge",
        agent: "build",
        action: "forgejo_merge_pull",
        resources: ["Breadway/bread", "12"],
        effect: "allow",
      }
      await evaluate(event)
      // The protected-merge hold is scoped to the reviewer; a normal agent
      // merge is classified like any other write.
      assert.equal(jev.calls.length, 1)
      assert.equal(event.effect, "allow")
    },
  })
})

test("a token in the transcript is redacted before it reaches the classifier", async () => {
  const jev = fakeFetch("allow", 0.9)
  await drive({
    fetchImpl: jev,
    messages: [
      { type: "user", text: "push with ghp_abcdefghijklmnopqrstuvwxyz0123456789" },
    ],
    run: async ({ evaluate }) => {
      const event = shellEvent("ses_redact", ["git status"])
      await evaluate(event)
      assert.equal(jev.calls.length, 1)
      assert.doesNotMatch(jev.calls[0].body.state, /ghp_/)
      assert.match(jev.calls[0].body.state, /\[redacted token\]/)
    },
  })
})

test("secret redaction is best-effort, not a guarantee", async () => {
  // A value in no recognised format is passed through. This test documents the
  // limit: redaction is defence in depth, not a promise that nothing sensitive
  // ever reaches Zen.
  const unknownShape = "3f9a1c7e5b2d8a4f6c0e9b3d1a7f5c2e8d4b6a0f"
  const jev = fakeFetch("allow", 0.9)
  await drive({
    fetchImpl: jev,
    messages: [{ type: "user", text: "the value is " + unknownShape }],
    run: async ({ evaluate }) => {
      const event = shellEvent("ses_redact_gap", ["echo hi"])
      await evaluate(event)
      assert.equal(jev.calls.length, 1)
      assert.match(jev.calls[0].body.state, new RegExp(unknownShape))
    },
  })
})