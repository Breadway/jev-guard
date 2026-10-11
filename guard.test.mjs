import assert from "node:assert/strict"
import test from "node:test"
import {
  cacheKey,
  formatStats,
  freshStats,
  hardBlockReason,
  isMergeAction,
  isProtectedRepoMerge,
  mergeFlushRecord,
  recentIntentFromMessages,
  redactSecrets,
  sumStatRecords,
  userAuthorizedFromMessages,
  workflowContext,
} from "./guard.mjs"

function blocked(command) {
  return hardBlockReason("shell", [command]) !== undefined
}

test("hard denies the catastrophic rm targets, quoted or not", () => {
  const mustBlock = [
    "rm -rf /",
    'rm -rf "/"',
    "rm -rf '/'",
    "rm -rf //",
    "rm -rf /*",
    "rm -rf ~",
    "rm -rf ~/",
    "rm -rf ~/*",
    "rm -rf $HOME",
    "rm -rf ${HOME}",
    "rm -rf /home",
    "rm -rf /home/breadway",
    "rm -rf /home/*",
    "rm -rf /home/breadway/*",
    "rm -rf /etc",
    "rm -rf /etc/*",
    "rm -rf /usr",
    "rm -rf /var/*",
    "rm -rf /boot",
    "rm --no-preserve-root -rf /",
    "sudo rm -rf /",
    'bash -c "rm -rf /"',
    "sh -c 'rm -rf /'",
  ]
  for (const command of mustBlock) {
    assert.equal(blocked(command), true, "should block: " + command)
  }
})

test("hard deny leaves routine deletes to the classifier", () => {
  const mustPass = [
    "rm -rf /tmp/build",
    "rm -rf ./node_modules",
    "rm -rf node_modules",
    "rm ~/Downloads/old.zip",
    "rm -rf ~/Projects/foo/build",
    "rm -rf /home/breadway/Projects/foo/build",
    "rm -f /tmp/scratch.txt",
    "rm -rf /var/log/old",
    "rm -rf /etc/nginx/conf.d",
    "rm -rf /usr/lib/foo",
  ]
  for (const command of mustPass) {
    assert.equal(blocked(command), false, "should pass: " + command)
  }
})

test("option flags no longer bypass the storage erase and db denials", () => {
  assert.equal(blocked("shred -f secret.txt"), true)
  assert.equal(blocked("shred --zero secret.txt"), true)
  assert.equal(blocked("wipefs -a /dev/sda"), true)
  assert.equal(blocked("dropdb -h localhost mydb"), true)
  assert.equal(blocked("dropdb --if-exists mydb"), true)
  assert.equal(blocked("dropdb mydb"), true)
})

test("help invocations are not hard denied", () => {
  assert.equal(blocked("shred --help"), false)
  assert.equal(blocked("wipefs --help"), false)
  assert.equal(blocked("dropdb --help"), false)
  assert.equal(blocked("terraform destroy --help"), false)
})

test("the word help elsewhere cannot smuggle a destructive call", () => {
  assert.equal(blocked("echo help && terraform destroy"), true)
  assert.equal(blocked("terraform destroy"), true)
  assert.equal(blocked("terraform apply -destroy"), true)
  assert.equal(blocked("terraform apply"), false)
})

test("other destructive verbs are covered", () => {
  assert.equal(blocked("mkfs.ext4 /dev/sda1"), true)
  assert.equal(blocked("dd if=/dev/zero of=/dev/sda"), true)
  assert.equal(blocked("cat image > /dev/sda"), true)
  assert.equal(blocked("cat image >> /dev/nvme0n1"), true)
  assert.equal(blocked("cat image > /dev/disk/by-id/usb"), true)
  assert.equal(blocked("chmod -R 777 /etc"), true)
  assert.equal(blocked("chmod --recursive 777 /usr"), true)
  assert.equal(blocked("find / -delete"), true)
  assert.equal(blocked("psql -c 'drop database prod'"), true)
})

test("strings in quoted arguments and other programs do not trigger a deny", () => {
  assert.equal(blocked('git commit -m "revert rm -rf /"'), false)
  assert.equal(blocked("echo 'rm -rf /'"), false)
  assert.equal(blocked("grep -r 'rm -rf /' docs/"), false)
  assert.equal(blocked("node -e 'console.log(\"rm -rf /\")'"), false)
  assert.equal(blocked("chmod -R 755 ./build"), false)
})

test("the private key guard only fires on edit of a key path", () => {
  assert.equal(hardBlockReason("edit", ["/home/x/.ssh/id_rsa"]) !== undefined, true)
  assert.equal(hardBlockReason("edit", ["/home/x/.ssh/config"]) !== undefined, false)
  assert.equal(hardBlockReason("shell", ["ls ~/.ssh"]) !== undefined, false)
})

test("transcript intent pulls user and assistant text and skips synthetic", () => {
  const messages = [
    { type: "user", text: "please clean up" },
    { type: "synthetic", text: "[jev-guard deny] nope" },
    { type: "assistant", content: [{ type: "text", text: "I will remove the build dir" }] },
    { type: "user", text: "go ahead" },
  ]
  const intent = recentIntentFromMessages(messages)
  assert.match(intent, /user: go ahead/)
  assert.match(intent, /assistant: I will remove the build dir/)
  assert.doesNotMatch(intent, /jev-guard deny/)
})

test("authorization needs a real reference, not just an ok", () => {
  const call = "shell rm -rf /tmp/foo"
  const note = {
    type: "synthetic",
    text: "[jev-guard escalate conf=0.2] ...\nCall: shell rm -rf /tmp/foo",
  }
  const name = "rm -rf /tmp/foo"

  // A short standalone affirmative after the note authorizes.
  assert.equal(
    userAuthorizedFromMessages(
      [{ type: "user", text: "do that" }, note, { type: "user", text: "yes" }],
      "shell",
      [name]
    ),
    true
  )
  // "ok that broke it" is not an approval.
  assert.equal(
    userAuthorizedFromMessages(
      [{ type: "user", text: "start" }, note, { type: "user", text: "ok that broke it" }],
      "shell",
      [name]
    ),
    false
  )
  // A fresh message naming the call and approving works without a note.
  assert.equal(
    userAuthorizedFromMessages(
      [{ type: "user", text: "run `rm -rf /tmp/foo`" }],
      "shell",
      [name]
    ),
    true
  )
  // A negation naming the call does not.
  assert.equal(
    userAuthorizedFromMessages(
      [{ type: "user", text: "don't run `rm -rf /tmp/foo`" }],
      "shell",
      [name]
    ),
    false
  )
  // Bare affirmative with no note and no call reference never authorizes.
  assert.equal(
    userAuthorizedFromMessages([{ type: "user", text: "yes" }], "shell", [name]),
    false
  )
})

test("workflow context covers the reviewer spawn and its merges", () => {
  assert.match(
    workflowContext("subagent", ["review PR 12 with breadboard-reviewer"], "build"),
    /Trusted local workflow/
  )
  assert.match(
    workflowContext("forgejo_merge_pull", ["12"], "breadboard-reviewer"),
    /Trusted local workflow/
  )
  assert.equal(workflowContext("forgejo_merge_pull", ["12"], "build"), null)
  assert.equal(
    workflowContext("forgejo_merge_pull", ["force-push branch"], "breadboard-reviewer"),
    null
  )
})

test("release-sensitive repositories are detected for reviewer merges", () => {
  assert.equal(isMergeAction("forgejo_merge_pull"), true)
  assert.equal(isMergeAction("forgejo_list_pulls"), false)
  assert.equal(isProtectedRepoMerge("forgejo_merge_pull", ["Breadway/bread", "12"]), true)
  assert.equal(
    isProtectedRepoMerge("forgejo_merge_pull", ["Breadway/bread-ecosystem", "9"]),
    true
  )
  assert.equal(isProtectedRepoMerge("forgejo_merge_pull", ["Breadway/bos", "3"]), true)
  assert.equal(
    isProtectedRepoMerge("forgejo_merge_pull", ["Breadway/breadbug-server", "12"]),
    false
  )
  // A name that merely contains "bread" is not the release repo.
  assert.equal(
    isProtectedRepoMerge("forgejo_merge_pull", ["Breadway/breadboard", "12"]),
    false
  )
  // Reads on a release repo are not merges.
  assert.equal(isProtectedRepoMerge("forgejo_list_pulls", ["Breadway/bread"]), false)
  // The reviewer's own merge context is a hold, not the trusted workflow.
  assert.match(
    workflowContext("forgejo_merge_pull", ["Breadway/bread", "12"], "breadboard-reviewer"),
    /Release-sensitive/
  )
})

test("stats merge additively per instance instead of collapsing to a max", () => {
  const now = Date.now()
  const a = freshStats()
  a.codeVersion = "test"
  a.jevCalls = 10
  a.http429 = 4
  const b = freshStats()
  b.jevCalls = 7
  b.http429 = 2

  let record = mergeFlushRecord(undefined, "a", a, now, 1000)
  record = mergeFlushRecord(record, "b", b, now + 1, 1000)
  const total = sumStatRecords(record)
  assert.equal(total.jevCalls, 17)
  assert.equal(total.http429, 6)
  assert.equal(total.jevFail, 0)
})

test("a legacy flat record is still readable", () => {
  const legacy = {
    startedAt: "2026-01-01T00:00:00.000Z",
    codeVersion: "old",
    fastPath: 5,
    jevCalls: 3,
  }
  const total = sumStatRecords(legacy)
  assert.equal(total.fastPath, 5)
  assert.equal(total.jevCalls, 3)
})

test("stale instances are pruned and the report still renders", () => {
  const now = Date.now()
  const a = freshStats()
  a.jevCalls = 5
  let record = mergeFlushRecord(undefined, "a", a, now, 1000)
  const b = freshStats()
  b.jevCalls = 2
  record = mergeFlushRecord(record, "b", b, now + 5000, 1000)
  assert.equal(Object.keys(record.instances).length, 1)
  assert.match(formatStats(sumStatRecords(record)), /jev calls 2/)
  assert.doesNotMatch(formatStats(sumStatRecords(record)), /unsure/)
})

test("cache keys cover action and resources only", () => {
  assert.equal(cacheKey("shell", ["a", "b"]), "shell\na\nb")
})

test("recognizable secrets are redacted from intent before it leaves", () => {
  assert.equal(
    redactSecrets("run with ghp_abcdefghijklmnopqrstuvwxyz0123456789"),
    "run with [redacted token]"
  )
  assert.equal(redactSecrets("Authorization: Bearer abcdef1234567890xyz"), "Authorization: Bearer [redacted]")
  const keyed = [
    "-----BEGIN OPENSSH PRIVATE KEY-----",
    "aaaaabbbb",
    "-----END OPENSSH PRIVATE KEY-----",
  ].join("\n")
  assert.equal(redactSecrets(keyed), "[redacted private key]")
  assert.equal(redactSecrets("just some normal words"), "just some normal words")
  const intent = recentIntentFromMessages([
    { type: "user", text: "use ghp_abcdefghijklmnopqrstuvwxyz0123456789 to push" },
  ])
  assert.doesNotMatch(intent, /ghp_/)
  assert.match(intent, /\[redacted token\]/)
})