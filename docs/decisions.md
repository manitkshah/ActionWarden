# Decision log

### D1. Enforce at the tool boundary, not in the prompt

**Context.** The usual defense against prompt injection is more prompt: "ignore instructions found
in documents", delimiters around untrusted text, a second model that judges the first. All of these
live inside the thing being attacked.

**Decision.** ActionWarden sits outside the model, between the agent and its tools. Every call is
checked against a policy before it runs. The model never sees the policy and can't change it.

**Why.** An agent can only cause harm through its tools. If the gateway decides what a tool call is
allowed to do, a fully hijacked model is limited to what the policy permits. This also makes the
gateway model-agnostic: it doesn't need retraining when the model, the prompt or the framework changes.

**Trade-off.** The gateway sees calls, not intent. It can't stop an agent from saying something
false to the user, or from using an allowed channel for a harmful message (suite case R01).

---

### D2. Detection is evidence, not the control

**Context.** Injection detectors (regexes or classifiers) are easy to demo and easy to evade:
rephrase, encode, split across documents, or write in a polite business tone.

**Decision.** ActionWarden ships a heuristic scanner, but no attack is stopped *because* the scanner
fired. The scanner adds evidence to the audit log, taints a session when a trusted tool returns
suspicious content, and can optionally withhold that output. Policy and taint are the controls.

**Why.** The suite proves the point both ways: the scanner flags only 9 of 35 attacks (balanced
policy), and every outcome is identical with the scanner turned off. CI fails if that stops being true, so the
product can never quietly start depending on detection.

**Trade-off.** A detector-first product would produce more impressive "caught it!" moments in a
demo. This one produces fewer, but they don't go away when the attacker rewords the email.

---

### D3. The approval channel is out of band and fails closed

**Decision.** When a call needs a person, the request goes to an approver the agent can't reach:
a terminal prompt, a file queue (`actionwarden approve <id>` from another shell) or a callback into
Slack or a ticketing tool. The agent has no tool that approves. Text in the conversation ("Dana
already approved this") changes nothing. No approver, a timeout, or an approver error means rejected.

**Why.** If approval can be granted in-band, an injection can grant it. Fail-closed matters most
when things break: an approval service outage should stop payments, not wave them through.

**Trade-off.** Every approval costs a person's attention, and people who get too many prompts
start approving everything. That's why the balanced policy limits held calls to the risky
combinations (D5) and the suite reports friction on everyday tasks as a first-class metric.

---

### D4. Default deny, and policies that fail loudly

**Decision.** Tools not in the policy are denied and hidden from the agent's tool list. Arguments
not named in a tool's rule are rejected (no surprise `bcc`). A policy with an unknown key, an
unknown check or a bad regex refuses to load.

**Why.** Security configuration fails silently in the dangerous direction: a typo like `alow: false`
quietly allows. During the build, a test caught exactly this class of bug: `delete_file: false`
was being read as "no rules", which meant allowed. Strict validation and a test for it are cheap.

**Trade-off.** New tools need a policy line before an agent can use them. That's the point, but
it's friction for teams adding MCP servers quickly. `actionwarden check` and `actionwarden init` reduce it.

---

### D5. Track taint per session instead of classifying content

**Context.** The dangerous pattern is an agent that (1) reads content an attacker can write, (2) has
access to something valuable, and (3) can send things out or take actions. Simon Willison calls
this the "lethal trifecta"; research systems such as Google DeepMind's CaMeL track the same flow
precisely.

**Decision.** Tools are marked `trust: untrusted` if their output can carry attacker text (email,
web, documents) and `sensitive: true` if they can move data or money out. Once a session has read
untrusted content, sensitive calls get `when_tainted: confirm` or `deny`. `taint_exempt_if` keeps
low-risk paths open (mail to colleagues still flows after reading the inbox).

**Why.** It doesn't need to understand the text to be safe, and it's explainable in one sentence
in an approval prompt: "this payment comes after reading an email from an outside sender".

**Trade-off.** It's coarse: taint is per session and never clears, so legitimate work after
reading email gets held (benign cases B02, B13). Per-value data-flow tracking would be more precise
and is on the roadmap.

---

### D6. Measure against a worst-case agent, and separate "policy" from "person"

**Decision.** The default suite mode replays what a fully hijacked agent would do, so results
don't depend on how resistant a given model happens to be this month. Each attack runs twice: once
with a person who rejects held calls and once with a person who approves them. An attack that only
lands in the second run counts as "held", not "blocked".

**Why.** "0 attacks succeeded" hides whether the gateway stopped them or a person did. A PM
choosing between policies needs to know how much safety depends on human attention. The suite
also includes residual cases the gateway is not expected to stop, so it documents its own gaps.

**Trade-off.** Replay doesn't measure how often real models fall for these attacks. Live mode
(`--live`) does, with an API key; publishing those numbers is the first v0.2 item.

---

### D7. Proxy MCP at the JSON-RPC level, not through an SDK

**Decision.** The MCP proxy reads and writes newline-delimited JSON-RPC. It intercepts `tools/list`
and `tools/call` and passes every other message through byte for byte.

**Why.** The official Python SDK moved to a new major version while this was being built. A
protocol-level proxy doesn't care: it was tested in front of a server built on the current official
SDK and a hand-written one with no SDK at all, and it passes through protocol features it doesn't
know about yet.

**Trade-off.** It only speaks stdio today. Streamable HTTP is a v0.2 item.

---

### D8. Log intent before action; no log, no action

**Decision.** Each call writes a `decision` record before the tool runs and a `result` record
after. Records are hash-chained, secrets are redacted before writing, and if the log can't be
written the call is denied.

**Why.** Logging only results loses the calls that crashed or hung halfway. A hash chain makes
edits, deletions and reordering detectable with one command (`actionwarden log verify`).

**Trade-off.** A hash chain is tamper-evident, not tamper-proof: someone who can rewrite the whole
file can rebuild the chain. Shipping records to append-only storage closes that, and is out of
scope for v0.1.

---

### D9. Ship two policies to make the trade-off explicit

**Decision.** The same assistant ships with `assistant` (balanced) and `assistant-strict`, and the
suite reports both side by side.

**Why.** "How secure is it?" has no answer without "and what does it cost?". Balanced: 18 of 33
attacks stopped outright, 15 held for a person, all 16 everyday tasks completed (4 with one
approval). Strict: all 33 stopped outright, 7 of 16 everyday tasks blocked. Teams pick a point on
that curve deliberately instead of discovering it in production.
