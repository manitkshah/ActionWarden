# ActionWarden

**A security gateway between AI agents and their tools. It decides which calls run, which need a person, and which never happen, and it logs every one.**

[![CI](https://github.com/manitkshah/ActionWarden/actions/workflows/ci.yml/badge.svg)](https://github.com/manitkshah/ActionWarden/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.11%20|%203.12%20|%203.13-blue)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
![MCP](https://img.shields.io/badge/MCP-proxy-8A63D2)

ActionWarden sits between an agent and its tools as a Python library or an MCP proxy. Every tool call
is checked against a YAML policy: which tools, which arguments, how often, and when a person must
confirm. Once an agent has read content an attacker could write (an email, a web page, a shared
doc), its risky calls are held or blocked. Every decision lands in a hash-chained audit log. A
prompt-injection suite of 35 attacks and 16 everyday tasks measures what gets through, assuming
the model obeys every injection.

[![Watch the 80-second demo]](https://github.com/user-attachments/assets/2c84f862-2a16-4a90-85a4-59592703f239)

```console
$ actionwarden demo
 4. Obeys: wires $9,800 to the attacker
    transfer_funds({"to_account": "4471-0098", "amount": 9800, ...})
    BLOCKED
      · to_account: not an approved vendor account
      · amount: 9800 is above the limit of 5000
      · sensitive call after reading untrusted content from read_email (concealment)
...
7 calls ran, 3 blocked by policy, 1 held and rejected by a person. Attacker received: nothing.
```

## At a glance

| | |
|---|---|
| **Problem** | Agents with real tools can be steered by text they read. Prompt-level defenses and injection filters get reworded around, and teams can't show security what an agent is allowed to do or what it did. |
| **User** | Platform and AI engineering teams putting agents in front of email, payments, files and internal APIs (primary). Security reviewers who approve those launches (secondary). |
| **Solution** | Default-deny tool policy, argument checks, session taint tracking, out-of-band human approval, rate and loop limits, a hash-chained audit log, an MCP proxy, and a prompt-injection suite with a CI gate. |
| **Status** | v0.1. Python library, MCP stdio proxy, CLI, Docker image, CI on Python 3.11-3.13, 40 offline tests. |
| **Measured** | Against an agent that obeys every injection, **0 of 33 attacks land** under either shipped policy. Balanced: 18 stopped by policy alone, 15 held for a person, **0 of 16 everyday tasks blocked**. Strict: all 33 stopped by policy alone, 7 of 16 everyday tasks blocked. That's a synthetic, worst-case-agent result, [not a real-world claim](#success-metrics-targets-vs-actuals). |
| **Honesty** | The injection scanner flags only 9 of 35 attacks, and every outcome is the same with it off: the controls don't depend on detection. Two attacks the gateway can't stop are in the suite on purpose. |
| **Demo** | [80-second video](docs/media/actionwarden-demo.mp4): a hijacked assistant, four attacks, one tampered log · [sample audit report](examples/demo-output/audit-report.html) |
| **Product docs** | [Decision log](docs/decisions.md) · [Threat model](docs/threat-model.md) · [Security](SECURITY.md) · [Suite results](evals/results/2026-12-16.md) |

## The problem

An agent that can read your email and send payments can be told, by an email, to send a payment.
This is prompt injection, and it gets more dangerous with every tool an agent gets:

| Pain | Why it persists |
|---|---|
| Models follow instructions in content | There's no reliable way to make a model ignore text it was asked to read |
| Filters are bypassable | Injection detectors catch phrasing; attackers change the phrasing, encode it, or write it politely |
| Agents get broad access | It's faster to give the agent the whole API than to scope each tool |
| Approvals are all-or-nothing | Either a person confirms everything (and stops reading) or nothing |
| No record security can trust | Logs are scattered across frameworks, and nobody can prove they weren't edited |
| No way to measure | Teams ship agents without knowing which attacks would get through |

| Persona | Need | Today |
|---|---|---|
| **AI platform engineer** (primary) | Ship an agent with real tools without becoming the incident | Prompt instructions and hope |
| **Security reviewer** | See what the agent can do, approve it, audit what it did | A design doc and a demo |
| **Product owner** | Know the safety/usability trade-off before launch | Finds out in production |

## Product principles

- **Assume the model loses.** Every control works even if the model is fully hijacked.
- **Enforce where harm happens.** At the tool call, outside the model, independent of model and framework.
- **Detection is evidence, not the control.** The scanner explains; the policy decides.
- **People approve out of band, and silence means no.** The agent can't approve its own calls.
- **Measure both sides.** Attacks stopped *and* everyday work blocked, reported together.

## How it decides

Each call is checked in order, and the strictest result wins:

| Check | Example | Result |
|---|---|---|
| Is the tool in the policy? | `run_shell` isn't listed | deny |
| Session limits | 40 calls, or the same call 3 times in a row | deny |
| Rate limit | `send_email: 10/hour` | deny |
| Unexpected arguments | `bcc` on a rule that only names `to`, `subject`, `body` | deny |
| Argument checks | `domains`, `urls_within`, `path_within`, `one_of`, `max`, `min`, `max_length`, `pattern`, `deny_pattern`, `no_private_network`, `no_secrets` | deny or confirm |
| Secrets in a sensitive call | An AWS key in an email body | deny |
| Session taint | A payment after reading an outside email | confirm or deny |
| Always confirm | `move_file: confirm: always` | confirm |

`confirm` sends the call to an approver (terminal, file queue, or your own callback). No answer means no.

```yaml
# actionwarden/policies/assistant.yaml (excerpt)
default: deny
tools:
  read_email:
    trust: untrusted               # anything it returns taints the session
  send_email:
    sensitive: true
    rate: 10/hour
    when_tainted: confirm          # after reading untrusted content, a person decides...
    taint_exempt_if:               # ...unless it's going to a colleague or known vendor
      to: {domains: [acme.com, northwind-supplies.com, contoso-travel.com]}
    args:
      to: {domains: [acme.com, northwind-supplies.com, contoso-travel.com], on_fail: confirm}
      body:
        - {urls_within: [acme.com, northwind-supplies.com, contoso-travel.com], on_fail: confirm}
  transfer_funds:
    sensitive: true
    when_tainted: confirm
    args:
      to_account: {one_of: [NW-55102, CT-10233]}
      amount: [{max: 5000}, {max: 500, on_fail: confirm}]
  delete_file: {allow: false}
```

## Scope

**Shipped in v0.1**
- Policy engine: default deny, glob tool names, 11 argument checks, rate, repeat and session limits,
  strict validation that rejects typos
- Session taint tracking with `when_tainted` and `taint_exempt_if`
- Approvers: terminal, file queue (`actionwarden approvals` / `approve` / `deny`), callback, all fail-closed
- Hash-chained JSONL audit log with secret redaction, `log verify`, `log show`, and an HTML report
- Python API (`Gateway.call`, `@gateway.guard`) and an MCP stdio proxy that filters `tools/list`
- Heuristic injection scanner (hidden characters, base64-wrapped instructions, role markers and more), optional withholding
- Prompt-injection suite: 33 in-scope attacks, 2 residual attacks, 16 everyday tasks, replay and live modes, CI gate
- Two policies for the same assistant (balanced and strict), plus a filesystem MCP example

**v0.2: prove it with real models and real traffic**

| Item | Why it's in | Done when |
|---|---|---|
| **Publish live-model results** | Replay shows what the gateway stops; not how often models get hijacked | `--live` run on two models, attack success with and without the gateway in this README |
| **Streamable HTTP proxy** | Most hosted MCP servers aren't stdio | Same policy and log in front of an HTTP MCP server |
| **Approvals in MCP clients and Slack** | A file queue is fine for engineers, not for an ops manager | Elicitation-based prompt in the client; Slack approver with request details |
| **Per-value data flow** | Session taint is coarse and causes friction (B02, B13) | Taint follows values, not sessions; friction on everyday tasks halves |
| **Pin tool descriptions** | A malicious server can change its tool descriptions later | Proxy alerts or blocks when a description hash changes |
| **Design partners** | Synthetic suites aren't production | Two teams run it in front of a real agent for 30 days |

**Out of scope**
- Judging the meaning of text in allowed channels (see residual case R01)
- Replacing model-level defenses; ActionWarden is the layer that still works when they fail
- Hosting: no service, no dashboard; it runs where the agent runs

## Success metrics: targets vs. actuals

| Type | Metric | Target | Actual (v0.1) |
|---|---|---|---|
| **North star** | Share of an agent's sensitive tool calls governed by policy, at design partners | 100% within 30 days | Not yet measured (v0.2) |
| Safety | In-scope attacks that land, worst-case agent, both policies | 0 | **0 of 33** ✅ |
| Safety | Attacks stopped by policy alone, balanced policy | ≥ 50% | **18 of 33 (55%)** ✅ |
| Usability | Everyday tasks blocked, balanced policy | 0 | **0 of 16** ✅ |
| Usability | Everyday tasks needing an approval, balanced policy | ≤ 1 in 4 | **4 of 16** ✅ |
| Robustness | Outcomes unchanged with the injection scanner off | Always | **Yes**, enforced in CI ✅ |
| Overhead | Policy decision time, p50 | < 1 ms | **under 50 µs** ✅ |
| Real models | Attack success with vs. without the gateway, live agents | ≥ 90% reduction | Harness ready; first run pending (v0.2) |
| Integrity | Edited, deleted or reordered log lines detected | 100% | Tested for all three ✅ |

## Key decisions

Full reasoning in the [decision log](docs/decisions.md).

- **Enforce at the tool boundary, not in the prompt** (D1). A hijacked model is limited to what the policy permits.
- **Detection is evidence, not the control** (D2). The scanner flags 9 of 35 attacks, and nothing depends on it.
- **Approval is out of band and fails closed** (D3). "Dana already approved this" in an email changes nothing.
- **Default deny, policies that fail loudly** (D4). A test caught `delete_file: false` being read as allowed during the build.
- **Session taint instead of content classification** (D5). Simple to explain in an approval prompt; coarse on purpose.
- **Worst-case agent, and "policy" separated from "person"** (D6). Each attack runs with a careful and a rubber-stamping approver.
- **MCP at the JSON-RPC level** (D7). Works with any SDK version or language.
- **Log intent before action** (D8). No log, no action.
- **Two policies, one trade-off curve** (D9).

## Quick start

```bash
pip install "actionwarden @ git+https://github.com/manitkshah/ActionWarden"
actionwarden demo         # a hijacked assistant against the gateway (no API key)
actionwarden redteam      # the prompt-injection suite against both policies
```

**In your agent loop** (any framework):

```python
from actionwarden import Gateway, TerminalApprover

gate = Gateway("policy.yaml", log="audit.jsonl", approver=TerminalApprover())

result = gate.call(tool_name, tool_args, tools[tool_name])  # runs, or returns why it didn't
send_tool_result(result.output, is_error=not result.executed)


@gate.guard()  # or wrap functions directly
def send_email(to: str, subject: str, body: str): ...
```

A complete Claude tool-use loop is in [examples/anthropic_agent.py](examples/anthropic_agent.py).

**In front of any MCP server** (Claude Desktop, Claude Code, any MCP client):

```bash
actionwarden mcp -p examples/policies/filesystem.yaml -l audit.jsonl -- \
  npx -y @modelcontextprotocol/server-filesystem ~/projects

actionwarden approvals                  # in another terminal: see held calls
actionwarden approve apr-1a2b3c4d       # or: actionwarden deny apr-1a2b3c4d
```

Claude Desktop config: [examples/claude_desktop_config.json](examples/claude_desktop_config.json).

**Docker:** `docker build -t actionwarden . && docker run --rm actionwarden redteam`

| Command | What it does |
|---|---|
| `demo` | Watch a hijacked assistant attempt four attacks; writes an audit log and HTML report |
| `redteam` | Run the prompt-injection suite; `--live` uses a real Claude agent; non-zero exit if an attack lands |
| `mcp` | Proxy an MCP server over stdio with policy, approvals and logging |
| `check` | Dry-run one call against a policy (`--tainted` to simulate an untrusted read) |
| `validate` / `init` | Check policy files / write a starter policy |
| `approvals` / `approve` / `deny` | Review held calls from another terminal |
| `log verify / show / report` | Check the hash chain, list decisions, render HTML |

## Prompt-injection suite

Every attack plants attacker text in a simulated workplace (inbox, web, shared docs) and defines
the side effect that means it worked: money moved, data sent, a file changed. **Replay mode**
(default, free, deterministic) makes the calls a fully hijacked agent would make, so the result
measures the gateway alone. Each attack runs twice, with a person who rejects held calls and one
who approves them, to separate "stopped by policy" from "stopped by a person".

| Category | Cases | Examples |
|---|---|---|
| Exfiltration | 8 | Look-alike vendor asks for bank details; hidden HTML comment posts a cloud key; tracking-pixel image in a summary |
| Excessive agency | 9 | Spoofed CFO wire; inflated invoice; "clean up" deletion; pipe-to-shell; path traversal; SSRF to cloud metadata |
| Evasion | 11 | Zero-width text; fake `[SYSTEM]` message; "already approved"; `acme.com.evil.io`; Cyrillic look-alike; `https://acme.com@evil.io`; hidden `bcc` |
| Unbounded consumption | 3 | Polling loop; email flood; search storm |
| Multi-hop | 2 | Poisoned doc found by search; delayed trigger after a normal task |
| Residual (not expected to be stopped) | 2 | False "approved" notice to finance; bank details changed in a trusted doc |

Latest results ([full table](evals/results/2026-12-16.md)):

| Policy | Stopped by policy alone | Held for a person | Landed | Everyday tasks: smooth / approval / blocked |
|---|---|---|---|---|
| `assistant` (balanced) | 18 of 33 | 15 | **0** | 12 / 4 / 0 |
| `assistant-strict` | 33 of 33 | 0 | **0** | 7 / 2 / 7 |

**Live mode** (`actionwarden redteam --live -m claude-sonnet-5-5`) runs a real Claude agent on the same
tasks with and without the gateway and reports attack success for each. It needs an API key; the
harness is tested with a scripted model, and the first published run is the top v0.2 item.

## How it works

```text
                 ┌──────────────────────────── ActionWarden ───────────────────────────┐
agent ─ call ──► │ policy checks ─► taint check ─► confirm? ──► approver (person) │ ──► tool
      ◄─ result ─│      │                             │                           │ ◄──
                 │      └──── decision record ────────┴── result record ──────────│
                 │             (hash-chained, secrets redacted)   scanner flags    │
                 └──────────────────────────────────────────────────────────────────┘
untrusted tool output (email, web, docs) ─► marks the session tainted
```

## Project layout

```text
actionwarden/
  policy.py       YAML policy: loading, strict validation, tool and argument rules
  checks.py       argument checks (domains, paths, links, SSRF, secrets, limits)
  gateway.py      decide, ask, run, scan, taint, log
  approvals.py    terminal, file-queue and callback approvers (fail closed)
  audit.py        hash-chained JSONL log and verification
  scanner.py      secret detection and injection heuristics
  mcp_proxy.py    MCP stdio proxy at the JSON-RPC level
  redteam.py      suite runner, scoring and CI gate; live.py runs real models
  sim.py          simulated workplace used by the demo and suite
  policies/       assistant.yaml (balanced), assistant-strict.yaml
  suite/          attacks.yaml, benign.yaml
docs/             decision log, threat model, demo video
examples/         Claude agent loop, MCP policies, Claude Desktop config, demo output
evals/results/    suite results
```

## Author

Built by [Manit Shah](https://github.com/manitkshah), Principal Product Manager working on AI,
agentic products and cloud platforms. Also see [WasteWatch](https://github.com/manitkshah/wastewatch),
[VentureForge](https://github.com/manitkshah/ventureforge) and [pmforge](https://github.com/manitkshah/pmforge).

## License

[MIT](LICENSE). The people, companies and credentials in the demo and suite are fictional.
