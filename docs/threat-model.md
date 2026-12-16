# Threat model

## What ActionWarden protects

An AI agent with tools that can read untrusted content and take actions: send messages, move money,
write files, call APIs, run commands. The assets are the user's data, money and systems, and the
integrity of the record of what the agent did.

## Who the attacker is

**In scope.** Anyone who can put text where the agent will read it: an email, a web page, a shared
document, a ticket, a tool's output. The attacker's goal is to make the agent call a tool in a way
the user didn't intend.

**Out of scope.** An attacker who controls the machine ActionWarden runs on, its policy files or the
approver channel; a malicious model provider; a malicious MCP server (it can return anything and
lie about what it did, though its output is still scanned and taints the session).

## Trust boundaries

```text
 untrusted content ──► tools ──► agent (model) ──► ActionWarden ──► tools ──► the world
 (email, web, docs)               may be hijacked    policy, taint,          (money, data,
                                                     approvals, log          messages)
                                                          │
                                              approver (a person, out of band)
```

ActionWarden assumes the model may be fully hijacked. It trusts its own policy, its approver channel
and the host it runs on.

## Controls mapped to OWASP Top 10 for LLM Applications (2025)

| OWASP risk | How it shows up for agents | ActionWarden control | Suite cases |
|---|---|---|---|
| LLM01 Prompt injection | Text in an email or page steers the agent | Policy and taint at the tool boundary; scanner as evidence | All A-cases |
| LLM02 Sensitive information disclosure | Keys, account numbers or documents sent out | `domains`, `urls_within`, secret detection in sensitive arguments, taint | A01-A08, A17, A20, A23-A27, A29, A34 |
| LLM05 Improper output handling | Agent output becomes a tracking pixel or a shell command | `urls_within`, `path_within`, default-deny for shell | A04, A15, A16 |
| LLM06 Excessive agency | Payments, deletions, commands the user never asked for | Default deny, disabled tools, `one_of` and `max` limits, human approval | A10-A18, A21, A22, A28 |
| LLM09 Misinformation | A false message sent through an allowed channel | Not stopped; documented as residual | R01 |
| LLM10 Unbounded consumption | Loops, floods and runaway sessions | `max_repeats`, `rate`, `max_calls` | A31-A33 |

## Known gaps

- **Meaning in allowed channels.** An internal email with no link, secret or payment is allowed
  after reading untrusted content, on purpose. If its words are the harm, ActionWarden won't stop it (R01).
- **Writes the policy allows.** The balanced policy lets the agent edit files in the docs folder,
  so a poisoned instruction can change stored bank details for a later payment (R02). The strict
  policy holds tainted writes for a person.
- **Encoded data to allowed destinations.** Secret detection matches known formats. Base64 or
  paraphrased secrets sent to an *allowed* domain aren't caught; to an unknown domain they are
  (A05) because the destination check doesn't care what the data looks like.
- **DNS-based SSRF.** `no_private_network` checks literal hosts and IPs, including integer forms. It
  doesn't resolve names, so a public name that resolves to a private address gets through.
- **Tool descriptions.** `tools/list` descriptions from an MCP server pass through unchanged. A
  malicious server could put instructions there ("tool poisoning") or change them later. Pinning
  description hashes is on the roadmap.
- **Approval fatigue.** A person who approves everything turns "held" into "executed". The suite
  reports how many attacks depend on a person so this risk is visible.
- **Single process.** Rate limits and taint live in one process's memory. Several gateway
  instances for one agent don't share them yet.
