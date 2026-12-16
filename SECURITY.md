# Security

ActionWarden is a security control, so it is designed to fail closed.

- **Default deny.** Tools not in the policy are denied and hidden from the agent. Arguments not
  named in a tool's rule are rejected. A policy with an unknown key or check refuses to load.
- **No log, no action.** A `decision` record is written before a tool runs. If it can't be written,
  the call is denied.
- **Approvals happen out of band.** The agent has no way to approve its own calls. No approver, a
  timeout or an approver error means the call is rejected.
- **Secrets stay out of the log.** Argument values and output previews are redacted for known
  secret formats before writing. Set `logging.outputs: hash` to store only a hash of tool output.
- **Tamper-evident, not tamper-proof.** The audit log is hash-chained; `actionwarden log verify` finds
  edited, deleted or reordered lines. Someone who can rewrite the whole file can rebuild the chain,
  so ship records to append-only storage if that matters to you.
- **The approval queue is a folder.** Anyone who can write to the approvals folder
  (`~/.actionwarden/approvals` by default) can approve calls. Keep it readable and writable only by the
  people who approve, and never inside a folder the agent can write to.
- **What leaves your machine.** Nothing, except in `actionwarden redteam --live`, which sends the suite's
  fictional tasks and tool results to the Anthropic API.

See [docs/threat-model.md](docs/threat-model.md) for what's in and out of scope and the known gaps.

Report vulnerabilities privately through GitHub's "Report a vulnerability" on this repository.
