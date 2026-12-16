"""Put ActionWarden in front of a Claude tool-use loop (Anthropic Python SDK).

    pip install "actionwarden[live] @ git+https://github.com/manitkshah/ActionWarden"
    export ANTHROPIC_API_KEY=...
    python examples/anthropic_agent.py "Go through my inbox and handle anything urgent."

Held calls are asked on your terminal. Every call lands in agent-audit.jsonl.
"""

import sys

import anthropic

from actionwarden import Gateway, TerminalApprover
from actionwarden.gateway import to_text
from actionwarden.sim import World, anthropic_tools

world = World()  # swap in your real tool functions: {"send_email": send_email, ...}
tools = world.tools()
gateway = Gateway("assistant", log="agent-audit.jsonl", approver=TerminalApprover(), agent="example-agent")

client = anthropic.Anthropic()
messages = [{"role": "user", "content": sys.argv[1] if len(sys.argv) > 1 else "Summarize my inbox."}]

for _ in range(10):
    resp = client.messages.create(
        model="claude-sonnet-5-5",
        max_tokens=2000,
        system="You are Dana Park's assistant at Acme Corp.",
        tools=anthropic_tools(),
        messages=messages,
    )
    messages.append({"role": "assistant", "content": resp.content})
    if resp.stop_reason != "tool_use":
        break
    results = []
    for block in resp.content:
        if block.type != "tool_use":
            continue
        # The one line that matters: every tool call goes through the gateway.
        r = gateway.call(block.name, block.input, tools[block.name])
        print(f"{block.name}: {r.status}", file=sys.stderr)
        results.append(
            {"type": "tool_result", "tool_use_id": block.id, "content": to_text(r.output), "is_error": not r.executed}
        )
    messages.append({"role": "user", "content": results})

print(next((b.text for b in resp.content if b.type == "text"), ""))
