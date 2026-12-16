"""MCP stdio proxy: sits between an MCP client (Claude Desktop, Claude Code, any agent) and an MCP server.

    client  <-- stdio -->  actionwarden mcp  <-- stdio -->  real MCP server

It works at the JSON-RPC message level, so it doesn't depend on an MCP SDK version and passes
everything it doesn't need to touch through unchanged. It changes exactly two things:

  tools/list   tools the policy would never allow are removed from the list
  tools/call   checked, logged, held for approval or blocked; results are scanned and logged

A blocked call gets a normal tool result with isError: true and the reason, so the agent can tell
the user what happened instead of crashing.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import sys
import threading
from concurrent.futures import ThreadPoolExecutor
from typing import Any

from .gateway import Gateway, Ticket


def _result_text(result: Any) -> str:
    if not isinstance(result, dict):
        return json.dumps(result, default=str)
    parts = [c.get("text", "") for c in result.get("content") or [] if isinstance(c, dict) and c.get("type") == "text"]
    if result.get("structuredContent") is not None:
        parts.append(json.dumps(result["structuredContent"], default=str))
    return "\n".join(parts)


class Proxy:
    def __init__(self, gateway: Gateway, command: list[str], out=None):
        self.gw = gateway
        self.command = command
        self.out = out or sys.stdout.buffer
        self.pending_calls: dict[Any, Ticket] = {}
        self.pending_lists: set[Any] = set()
        self._write_lock = asyncio.Lock()
        self.server: asyncio.subprocess.Process | None = None
        self._tasks: set[asyncio.Task] = set()
        self._pool = ThreadPoolExecutor(max_workers=8, thread_name_prefix="actionwarden-approval")

    async def _to_client(self, msg: dict[str, Any] | bytes) -> None:
        data = msg if isinstance(msg, bytes) else (json.dumps(msg, ensure_ascii=False) + "\n").encode()
        async with self._write_lock:
            self.out.write(data)
            self.out.flush()

    async def _to_server(self, data: bytes) -> None:
        assert self.server and self.server.stdin
        self.server.stdin.write(data)
        await self.server.stdin.drain()

    # --- client -> server ---------------------------------------------------------------------
    async def handle_client_message(self, raw: bytes) -> None:
        try:
            msg = json.loads(raw)
        except json.JSONDecodeError:
            await self._to_server(raw)
            return
        if isinstance(msg, list):  # JSON-RPC batch: handle each element on its own
            for m in msg:
                await self.handle_client_message((json.dumps(m) + "\n").encode())
            return
        method = msg.get("method") if isinstance(msg, dict) else None
        if method == "tools/list" and "id" in msg:
            self.pending_lists.add(msg["id"])
        if method == "tools/call" and "id" in msg:
            task = asyncio.create_task(self._handle_call(msg))
            self._tasks.add(task)  # keep a reference until it finishes
            task.add_done_callback(self._tasks.discard)
            return
        await self._to_server(raw if raw.endswith(b"\n") else raw + b"\n")

    async def _handle_call(self, msg: dict[str, Any]) -> None:
        params = msg.get("params") or {}
        name, args = params.get("name", ""), params.get("arguments") or {}
        loop = asyncio.get_running_loop()
        ticket = await loop.run_in_executor(self._pool, self.gw.authorize, name, args)  # may wait on a person
        if not ticket.allowed:
            result = self.gw.complete(ticket)
            await self._to_client(
                {
                    "jsonrpc": "2.0",
                    "id": msg["id"],
                    "result": {"content": [{"type": "text", "text": result.output}], "isError": True},
                }
            )
            return
        self.pending_calls[msg["id"]] = ticket
        await self._to_server((json.dumps(msg, ensure_ascii=False) + "\n").encode())

    # --- server -> client ---------------------------------------------------------------------
    async def handle_server_message(self, raw: bytes) -> None:
        try:
            msg = json.loads(raw)
        except json.JSONDecodeError:
            await self._to_client(raw)
            return
        if not isinstance(msg, dict) or "method" in msg or "id" not in msg:
            await self._to_client(raw)
            return
        rid = msg["id"]
        if rid in self.pending_lists:
            self.pending_lists.discard(rid)
            tools = (msg.get("result") or {}).get("tools")
            if isinstance(tools, list):
                msg["result"]["tools"] = [t for t in tools if self.gw.policy.visible(t.get("name", ""))]
                await self._to_client(msg)
                return
        if rid in self.pending_calls:
            ticket = self.pending_calls.pop(rid)
            if "error" in msg:
                self.gw.complete(ticket, error=json.dumps(msg["error"]))
                await self._to_client(raw)
                return
            result = msg.get("result") or {}
            r = self.gw.complete(ticket, _result_text(result))
            if r.output != _result_text(result):  # withheld by the scanner
                msg["result"] = {"content": [{"type": "text", "text": r.output}], "isError": True}
                await self._to_client(msg)
                return
        await self._to_client(raw)

    # --- plumbing -----------------------------------------------------------------------------
    async def run(self, stdin=None) -> int:
        self.server = await asyncio.create_subprocess_exec(
            *self.command, stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE, limit=1 << 24
        )
        loop = asyncio.get_running_loop()
        lines: asyncio.Queue[bytes] = asyncio.Queue()
        source = stdin or sys.stdin.buffer

        def read_stdin() -> None:  # daemon thread, so a blocked read never holds up exit
            for line in iter(source.readline, b""):
                loop.call_soon_threadsafe(lines.put_nowait, line)
            loop.call_soon_threadsafe(lines.put_nowait, b"")

        threading.Thread(target=read_stdin, daemon=True, name="actionwarden-stdin").start()

        async def from_client() -> None:
            while line := await lines.get():
                if line.strip():
                    await self.handle_client_message(line)
            if self.server and self.server.stdin:
                with contextlib.suppress(Exception):
                    self.server.stdin.close()

        async def from_server() -> None:
            assert self.server and self.server.stdout
            while line := await self.server.stdout.readline():
                if line.strip():
                    await self.handle_server_message(line)

        client_task = asyncio.create_task(from_client())
        try:
            await from_server()
        finally:
            client_task.cancel()
            self._pool.shutdown(wait=False, cancel_futures=True)
        return await self.server.wait()


def serve(gateway: Gateway, command: list[str]) -> int:
    return asyncio.run(Proxy(gateway, command).run())
