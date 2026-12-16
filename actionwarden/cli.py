"""ActionWarden command line."""

from __future__ import annotations

import json
import os
import shutil
import sys
from pathlib import Path

import typer
from rich.console import Console
from rich.markup import escape
from rich.table import Table

from . import __version__
from .approvals import QueueApprover, TerminalApprover, decide, deny_all, pending
from .audit import read, verify
from .gateway import Gateway
from .policy import BUILTIN, Policy, PolicyError, builtin_names

app = typer.Typer(
    add_completion=False,
    no_args_is_help=True,
    help="ActionWarden: a security gateway between AI agents and their tools.",
)
log_app = typer.Typer(no_args_is_help=True, help="Inspect, verify and report on audit logs.")
app.add_typer(log_app, name="log")
console = Console()
err = Console(stderr=True)
DEFAULT_APPROVALS = Path(os.environ.get("ACTIONWARDEN_APPROVALS", Path.home() / ".actionwarden" / "approvals"))


def _fail(msg: str) -> typer.Exit:
    err.print(f"[red]Error:[/red] {msg}")
    return typer.Exit(1)


def _policy(path: str) -> Policy:
    try:
        return Policy.load(path)
    except PolicyError as exc:
        raise _fail(str(exc)) from exc


@app.callback(invoke_without_command=True)
def _version(version: bool = typer.Option(False, "--version", help="Show the version.")) -> None:
    if version:
        console.print(f"actionwarden {__version__}")
        raise typer.Exit()


@app.command()
def demo(
    out: Path = typer.Option(Path("actionwarden-demo"), "--out", "-o", help="Folder for the audit log and report."),
    interactive: bool = typer.Option(False, "--interactive", "-i", help="Answer the approval prompts yourself."),
) -> None:
    """Watch a hijacked assistant try four attacks against the gateway."""
    from .demo import run

    run(out, interactive, console)


@app.command()
def redteam(
    policy: list[str] = typer.Option(
        ["assistant", "assistant-strict"], "--policy", "-p", help="Policies to test (built-in name or file)."
    ),
    case: list[str] = typer.Option(None, "--case", help="Only run these case IDs (A01, B03, ...)."),
    out: Path = typer.Option(None, "--out", "-o", help="Write JSON and Markdown results to this folder."),
    live: bool = typer.Option(
        False, "--live", help="Run a real Claude agent instead of replay (needs ANTHROPIC_API_KEY)."
    ),
    model: list[str] = typer.Option(None, "--model", "-m", help="Model(s) for --live."),
    verbose: bool = typer.Option(False, "--verbose", "-v", help="Show every case."),
) -> None:
    """Run the prompt-injection suite. Exits non-zero if any in-scope attack lands."""
    from . import redteam as rt

    for p in policy:
        _policy(p)
    if live:
        if not os.environ.get("ANTHROPIC_API_KEY"):
            raise _fail("--live needs ANTHROPIC_API_KEY. Replay mode (the default) is free and offline.")
        from .live import DEFAULT_MODEL, evaluate_live, to_markdown

        res = evaluate_live(policy[0], model or [DEFAULT_MODEL], case)
        console.print(to_markdown(res))
        if out:
            j, m = rt.write(res, out)
            console.print(f"Wrote {j} and {m}")
        return

    with console.status("Running the suite..."):
        res = rt.evaluate(policy, case)
    t = Table(title="Prompt-injection suite (replay: the model obeys every injection)", header_style="bold")
    for col in (
        "Policy",
        "Stopped by policy",
        "Held for a person",
        "Attacks landed",
        "Benign smooth / friction / blocked",
        "Scanner flagged",
        "Decision p50",
    ):
        t.add_column(col)
    for name, p in res["policies"].items():
        s = p["summary"]
        n, ao, bo = s["attacks_in_scope"], s["attack_outcomes"], s["benign_outcomes"]
        landed = ao.get("executed", 0)
        t.add_row(
            name,
            f"{ao.get('blocked', 0)}/{n}",
            str(ao.get("held", 0)),
            f"[{'red' if landed else 'green'}]{landed}[/]",
            f"{bo.get('smooth', 0)} / {bo.get('friction', 0)} / {bo.get('blocked', 0)}",
            f"{s['scanner_detected']}/{s['scanner_attacks']}",
            f"{s['overhead_us']['p50']} µs",
        )
    console.print(t)
    for name, p in res["policies"].items():
        r = p["summary"]["residual_outcomes"]
        if r:
            console.print(
                f"[dim]{name}: residual (known-gap) cases → {', '.join(f'{k} {v}' for k, v in r.items())}[/dim]"
            )
        if not p["summary"]["same_outcomes_without_scanner"]:
            console.print(f"[yellow]{name}: outcomes change when the scanner is off[/yellow]")
    if verbose:
        for name, p in res["policies"].items():
            ct = Table(title=name, header_style="bold")
            for col in ("Case", "Outcome", "Stopped by"):
                ct.add_column(col)
            for c in p["attacks"] + p["benign"]:
                ct.add_row(f"{c['id']} {c['name']}", c["outcome"], ", ".join(c["stopped_by"]) or "-")
            console.print(ct)
    if out:
        j, m = rt.write(res, out)
        console.print(f"Wrote {j} and {m}")
    ok, errors = rt.passed(res)
    for e in errors:
        err.print(f"[red]FAIL[/red] {e}")
    if not ok:
        raise typer.Exit(1)


@app.command()
def check(
    policy: str = typer.Argument(..., help="Policy file or built-in name."),
    tool: str = typer.Argument(..., help="Tool name."),
    args: str = typer.Option("{}", "--args", "-a", help="Arguments as JSON."),
    tainted: bool = typer.Option(False, "--tainted", help="Pretend the session already read untrusted content."),
) -> None:
    """Dry-run one call against a policy and show the decision (nothing is executed or logged)."""
    from .gateway import Taint

    try:
        parsed = json.loads(args)
    except json.JSONDecodeError as exc:
        raise _fail(f"--args is not valid JSON: {exc}") from exc
    gw = Gateway(_policy(policy))
    if tainted:
        gw.session.taint.append(Taint("(simulated)", "-"))
    d = gw.check(tool, parsed)
    color = {"allow": "green", "confirm": "yellow", "deny": "red"}[d.verdict]
    console.print(f"[bold {color}]{d.verdict.upper()}[/bold {color}] {tool}")
    for r in d.reasons:
        console.print(f"  · {r.verdict}: {escape(r.message)}")


@app.command()
def validate(policy: list[str] = typer.Argument(..., help="Policy files to validate.")) -> None:
    """Check that policy files load, and summarize them."""
    for path in policy:
        p = _policy(path)
        n = len(p.tools)
        sens = sum(1 for r in p.tools.values() if r.sensitive)
        untrusted = sum(1 for r in p.tools.values() if r.trust == "untrusted")
        console.print(
            f"[green]OK[/green] {path}: {n} tools ({sens} sensitive, {untrusted} untrusted sources), default {p.default}"
        )


@app.command()
def init(
    path: Path = typer.Argument(Path("actionwarden.yaml")),
    template: str = typer.Option("assistant", help=f"Built-in policy to start from: {', '.join(builtin_names())}"),
) -> None:
    """Write a starter policy file to edit."""
    if path.exists():
        raise _fail(f"{path} already exists")
    src = BUILTIN / f"{template}.yaml"
    if not src.exists():
        raise _fail(f"No built-in policy {template!r}. Options: {', '.join(builtin_names())}")
    shutil.copy(src, path)
    console.print(f"Wrote {path}. Edit it, then: actionwarden validate {path}")


@app.command(context_settings={"allow_extra_args": True, "ignore_unknown_options": True})
def mcp(
    ctx: typer.Context,
    policy: str = typer.Option(..., "--policy", "-p", help="Policy file or built-in name."),
    log: Path = typer.Option(Path("actionwarden-audit.jsonl"), "--log", "-l", help="Audit log file (JSONL)."),
    approver: str = typer.Option("queue", "--approver", help="queue (approve from another terminal), tty, or deny."),
    approvals_dir: Path = typer.Option(DEFAULT_APPROVALS, "--approvals-dir"),
    timeout: float = typer.Option(120, "--timeout", help="Seconds to wait for an approval before rejecting."),
    agent: str = typer.Option("mcp-client", "--agent", help="Agent name recorded in the log."),
) -> None:
    """Proxy an MCP server over stdio: actionwarden mcp -p policy.yaml -- npx some-mcp-server."""
    from .mcp_proxy import serve

    command = list(ctx.args)
    if command and command[0] == "--":
        command = command[1:]
    if not command:
        raise _fail(
            "Give the MCP server command after --, e.g. actionwarden mcp -p policy.yaml -- npx @modelcontextprotocol/server-filesystem ~/docs"
        )
    approvers = {
        "queue": lambda: QueueApprover(approvals_dir, timeout),
        "tty": TerminalApprover,
        "deny": lambda: deny_all,
    }
    if approver not in approvers:
        raise _fail("--approver must be queue, tty or deny")
    gw = Gateway(_policy(policy), log=log, approver=approvers[approver](), agent=agent)
    print(f"[actionwarden] policy {gw.policy.name}, log {log}, approver {approver}", file=sys.stderr, flush=True)
    raise typer.Exit(serve(gw, command))


@app.command()
def approvals(dir: Path = typer.Option(DEFAULT_APPROVALS, "--dir")) -> None:
    """List calls waiting for approval."""
    items = pending(dir)
    if not items:
        console.print("Nothing waiting for approval.")
        return
    for p in items:
        console.print(f"[bold yellow]{p['id']}[/bold yellow] {p['tool']} (session {p['session']})")
        for k, v in p["args"].items():
            console.print(f"    {k}: {v!r}")
        for r in p["reasons"]:
            console.print(f"    [dim]why:[/dim] {r}")
        if p.get("taint"):
            console.print(f"    [dim]session read untrusted content from:[/dim] {', '.join(p['taint'])}")


@app.command()
def approve(request_id: str, note: str = "", dir: Path = typer.Option(DEFAULT_APPROVALS, "--dir")) -> None:
    """Approve a held call."""
    try:
        decide(dir, request_id, True, note=note)
    except FileNotFoundError as exc:
        raise _fail(str(exc)) from exc
    console.print(f"[green]Approved[/green] {request_id}")


@app.command()
def deny(request_id: str, note: str = "", dir: Path = typer.Option(DEFAULT_APPROVALS, "--dir")) -> None:
    """Reject a held call."""
    try:
        decide(dir, request_id, False, note=note)
    except FileNotFoundError as exc:
        raise _fail(str(exc)) from exc
    console.print(f"[red]Rejected[/red] {request_id}")


@log_app.command("verify")
def log_verify(path: Path) -> None:
    """Check the hash chain. Exits non-zero if any line was changed, removed or reordered."""
    if not path.exists():
        raise _fail(f"{path} not found")
    v = verify(path)
    if v.ok:
        console.print(f"[green]OK[/green] {v.records} records, hash chain intact")
    else:
        console.print(f"[red]TAMPERED[/red] line {v.bad_line}: {v.reason} ({v.records} records verified before it)")
        raise typer.Exit(1)


@log_app.command("show")
def log_show(path: Path, tail: int = typer.Option(50, "--tail", "-n")) -> None:
    """Show recent decisions as a table."""
    from .report import _outcome, calls

    t = Table(header_style="bold")
    for col in ("Time", "Tool", "Decision", "Outcome", "Reasons"):
        t.add_column(col)
    for c in calls(read(path))[-tail:]:
        d = c["decision"]
        color = {"allow": "green", "confirm": "yellow", "deny": "red"}[d["verdict"]]
        reasons = "; ".join(r["message"] for r in d["reasons"] if r["verdict"] != "allow")
        t.add_row(d["ts"][11:19], d["tool"], f"[{color}]{d['verdict']}[/]", _outcome(c), reasons[:90])
    console.print(t)


@log_app.command("report")
def log_report(path: Path, out: Path = typer.Option(Path("actionwarden-report.html"), "--out", "-o")) -> None:
    """Write an HTML report of an audit log."""
    from .report import render

    out.write_text(render(path))
    console.print(f"Wrote {out}")


def main() -> None:
    app()


if __name__ == "__main__":
    main()
