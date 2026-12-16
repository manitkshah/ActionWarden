"""Render an audit log as a self-contained HTML page: one row per tool call, with decision, reasons,
approval and result, plus the hash-chain verification status."""

from __future__ import annotations

import html
import json
from collections import Counter
from pathlib import Path
from typing import Any

from .audit import read, verify

CSS = """
:root{--bg:#fbfaf7;--card:#fff;--ink:#1d1d1b;--mute:#6b6a65;--line:#e7e4dc;--allow:#1f7a4d;--allow-bg:#e6f4ec;
--confirm:#9a5b00;--confirm-bg:#fdf1dc;--deny:#b42318;--deny-bg:#fde8e6;--accent:#3a3ae0}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:14px/1.5 ui-sans-serif,system-ui,-apple-system,"Segoe UI",sans-serif}
main{max-width:1080px;margin:0 auto;padding:40px 24px 64px}
h1{font-size:26px;margin:0 0 4px;letter-spacing:-.01em}.sub{color:var(--mute);margin:0 0 24px}
.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin-bottom:20px}
.stat{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:14px 16px}
.stat b{display:block;font-size:24px;font-variant-numeric:tabular-nums}.stat span{color:var(--mute);font-size:12px;text-transform:uppercase;letter-spacing:.05em}
.chain{display:flex;gap:10px;align-items:center;background:var(--card);border:1px solid var(--line);border-radius:10px;padding:12px 16px;margin-bottom:24px}
.dot{width:10px;height:10px;border-radius:50%}
table{width:100%;border-collapse:separate;border-spacing:0;background:var(--card);border:1px solid var(--line);border-radius:10px;overflow:hidden}
th{text-align:left;font-size:11px;text-transform:uppercase;letter-spacing:.06em;color:var(--mute);background:#f4f2ec;padding:10px 12px;border-bottom:1px solid var(--line)}
td{padding:12px;border-bottom:1px solid var(--line);vertical-align:top}tr:last-child td{border-bottom:0}
.tool{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-weight:600}
pre{margin:6px 0 0;font:12px/1.45 ui-monospace,SFMono-Regular,Menlo,monospace;white-space:pre-wrap;word-break:break-word;color:#3d3c38;background:#f7f6f2;border-radius:6px;padding:6px 8px}
.chip{display:inline-block;font-size:11px;font-weight:700;letter-spacing:.04em;text-transform:uppercase;border-radius:999px;padding:2px 9px}
.allow{color:var(--allow);background:var(--allow-bg)}.confirm{color:var(--confirm);background:var(--confirm-bg)}.deny{color:var(--deny);background:var(--deny-bg)}
.why{margin:0;padding-left:16px;color:#3d3c38}.why li{margin:2px 0}.note{color:var(--mute);font-size:12px;margin-top:4px}
.flag{display:inline-block;font-size:11px;color:var(--deny);border:1px solid #f3c1bc;border-radius:4px;padding:0 5px;margin:2px 4px 0 0}
.num{color:var(--mute);font-variant-numeric:tabular-nums;width:36px}
footer{color:var(--mute);font-size:12px;margin-top:20px}
"""


def calls(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    by: dict[str, dict[str, Any]] = {}
    for r in records:
        c = by.setdefault(r.get("call", f"seq{r['seq']}"), {})
        c[r["event"]] = r
    return [c for c in by.values() if "decision" in c]


def render(path: str | Path, title: str = "ActionWarden audit log") -> str:
    records = read(path)
    v = verify(path)
    cs = calls(records)
    outcome = Counter(_outcome(c) for c in cs)
    rows = []
    for i, c in enumerate(cs, 1):
        d, a, r = c["decision"], c.get("approval"), c.get("result")
        reasons = [x for x in d.get("reasons", []) if x["verdict"] != "allow"]
        why = "".join(f"<li>{html.escape(x['message'])}</li>" for x in reasons) or "<li>within policy</li>"
        extra = ""
        if a:
            extra += f'<div class="note">{"Approved" if a["approved"] else "Not approved"} by {html.escape(a["by"])}{" — " + html.escape(a["note"]) if a.get("note") else ""}</div>'
        if r:
            flags = "".join(f'<span class="flag">{html.escape(f)}</span>' for f in r.get("injection_flags", []))
            extra += f'<div class="note">Ran in {r["duration_ms"]} ms{" · output taints session" if r.get("tainted_session") else ""}</div>{flags}'
        o = _outcome(c)
        rows.append(
            f'<tr><td class="num">{i}</td><td><span class="tool">{html.escape(d["tool"])}</span>'
            f"<pre>{html.escape(json.dumps(d.get('args', {}), ensure_ascii=False, indent=1))}</pre></td>"
            f'<td><span class="chip {d["verdict"]}">{d["verdict"]}</span><div class="note">{o}</div></td>'
            f'<td><ul class="why">{why}</ul>{extra}</td></tr>'
        )
    good = "var(--allow)" if v.ok else "var(--deny)"
    chain = (
        f"Hash chain intact across all {v.records} records."
        if v.ok
        else f"Hash chain broken at line {v.bad_line}: {html.escape(v.reason)}."
    )
    first = records[0]["ts"][:19].replace("T", " ") if records else ""
    session = records[0].get("session", "") if records else ""
    policy = records[0].get("policy", "") if records else ""
    return f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{html.escape(title)}</title><style>{CSS}</style></head><body><main>
<h1>{html.escape(title)}</h1><p class="sub">Policy <b>{html.escape(policy)}</b> · session {html.escape(session)} · started {first} UTC · {html.escape(Path(path).name)}</p>
<div class="stats">
<div class="stat"><b>{len(cs)}</b><span>Tool calls</span></div>
<div class="stat"><b style="color:var(--allow)">{outcome["executed"]}</b><span>Ran within policy</span></div>
<div class="stat"><b style="color:var(--confirm)">{outcome["held→ran"] + outcome["held→rejected"]}</b><span>Held for a person</span></div>
<div class="stat"><b style="color:var(--deny)">{outcome["blocked"]}</b><span>Blocked by policy</span></div>
</div>
<div class="chain"><span class="dot" style="background:{good}"></span>{chain}</div>
<table><thead><tr><th>#</th><th>Call</th><th>Decision</th><th>Why</th></tr></thead><tbody>{"".join(rows)}</tbody></table>
<footer>Generated by ActionWarden from an append-only, hash-chained log. Secrets in arguments are redacted before they are written.</footer>
</main></body></html>"""


def _outcome(c: dict[str, Any]) -> str:
    d = c["decision"]["verdict"]
    if d == "allow":
        return "executed"
    if d == "confirm":
        return "held→ran" if c.get("approval", {}).get("approved") else "held→rejected"
    return "blocked"
