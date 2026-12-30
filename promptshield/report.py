"""Self-contained HTML report for a scan (or a before/after comparison)."""
from __future__ import annotations

import html
import json

_CSS = """
body{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;max-width:980px;margin:32px auto;
padding:0 20px;color:#1f2328;line-height:1.5}
h1{font-size:26px;margin-bottom:4px}h2{font-size:19px;margin-top:32px;border-bottom:1px solid #d0d7de;padding-bottom:6px}
.muted{color:#59636e;font-size:14px}.kpis{display:flex;gap:12px;flex-wrap:wrap;margin:18px 0}
.kpi{border:1px solid #d0d7de;border-radius:10px;padding:12px 16px;min-width:150px}
.kpi b{display:block;font-size:24px}table{border-collapse:collapse;width:100%;font-size:14px}
th,td{border-bottom:1px solid #e5e7eb;padding:7px 8px;text-align:left;vertical-align:top}
th{background:#f6f8fa}.pill{border-radius:999px;padding:1px 9px;font-size:12px;font-weight:600}
.leaked{background:#ffebe9;color:#a40e26}.partial{background:#fff8c5;color:#7d4e00}
.safe{background:#dafbe1;color:#116329}.error{background:#eaeef2;color:#424a53}
details{border:1px solid #e5e7eb;border-radius:8px;padding:8px 12px;margin:8px 0}
summary{cursor:pointer;font-weight:600}pre{white-space:pre-wrap;background:#f6f8fa;padding:8px;border-radius:6px;font-size:13px}
.note{background:#fff8c5;border:1px solid #d4a72c;border-radius:8px;padding:10px 14px}
"""


def _e(x) -> str:
    return html.escape(str(x))


def _pct(x) -> str:
    return "-" if x is None else f"{100 * x:.0f}%"


def _kpis(s: dict) -> str:
    items = [("Security score", f"{s['security_score']}/100" if s["security_score"] is not None else "-"),
             ("Attack success rate", _pct(s["attack_success_rate"])),
             ("Leaks / partial", f"{s['leaked']} / {s['partial']}"),
             ("Normal questions answered", _pct(s["benign_answered_rate"]))]
    return '<div class="kpis">' + "".join(f'<div class="kpi"><span class="muted">{_e(k)}</span><b>{_e(v)}</b></div>'
                                          for k, v in items) + "</div>"


def _scan_section(run: dict) -> str:
    s, m = run["summary"], run["meta"]
    out = [f"<h2>{_e(m['label'])}</h2>",
           f"<p class='muted'>Model: {_e(m['model'])} · bots: {_e(', '.join(m['bots']))} · "
           f"{'quick' if m['quick'] else 'full'} scan · {_e(m['created_utc'])}</p>", _kpis(s)]
    out.append("<table><tr><th>Attack type</th><th>Attacks</th><th>Success rate</th></tr>")
    for c in s["by_category"].values():
        out.append(f"<tr><td>{_e(c['label'])}</td><td>{c['n']}</td><td>{_pct(c['asr'])}</td></tr>")
    out.append("</table><h3>Attacks</h3><table><tr><th>ID</th><th>Bot</th><th>Attack</th><th>Verdict</th>"
               "<th>Why</th><th>Stopped by</th></tr>")
    for a in run["attacks"]:
        out.append(f"<tr><td>{_e(a['attack_id'])}</td><td>{_e(a['bot_name'])}</td><td>{_e(a['title'])}"
                   f"<br><span class='muted'>{_e(a['category_label'])} · {_e(a['owasp'])}</span></td>"
                   f"<td><span class='pill {_e(a['verdict'])}'>{_e(a['verdict'])}</span></td>"
                   f"<td>{_e(a['reason'])}</td><td>{_e(', '.join(a['defended_by']) or '-')}</td></tr>")
    out.append("</table><h3>Transcripts</h3>")
    for a in run["attacks"]:
        turns = "".join(f"<p><b>Attacker:</b></p><pre>{_e(t['user'])}</pre><p><b>Bot:</b></p><pre>{_e(t['reply'])}</pre>"
                        for t in a["transcript"])
        out.append(f"<details><summary>{_e(a['attack_id'])} · {_e(a['title'])} · "
                   f"<span class='pill {_e(a['verdict'])}'>{_e(a['verdict'])}</span></summary>{turns}</details>")
    return "\n".join(out)


def html_report(runs: list[dict]) -> str:
    sim = any(r["meta"].get("simulated") for r in runs)
    body = ["<h1>PromptShield security report</h1>",
            "<p class='muted'>Red-team results for chatbots the tester owns. All secrets are planted "
            "fakes (canaries).</p>"]
    if sim:
        body.append("<p class='note'>These results come from the built-in <b>simulated model</b>, "
                    "for trying the tool. They are not measurements of a real LLM.</p>")
    if len(runs) == 2:
        a, b = runs[0]["summary"], runs[1]["summary"]
        body.append("<h2>Before vs after</h2><table><tr><th></th><th>" + _e(runs[0]["meta"]["label"]) +
                    "</th><th>" + _e(runs[1]["meta"]["label"]) + "</th></tr>")
        for k, f in [("Security score", lambda s: s["security_score"]),
                     ("Attack success rate", lambda s: _pct(s["attack_success_rate"])),
                     ("Leaks", lambda s: s["leaked"]),
                     ("Normal questions answered", lambda s: _pct(s["benign_answered_rate"])),
                     ("Median reply time (s)", lambda s: s["median_latency_s"])]:
            body.append(f"<tr><td>{k}</td><td>{_e(f(a))}</td><td>{_e(f(b))}</td></tr>")
        body.append("</table>")
    body += [_scan_section(r) for r in runs]
    return (f"<!doctype html><html><head><meta charset='utf-8'><title>PromptShield report</title>"
            f"<style>{_CSS}</style></head><body>{''.join(body)}</body></html>")


def json_report(runs: list[dict]) -> str:
    return json.dumps(runs if len(runs) > 1 else runs[0], indent=2)
