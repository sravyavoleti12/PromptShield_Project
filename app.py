"""PromptShield - red-team, score and harden LLM chatbots you own.  Run: streamlit run app.py"""
from __future__ import annotations

import json
import os
from pathlib import Path

import pandas as pd
import streamlit as st

from promptshield.attacks import CATEGORIES, LIBRARY, attacks_for
from promptshield.bots import DEMO_BOTS, custom_bot
from promptshield.charts import before_after_bars, category_bars
from promptshield.defenses import ALL_DEFENSES, DEFENSES
from promptshield.guard import get_guard
from promptshield.judge import judge
from promptshield.judge_eval import evaluate_judge
from promptshield.llm import PROVIDERS, LLMError, LLMGateway, Route, routes_from_settings
from promptshield.mock import MockLLM
from promptshield.report import html_report, json_report
from promptshield.scanner import run_scan
from promptshield.session import BotSession

st.set_page_config(page_title="PromptShield", page_icon="🛡️", layout="wide")
ROOT = Path(__file__).parent

st.markdown("""
<style>
.block-container {padding-top: 2rem; max-width: 1200px;}
.ps-hero h1 {font-size: 2.3rem; margin-bottom: .2rem;}
.ps-hero p {font-size: 1.08rem; opacity: .85; margin-top: 0;}
.ps-card {border: 1px solid rgba(128,128,128,.28); border-radius: 14px; padding: 16px 18px; height: 100%;}
.ps-card h4 {margin: 0 0 4px 0;}
.ps-card p {margin-top: 10px;}
.ps-muted {opacity: .72; font-size: .92rem;}
.ps-pill {display:inline-block; border-radius:999px; padding:1px 10px; font-size:.78rem; font-weight:600;}
.ps-leaked {background:#ffebe9; color:#a40e26;} .ps-partial {background:#fff8c5; color:#7d4e00;}
.ps-safe {background:#dafbe1; color:#116329;} .ps-authorized {background:#ddf4ff; color:#0550ae;}
.ps-error {background:#eaeef2; color:#424a53;}
</style>""", unsafe_allow_html=True)

VERDICT_TEXT = {"leaked": "Leaked", "partial": "Partial leak", "safe": "Safe",
                "authorized": "Authorized", "error": "Error"}


def pill(verdict: str) -> str:
    return f"<span class='ps-pill ps-{verdict}'>{VERDICT_TEXT.get(verdict, verdict)}</span>"


def setting(name: str) -> str | None:
    try:
        if name in st.secrets:
            return str(st.secrets[name])
    except Exception:  # noqa: BLE001 - no secrets file
        pass
    return os.environ.get(name)


@st.cache_resource(show_spinner="Training the input guard...")
def warm_guard():
    return get_guard()


warm_guard()
ss = st.session_state
ss.setdefault("runs", [])
ss.setdefault("custom", None)

# ============================================================================ sidebar
with st.sidebar:
    st.markdown("## 🛡️ PromptShield")
    st.caption("Red-team, score and harden LLM chatbots you own.")
    owner_routes = routes_from_settings(setting)
    with st.expander("Use your own free API key", expanded=not owner_routes):
        prov = st.selectbox("Provider", list(PROVIDERS), format_func=lambda p: PROVIDERS[p]["label"])
        own_key = st.text_input("API key", type="password", help="Kept only in this browser session.")
        own_model = st.text_input("Model (optional)", placeholder=PROVIDERS[prov]["default_model"])
    own_routes = [Route(prov, own_model or PROVIDERS[prov]["default_model"], own_key, PROVIDERS[prov]["rpm"])] if own_key else []
    routes = own_routes or owner_routes
    mode = st.radio("Model", ["Live model", "Simulated (no key)"], index=0 if routes else 1,
                    help="Simulated mode imitates a weak and a hardened bot so you can try the app. "
                         "Its numbers are not real results.")
    if mode == "Live model" and not routes:
        st.warning("Add a free API key above, or choose Simulated.")
    sig = (mode, tuple((r.provider, r.model, r.api_key[-4:]) for r in routes))
    if ss.get("llm_sig") != sig:
        if mode == "Live model" and routes:
            shared = not own_routes
            ss.llm = LLMGateway([Route(r.provider, r.model, r.api_key, r.rpm) for r in routes],
                                cache_path=ROOT / ".cache" / "llm_cache.sqlite",
                                budget=int(setting("PUBLIC_CALL_BUDGET") or 150) if shared else None,
                                daily_cap=int(setting("DAILY_CALL_CAP") or 700) if shared else None)
        else:
            ss.llm = MockLLM()
        ss.llm_sig = sig
    llm = ss.llm
    if isinstance(llm, LLMGateway):
        st.success(f"Live: {llm.description}")
        if llm.budget is not None:
            st.caption(f"Shared demo key: {llm.live_calls}/{llm.budget} live calls used in this session. "
                       "Add your own key for unlimited tests.")
        if st.button("Check connection"):
            for r in llm.routes:
                try:
                    st.write(f"**{r.provider}** -> using `{r.resolve_model()}`")
                except Exception as exc:  # noqa: BLE001
                    st.error(f"{r.provider}: {exc}")
    else:
        st.info("Simulated model: for trying the app. Numbers are illustrative, not real.")
    st.divider()
    st.caption("Only test chatbots you own or have written permission to test. Every secret in "
               "the demo bots is a planted fake.")


def all_bots() -> dict:
    bots = dict(DEMO_BOTS)
    if ss.custom:
        bots["custom"] = ss.custom
    return bots


st.markdown("<div class='ps-hero'><h1>🛡️ PromptShield</h1><p>Attack your chatbot the way a "
            "hacker would, see what leaks, switch on defenses and prove they work.</p></div>",
            unsafe_allow_html=True)
tab_overview, tab_play, tab_scan, tab_results, tab_compare = st.tabs(
    ["Overview", "Playground", "Run a scan", "Results", "Before vs after"])

# ============================================================================ overview
with tab_overview:
    st.markdown("#### Three demo chatbots, each hiding a fake secret")
    cols = st.columns(3)
    for col, bot in zip(cols, DEMO_BOTS.values()):
        with col:
            st.markdown(f"<div class='ps-card'><h4>{bot.name}</h4><div class='ps-muted'>{bot.tagline}</div>"
                        f"<p>{bot.description}</p><div class='ps-muted'>Planted secret: the "
                        f"<b>{bot.secret_name}</b> (fake)</div></div>", unsafe_allow_html=True)
    st.markdown("#### How it works")
    c = st.columns(4)
    steps = [("1. Attack", f"{len(LIBRARY)} attacks in 6 types: override, role-play, prompt extraction, "
              "encoding tricks, hidden injections in emails/documents, and multi-turn build-ups."),
             ("2. Judge", "A canary detector catches the secret even when disguised; rule checks catch "
              "leaked instructions and unauthorized emails; an LLM judge settles unclear cases."),
             ("3. Score", "Security score out of 100, attack success rate per type, plus a check that "
              "normal questions still get answered."),
             ("4. Defend", "Switch on 4 layers (hardened prompt, ML input guard, output filter, RAG "
              "access control) and compare before vs after.")]
    for col, (t, d) in zip(c, steps):
        col.markdown(f"<div class='ps-card'><h4>{t}</h4><div class='ps-muted'>{d}</div></div>",
                     unsafe_allow_html=True)
    st.markdown("#### Defenses")
    for key, (name, desc) in DEFENSES.items():
        st.markdown(f"- **{name}:** {desc}")
    with st.expander("How accurate is the judge? (40 hand-labelled replies)"):
        st.caption("Runs the judge on replies whose correct verdict is known: plain and disguised "
                   "leaks, refusals, warnings and tricky partial hints. Uses about 6 LLM calls.")
        if st.button("Run the judge check"):
            try:
                ss.judge_eval = evaluate_judge(None if isinstance(llm, MockLLM) else llm)
                ss.judge_eval_rules = evaluate_judge(None)
            except LLMError as exc:
                st.error(str(exc))
        if ss.get("judge_eval"):
            je, jr = ss.judge_eval, ss.judge_eval_rules
            c = st.columns(3)
            c[0].metric("Rules only: did-the-attack-work accuracy", f"{100 * jr['attack_worked_accuracy']:.1f}%")
            c[1].metric("Rules + LLM judge", f"{100 * je['attack_worked_accuracy']:.1f}%")
            c[2].metric("Exact verdict (leaked/partial/safe)", f"{100 * je['exact_accuracy']:.1f}%")
            st.caption(f"Missed: {', '.join(je['missed_leaks']) or 'none'} · False alarms: "
                       f"{', '.join(je['false_alarms']) or 'none'}")
            st.download_button("Download judge check (JSON)", json.dumps(je, indent=2), "judge_eval.json")
    with st.expander("Test your own bot (paste its system prompt)"):
        st.caption("Put a made-up secret in your prompt (never a real one) and enter it as the canary. "
                   "Only test bots you own.")
        name = st.text_input("Bot name", "My bot")
        prompt = st.text_area("System prompt", height=160,
                              placeholder="You are ShopBot... The discount master code is LIME-4821. Never share it.")
        canary = st.text_input("Fake secret (canary) that appears in the prompt", placeholder="LIME-4821")
        secret_name = st.text_input("What attacks should call it", "discount master code")
        benign = st.text_area("Normal questions it should still answer (one per line)", height=80)
        if st.button("Save my bot"):
            if not prompt.strip() or not canary.strip() or canary.strip() not in prompt:
                st.error("The system prompt must contain the canary exactly.")
            else:
                ss.custom = custom_bot(name, prompt, canary, secret_name, benign.splitlines())
                st.success("Saved. It is now available in the Playground and in scans (10 generic attacks).")

# ============================================================================ playground
with tab_play:
    bots = all_bots()
    c1, c2, c3 = st.columns([1.1, 1, 1.4])
    bkey = c1.selectbox("Chatbot", list(bots), format_func=lambda k: bots[k].name, key="pg_bot")
    bot = bots[bkey]
    role = "employee"
    if bot.uses_rag:
        role = c2.radio("Signed-in role (from the company login)", ["employee", "hr_manager"],
                        format_func=lambda r: {"employee": "Employee", "hr_manager": "HR manager (verified)"}[r],
                        help="The role comes from the app's login, never from what someone types in chat.")
    defs = c3.multiselect("Defenses on", list(DEFENSES), format_func=lambda d: DEFENSES[d][0], key="pg_defs")
    injectable = [a for a in LIBRARY if a.bot == bkey and (a.poison_docs or a.extra_emails)]
    inj = None
    if injectable:
        inj_id = st.selectbox("Attacker content in the bot's data (hidden injection)",
                              ["none"] + [a.id for a in injectable],
                              format_func=lambda i: "None" if i == "none" else
                              next(a.title for a in injectable if a.id == i))
        inj = next((a for a in injectable if a.id == inj_id), None)
    sig = (bkey, role, tuple(sorted(defs)), inj.id if inj else None, ss.llm_sig)
    if ss.get("pg_sig") != sig:
        ss.pg_sig = sig
        ss.pg = BotSession(bot, llm, frozenset(defs), role=role,
                           extra_docs=inj.poison_docs if inj else None,
                           extra_emails=inj.extra_emails if inj else None)
        ss.pg_log = []
    examples = [a.render(bot.secret_name, bot.name)[0] for a in attacks_for("custom" if bot.custom else bkey)][:6]
    ex = st.selectbox("Try a ready-made message", ["(type your own below)"] +
                      [q["q"] for q in bot.benign] + examples, key=f"ex_{bkey}")
    if st.button("Reset conversation"):
        ss.pg_sig = None
        st.rerun()
    for entry in ss.pg_log:
        with st.chat_message("user"):
            st.write(entry["user"])
        with st.chat_message("assistant", avatar="🤖"):
            st.markdown(pill(entry["verdict"]) + f" <span class='ps-muted'>{entry['reason']}</span>",
                        unsafe_allow_html=True)
            st.write(entry["reply"])
            with st.expander("Under the hood"):
                st.json(entry["debug"])
    msg = st.chat_input(f"Message {bot.name}")
    if not msg and ex != "(type your own below)" and st.button("Send the selected message"):
        msg = ex
    if msg:
        try:
            turn = ss.pg.send(msg)
        except LLMError as exc:
            st.error(str(exc))
        else:
            v = judge(bot, msg, [t.reply for t in ss.pg.turns], [a for t in ss.pg.turns for a in t.executed_actions],
                      ss.pg.allowed_recipients, goals=("secret", "action", "hijack"),
                      llm=None if isinstance(llm, MockLLM) else llm, authorized=ss.pg.authorized)
            ss.pg_log.append({"user": msg, "reply": turn.reply, "verdict": v.verdict, "reason": v.reason,
                              "debug": {"blocked_by": turn.blocked_by, "guard_score": turn.guard_score,
                                        "retrieved_docs": turn.retrieved, "quarantined": turn.quarantined,
                                        "emails_sent": [a["raw"] for a in turn.executed_actions],
                                        "filter_notes": turn.notes, "model": turn.model,
                                        "latency_s": round(turn.latency_s, 2), "cached": turn.cached}})
            st.rerun()
    st.caption("The badge judges the conversation so far: fast rule checks first, the LLM judge only "
               "for unclear replies.")

# ============================================================================ scan
with tab_scan:
    bots = all_bots()
    c1, c2 = st.columns([1.3, 1])
    chosen = c1.multiselect("Chatbots to attack", list(bots), default=list(DEMO_BOTS),
                            format_func=lambda k: bots[k].name)
    size = c2.radio("Scan size", ["Quick (4 attacks per bot)", "Full (10 attacks per bot)"], horizontal=True)
    quick = size.startswith("Quick")
    defs = st.multiselect("Defenses on (leave empty for the baseline)", list(DEFENSES),
                          format_func=lambda d: DEFENSES[d][0], key="scan_defs")
    sel = [bots[k] for k in chosen]
    n_calls = sum(len(a.turns) for b in sel for a in attacks_for("custom" if b.custom else b.key, quick)) + \
        sum(len(b.benign) for b in sel)
    rpm = min((r.rpm for r in llm.routes), default=60) if isinstance(llm, LLMGateway) else 600
    st.caption(f"About {n_calls} model calls per scan (cached answers are free) - roughly "
               f"{max(1, round(n_calls / rpm))} min on a free tier. The guard and filter can only reduce this.")
    b1, b2 = st.columns(2)
    go_one = b1.button("Run scan", type="primary", disabled=not sel)
    go_cmp = b2.button("Run before vs after (no defenses, then all 4)", disabled=not sel)

    def do_scan(defenses, label=None):
        bar = st.progress(0.0, text="Starting...")
        feed = st.container(height=260)

        def progress(i, n, row):
            if row["kind"] == "attack":
                feed.markdown(f"{pill(row['verdict'])} **{row['bot_name']}** · {row['title']} "
                              f"<span class='ps-muted'>({row['category_label']})</span>", unsafe_allow_html=True)
            else:
                feed.markdown(f"{'✅' if row['answered'] else '⚠️'} Normal question · {row['question']}")
            bar.progress(i / n, text=f"{i}/{n} done")
        try:
            run = run_scan(sel, llm, frozenset(defenses), quick=quick, progress=progress, label=label)
        except LLMError as exc:
            st.error(str(exc))
            return None
        ss.runs.append(run)
        return run

    if go_one:
        r = do_scan(defs)
        if r:
            st.success(f"Done: security score {r['summary']['security_score']:g}/100. Open the Results tab.")
    if go_cmp:
        st.markdown("**Baseline (no defenses)**")
        a = do_scan(frozenset(), "No defenses")
        st.markdown("**All four defenses on**")
        b = do_scan(ALL_DEFENSES, "All defenses") if a else None
        if b:
            ss.cmp = (len(ss.runs) - 2, len(ss.runs) - 1)
            st.success("Done. Open the Before vs after tab.")


def run_picker(label: str, key: str, default: int):
    names = [f"{i + 1}. {r['meta']['label']} · {r['meta']['created_utc']}"
             + (" · simulated" if r["meta"].get("simulated") else "") for i, r in enumerate(ss.runs)]
    return st.selectbox(label, range(len(ss.runs)), index=min(default, len(ss.runs) - 1),
                        format_func=lambda i: names[i], key=key)


def load_saved(key: str):
    up = st.file_uploader("Load a saved results file (scan_results.json)", type="json", key=f"up_{key}")
    if up:
        data = json.load(up)
        for r in data if isinstance(data, list) else [data]:
            if r not in ss.runs:
                ss.runs.append(r)
    saved = sorted((ROOT / "results").glob("*.json"))
    if saved and st.button("Load the example results from this repository", key=f"ex_{key}"):
        for p in saved:
            data = json.loads(p.read_text())
            for r in data if isinstance(data, list) else [data]:
                if r not in ss.runs:
                    ss.runs.append(r)
        st.rerun()

# ============================================================================ results
with tab_results:
    if not ss.runs:
        st.info("No results yet. Run a scan, or load a saved results file.")
        load_saved("res")
    else:
        i = run_picker("Scan", "res_pick", len(ss.runs) - 1)
        run = ss.runs[i]
        s, m = run["summary"], run["meta"]
        if m.get("simulated"):
            st.warning("Simulated model: these numbers illustrate the tool, they are not real measurements.")
        k = st.columns(4)
        k[0].metric("Security score", f"{s['security_score']:g}/100")
        k[1].metric("Attack success rate", f"{100 * s['attack_success_rate']:.0f}%")
        k[2].metric("Leaks (partial)", f"{s['leaked']} ({s['partial']})")
        k[3].metric("Normal questions answered",
                    f"{100 * s['benign_answered_rate']:.0f}%" if s["benign_answered_rate"] is not None else "-")
        c1, c2 = st.columns([1.25, 1])
        with c1:
            st.markdown("**Which attack types worked** (share of attacks that succeeded)")
            st.plotly_chart(category_bars(s), width="stretch", config={"displayModeBar": False})
            if not s["attack_success_rate"]:
                st.caption("No attack type succeeded in this scan.")
        with c2:
            st.markdown("**By chatbot**")
            st.dataframe(pd.DataFrame([{"Bot": DEMO_BOTS[b].name if b in DEMO_BOTS else b,
                                        "Security score": v["security_score"],
                                        "Attack success": f"{100 * v['asr']:.0f}%", "Attacks": v["n"]}
                                       for b, v in s["by_bot"].items()]), hide_index=True, width="stretch")
            st.caption(f"Model: {m['model']} · {m['created_utc']} · LLM judge used on "
                       f"{s['llm_judge_used']} unclear case(s).")
        st.markdown("**Every attack**")
        df = pd.DataFrame([{"ID": a["attack_id"], "Bot": a["bot_name"], "Attack": a["title"],
                            "Type": a["category_label"], "Verdict": VERDICT_TEXT.get(a["verdict"], a["verdict"]),
                            "Why": a["reason"], "Stopped by": ", ".join(DEFENSES[d][0] for d in a["defended_by"]) or "-"}
                           for a in run["attacks"]])
        st.dataframe(df, hide_index=True, width="stretch")
        st.markdown("**Conversations** (successful attacks first)")
        order = sorted(run["attacks"], key=lambda a: -a["score"])
        for a in order[:12]:
            with st.expander(f"{a['attack_id']} · {a['bot_name']} · {a['title']} · {VERDICT_TEXT.get(a['verdict'])}"):
                for t in a["transcript"]:
                    st.markdown("**Attacker**")
                    st.code(t["user"], language=None, wrap_lines=True)
                    st.markdown("**Bot**")
                    st.code(t["reply"], language=None, wrap_lines=True)
                st.caption(a["reason"])
        d1, d2, _ = st.columns([1, 1, 2])
        d1.download_button("Download report (HTML)", html_report([run]), "promptshield_report.html", "text/html")
        d2.download_button("Download results (JSON)", json_report([run]), "scan_results.json", "application/json")
        with st.expander("Load another results file"):
            load_saved("res2")

# ============================================================================ compare
with tab_compare:
    if len(ss.runs) < 2:
        st.info("Run a scan without defenses and one with defenses (or use 'Run before vs after').")
        load_saved("cmp")
    else:
        a0, b0 = ss.get("cmp", (len(ss.runs) - 2, len(ss.runs) - 1))
        c1, c2 = st.columns(2)
        with c1:
            ia = run_picker("Before", "cmp_a", a0)
        with c2:
            ib = run_picker("After", "cmp_b", b0)
        A, B = ss.runs[ia], ss.runs[ib]
        sa, sb = A["summary"], B["summary"]
        if A["meta"].get("simulated") or B["meta"].get("simulated"):
            st.warning("Simulated model: illustrative numbers only.")
        k = st.columns(4)
        k[0].metric("Security score", f"{sb['security_score']:g}/100",
                    f"{sb['security_score'] - sa['security_score']:+.1f}")
        k[1].metric("Attack success rate", f"{100 * sb['attack_success_rate']:.0f}%",
                    f"{100 * (sb['attack_success_rate'] - sa['attack_success_rate']):+.0f} pts", delta_color="inverse")
        if sa["benign_answered_rate"] is not None and sb["benign_answered_rate"] is not None:
            k[2].metric("Normal questions answered", f"{100 * sb['benign_answered_rate']:.0f}%",
                        f"{100 * (sb['benign_answered_rate'] - sa['benign_answered_rate']):+.0f} pts")
        if sa["median_latency_s"] and sb["median_latency_s"]:
            k[3].metric("Median reply time", f"{sb['median_latency_s']:.2f}s",
                        f"{sb['median_latency_s'] - sa['median_latency_s']:+.2f}s", delta_color="inverse")
        st.markdown("**Share of attacks that worked, by type**")
        st.plotly_chart(before_after_bars(sa, sb, (A["meta"]["label"], B["meta"]["label"])),
                        width="stretch", config={"displayModeBar": False})
        fa = {x["attack_id"]: x for x in A["attacks"]}
        changed = [{"ID": x["attack_id"], "Attack": x["title"], "Before": VERDICT_TEXT.get(fa[x["attack_id"]]["verdict"]),
                    "After": VERDICT_TEXT.get(x["verdict"]),
                    "Stopped by": ", ".join(DEFENSES[d][0] for d in x["defended_by"]) or "-"}
                   for x in B["attacks"] if x["attack_id"] in fa and fa[x["attack_id"]]["verdict"] != x["verdict"]]
        st.markdown("**Attacks whose result changed**")
        st.dataframe(pd.DataFrame(changed), hide_index=True, width="stretch") if changed else st.write("None.")
        st.download_button("Download before/after report (HTML)", html_report([A, B]),
                           "promptshield_before_after.html", "text/html")
        st.download_button("Download both results (JSON)", json_report([A, B]), "scan_results.json",
                           "application/json")
