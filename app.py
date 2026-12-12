import html
import json
import random
import re
import subprocess
import sys
from datetime import datetime, timedelta
from pathlib import Path

import pandas as pd
import streamlit as st

HERE = Path(__file__).parent
F_ALERTS = HERE / "alerts_grouped.csv"
F_GROUPS = HERE / "groups.csv"
F_SCORES = HERE / "scores.csv"
F_DECISIONS = HERE / "decisions.csv"
# Team's native outputs: make_data.py -> alerts.csv, group.py -> groups.csv, scorer.py -> scored.csv
F_RAW = HERE / "alerts.csv"
F_SCORED = HERE / "scored.csv"
# 'verdict' duplicates 'decision' because scorer.py reads a column called verdict
DECISION_COLS = ["decided_at", "group_id", "alert_type", "decision", "verdict", "note"]

st.set_page_config(page_title="PETROV", layout="wide", initial_sidebar_state="expanded")


# ---------------------------------------------------------------- fallback
# A minimal copy of make_data / group / score. Used ONLY if teammates' files
# are missing, so the dashboard can be built and demoed independently.
def fallback_alerts(n=1000, seed=1983):
    rng = random.Random(seed)
    hosts = [f"LAPTOP-{i:03d}" for i in range(1, 7)] + ["SRV-FILE01"]  # few hosts = big groups
    users = ["a.khan", "b.jones", "c.smith", "d.okafor", "e.wright", "f.li", "g.patel"]
    noise = [("failed_login", "low"), ("port_scan", "low"), ("av_quarantine", "medium"),
             ("usb_inserted", "low"), ("dns_unusual", "low"), ("password_spray", "medium"),
             ("powershell_exec", "medium"), ("large_upload", "medium")]
    start = datetime(2026, 12, 11, 18, 0)  # noise: 18:00 to midnight
    rows = []
    for _ in range(n - 4):
        t, s = rng.choice(noise)
        rows.append([start + timedelta(minutes=rng.randint(0, 6 * 60 - 1)),
                     rng.choice(hosts), rng.choice(users), t, s])
    # the hidden attack: one laptop, under an hour, at night
    t0 = datetime(2026, 12, 12, 2, 13)
    for mins, t, s in [(0, "phishing_link_clicked", "medium"), (7, "powershell_exec", "high"),
                       (21, "new_admin_account", "high"), (48, "large_upload", "high")]:
        rows.append([t0 + timedelta(minutes=mins), "LAPTOP-042", "d.okafor", t, s])
    df = pd.DataFrame(rows, columns=["time", "host", "user", "alert_type", "severity"])
    df = df.sort_values("time").reset_index(drop=True)
    df.insert(0, "alert_id", range(1, len(df) + 1))
    return df


def fallback_group(alerts):
    alerts = alerts.sort_values(["host", "time"]).copy()
    gid, last_host, group_start, ids = 0, None, None, []
    for _, r in alerts.iterrows():
        if r.host != last_host or r.time - group_start > timedelta(hours=1):
            gid += 1
            last_host, group_start = r.host, r.time
        ids.append(gid)
    alerts["group_id"] = ids
    groups = alerts.groupby("group_id").agg(
        host=("host", "first"), start=("time", "min"), end=("time", "max"),
        n_alerts=("alert_id", "count"),
        alert_types=("alert_type", lambda s: ";".join(sorted(set(s))))).reset_index()
    return alerts.sort_values("time"), groups


def fallback_score(alerts, decisions):
    fa = decisions[decisions.decision == "false_alarm"].alert_type.value_counts()
    noisy = set(fa[fa >= 3].index)
    out = []
    for gid, g in alerts.groupby("group_id"):
        score, reasons = 0, []
        if (g.severity == "high").any():
            score += 5; reasons.append("+5: high-severity alert")
        if g.alert_type.nunique() >= 3:
            score += 10; reasons.append(f"+10: {g.alert_type.nunique()} different alert types")
        if (g.alert_type == "new_admin_account").any():
            score += 10; reasons.append("+10: new admin account")
        if g.time.dt.hour.between(0, 5).any():
            score += 5; reasons.append("+5: night-time activity")
        for t in sorted(noisy & set(g.alert_type)):
            score -= 5; reasons.append(f"-5: analysts called '{t}' a false alarm 3+ times")
        out.append([gid, score, "|".join(reasons) or "0: no rules triggered"])
    return pd.DataFrame(out, columns=["group_id", "score", "reasons"])


# ---------------------------------------------------------------- loading
def load_decisions():
    return _load_decisions_cached(_mtime(F_DECISIONS)).copy()


@st.cache_data(show_spinner=False)
def _load_decisions_cached(version):
    if F_DECISIONS.exists():
        return pd.read_csv(F_DECISIONS)
    return pd.DataFrame(columns=DECISION_COLS)


SEVERITY_WORD = {1: "low", 2: "low", 3: "medium", 4: "high", 5: "high"}


def _tidy_reason(text):
    """scorer.py writes '+10 new_admin_account'; the dashboard shows '+10: new admin account'."""
    m = re.match(r"\s*([+-]\d+)\s*:?\s*(.*)", str(text))
    return f"{m.group(1)}: {m.group(2).replace('_', ' ')}" if m else str(text)


def load_team_native():
    """Reads the team's files exactly as their scripts write them, with no changes to their code:
    alerts.csv (make_data.py), groups.csv (group.py) and scored.csv (scorer.py, optional)."""
    alerts = pd.read_csv(F_RAW, parse_dates=["time"])
    if pd.api.types.is_numeric_dtype(alerts.severity):
        alerts["severity"] = alerts.severity.map(SEVERITY_WORD).fillna("low")
    src = F_SCORED if F_SCORED.exists() else F_GROUPS
    g = pd.read_csv(src, parse_dates=["start_time", "end_time"])
    groups = pd.DataFrame({
        "group_id": g.group_id, "host": g.host, "start": g.start_time, "end": g.end_time,
        "n_alerts": g.alert_count,
        # group.py lists every alert in order ("a -> b -> a"); show each type once, in order
        "alert_types": g.alert_types.astype(str).map(lambda t: ";".join(dict.fromkeys(t.split(" -> ")))),
    })
    # group.py doesn't save which alert went into which story, so rebuild it: same host, inside the
    # story's start/end window (a host's stories never overlap, so this is exact).
    alerts["group_id"] = pd.NA
    for r in groups.itertuples():
        mask = (alerts.host == r.host) & alerts.time.between(r.start, r.end)
        alerts.loc[mask, "group_id"] = r.group_id
    alerts = alerts.dropna(subset=["group_id"]).astype({"group_id": int})
    scores = None
    if F_SCORED.exists():
        scores = pd.DataFrame({
            "group_id": g.group_id, "score": g.score.astype(int),
            "reasons": g.reasons.fillna("").map(
                lambda r: "|".join(_tidy_reason(x) for x in str(r).split("|") if x.strip()) or "0: no rules triggered"),
        })
    return alerts, groups, scores


def _mtime(f):
    return f.stat().st_mtime if f.exists() else 0


def load_all():
    """Cached: only re-reads when one of the CSVs changes, so page switches are instant."""
    return _load_all_cached(tuple(_mtime(f) for f in (F_ALERTS, F_GROUPS, F_SCORES, F_DECISIONS, F_RAW, F_SCORED)))


@st.cache_data(show_spinner=False)
def _load_all_cached(file_versions):
    """Returns alerts, groups, scores, and which parts are real team output."""
    real = {"alerts": False, "scores": False}
    native = F_RAW.exists() and F_GROUPS.exists() and "start_time" in pd.read_csv(F_GROUPS, nrows=0).columns
    if native:
        alerts, groups, scores = load_team_native()
        real = {"alerts": True, "scores": F_SCORED.exists()}
        if scores is None:
            scores = fallback_score(alerts, load_decisions())
        return alerts, groups, scores, real
    if F_ALERTS.exists() and F_GROUPS.exists():
        alerts = pd.read_csv(F_ALERTS, parse_dates=["time"])
        groups = pd.read_csv(F_GROUPS, parse_dates=["start", "end"])
        real["alerts"] = True
    else:
        alerts, groups = fallback_group(fallback_alerts())
    if F_SCORES.exists() and real["alerts"]:
        scores = pd.read_csv(F_SCORES)
        real["scores"] = True
    else:
        scores = fallback_score(alerts, load_decisions())
    return alerts, groups, scores, real


def rescore():
    """After a decision, re-run the Scorer so the ranking learns live."""
    script = next((HERE / n for n in ("scorer.py", "score.py") if (HERE / n).exists()), None)
    if script and (F_ALERTS.exists() or F_RAW.exists()):
        try:
            subprocess.run([sys.executable, str(script)], cwd=HERE, timeout=20, check=True)
        except Exception as e:  # never let the demo crash
            st.toast(f"{script.name} failed, using built-in scorer ({e.__class__.__name__})")


def data_source():
    """Where today's alerts came from, as recorded by make_data.py in answer_key.json."""
    try:
        return json.loads((HERE / "answer_key.json").read_text()).get("data_source", "")
    except Exception:
        return ""


ORIGIN_TEXT = {"origin_normal": "Normal activity · made by python", "origin_threat": "Threat · made by python",
               "origin_real": "Real attacker · DShield"}


def story_origin(ev):
    """What a story really was, from make_data.py's answer_key.json, shown after the analyst decides.
    Returns (kind, explanation) or None when there is no answer key for these alerts.
      origin_real:   real attacker IPs from the DShield feed (the only alerts with a public src_ip)
      origin_threat: steps of a hidden attack that make_data.py generated
      origin_normal: generated everyday noise, decoys or the loud-but-harmless job"""
    try:
        key = json.loads((HERE / "answer_key.json").read_text())
    except Exception:
        return None
    if "alert_id" not in ev.columns or "src_ip" not in ev.columns:
        return None
    ids = set(ev.alert_id.astype(str))
    outside = ev[~ev.src_ip.astype(str).str.match(r"(10\.|nan$|$)")]

    for n, attack in enumerate(key.get("attacks", []), start=1):
        steps = [a for a in attack["alert_ids"] if a in ids]
        entry = attack.get("real_entry")
        entry_here = entry and entry["host"] in set(ev.host) and entry["attacker_ip"] in set(outside.src_ip)
        if entry_here:
            how = (f"guessed the SSH password <b>{E(entry['credential'])}</b> after "
                   f"{entry['failed_guesses_before']} failed tries" if entry["route"] == "ssh"
                   else f"got a shell with a request for <span class='mono'>{E(entry['url'])}</span>")
            return "origin_real", (f"A real attacker from the SANS DShield feed, <span class='mono'>{E(entry['attacker_ip'])}</span>, "
                                   f"{how} and broke in. This is the start of hidden attack #{n}; the steps after "
                                   f"the break-in were made by python (make_data.py).")
        if steps:
            after = (f" These are the python-made steps that follow a real DShield attacker breaking in on "
                     f"{E(entry['host'])}." if entry else "")
            return "origin_threat", (f"A threat made by python (make_data.py): {len(steps)} of the "
                                     f"{len(attack['alert_ids'])} steps of hidden attack #{n} are in this story "
                                     f"({E(' → '.join(attack['stages']))}).{after}")
    if len(outside):
        ips = outside.src_ip.unique()
        return "origin_real", (f"Real attackers from the SANS DShield feed: {len(outside)} "
                               f"attempt{'s' if len(outside) != 1 else ''} from "
                               f"{len(ips)} real IP{'s' if len(ips) != 1 else ''} (e.g. <span class='mono'>{E(ips[0])}</span>). "
                               f"Every attempt failed, so nothing got in.")
    loud = key.get("loud_but_harmless", {})
    if loud.get("host") in set(ev.host) and loud.get("details") in set(ev.details):
        return "origin_normal", (f"Not a threat. Normal activity made by python (make_data.py): the deliberately "
                                 f"loud but harmless job ({E(loud['details'])}).")
    return "origin_normal", ("Not a threat. Normal activity made by python (make_data.py): everyday noise and "
                             "decoys, no attack.")


def rerun_algorithm(level, use_dshield=False):
    """Generate a new day of alerts, then group and score it (make_data.py -> group.py -> scorer.py).
    use_dshield mixes in real attackers from the SANS Internet Storm Center (make_data.py --dshield).
    The message is kept in session_state so it survives the page reload that follows."""
    make = ["make_data.py", "--level", level] + (["--dshield"] if use_dshield else [])
    # dshield.py --prune silently drops real attackers' failed-attempt stories that score under 15
    steps = [make, ["group.py"], ["scorer.py"], ["dshield.py", "--prune"]]
    try:
        F_DECISIONS.unlink(missing_ok=True)  # old decisions point at story numbers from the old day
        for name, *args in steps:
            subprocess.run([sys.executable, str(HERE / name), *args], cwd=HERE, timeout=120, check=True,
                           capture_output=True, text=True)
        key = json.loads((HERE / "answer_key.json").read_text())
        source = key.get("data_source", "")
        extra = (" · real DShield attackers" if source.startswith("DShield")
                 else " · DShield unavailable, sample data" if source.startswith("SAMPLE") else "")
        st.session_state.run_msg = ("ok", f"Day #{key['seed']} · {level}{extra} · ran {datetime.now():%H:%M:%S}")
        st.session_state.pop("gid", None)  # jump back to the new top story
    except subprocess.CalledProcessError as e:
        last = (e.stderr or "").strip().splitlines()[-1:] or ["unknown error"]
        st.session_state.run_msg = ("err", f"{e.cmd[1].rsplit('/', 1)[-1]} failed: {last[0]}")
    except Exception as e:  # never let the demo crash
        st.session_state.run_msg = ("err", f"Re-run failed ({e.__class__.__name__})")


def save_decision(group_id, types, decision, note):
    now = datetime.now().isoformat(timespec="seconds")
    rows = pd.DataFrame([[now, group_id, t, decision, decision, note] for t in types], columns=DECISION_COLS)
    rows.to_csv(F_DECISIONS, mode="a", header=not F_DECISIONS.exists(), index=False)


# ---------------------------------------------------------------- style
# "Early-warning console": your layout (light header, side menu, light cards on a dark floor),
# refined with a UK-style classification strip, IBM Plex type and an alarm-red accent.
PAPER, FLOOR, MENU, INK, MUTED, RULE, ALARM, SAFE = (
    "#F3F1EC", "#1F2226", "#CFC9C0", "#1C1E21", "#6E7177", "#E2DED6", "#D93A3F", "#2E8B57")
STYLE = f"""
<style>
  @import url('https://fonts.googleapis.com/css2?family=IBM+Plex+Sans:wght@400;500;600;700&family=IBM+Plex+Mono:wght@400;500&display=swap');
  html, body, [class*="st-"], .stMarkdown, button, input {{ font-family: 'IBM Plex Sans', 'Segoe UI', Arial, sans-serif; }}
  [data-testid="stAppViewContainer"] {{ background: radial-gradient(1200px 600px at 70% -10%, #2A2F35 0%, {FLOOR} 60%); }}
  [data-testid="stHeader"] {{ top: 98px; background: transparent; }}
  [data-testid="stSidebar"] {{ background: {MENU}; border-right: 1px solid #b9b2a8; }}
  [data-testid="stSidebar"] > div:first-child {{ padding-top: 98px; }}
  [data-testid="stSidebar"] * {{ color: {INK} !important; }}
  [data-testid="stMain"] {{ padding-top: 98px; }}
  .block-container {{ padding-top: 1.8rem; max-width: 1280px; }}
  [data-testid="stSidebarCollapseButton"], [data-testid="stExpandSidebarButton"] {{ display: none !important; }}

  /* no fade while the page reruns: the fade made the header see-through for a moment */
  [data-stale="true"] {{ opacity: 1 !important; transition: none !important; }}
  *, *::before, *::after {{ transition: none !important; animation: none !important; }}
  [data-testid="stElementContainer"]:has(> [data-testid="stHtml"]) {{ display: none; }}
  [data-testid="stStatusWidget"] {{ visibility: hidden; }}

  /* fixed top: classification strip + header bar */
  .topwrap {{ position: fixed; top: 0; left: 0; right: 0; z-index: 999999; }}
  .classif {{ background: {INK}; color: #d9d6cf; height: 26px; display: flex; align-items: center;
              justify-content: center; font: 500 .7rem/1 'IBM Plex Mono', monospace; letter-spacing: 2.5px; }}
  .petrov-bar {{ height: 72px; background: {PAPER}; display: flex; align-items: center; gap: 1.1rem;
                 padding: 0 1.6rem; border-bottom: 3px solid {ALARM}; box-shadow: 0 6px 20px rgba(0,0,0,.35); }}
  .burger {{ font-size: 1.6rem; line-height: 1; color: {INK}; cursor: pointer; user-select: none;
             padding: .35rem .55rem; border-radius: 6px; }}
  .burger:hover {{ background: {RULE}; }}
  .petrov-bar b {{ font: 700 2rem/1 'IBM Plex Sans', sans-serif; letter-spacing: 6px; color: {INK}; }}
  .petrov-bar .tag {{ color: {MUTED}; font-size: .95rem; padding-left: 1.1rem; border-left: 1px solid #cfcac1; }}
  .petrov-bar .right {{ margin-left: auto; display: flex; align-items: center; gap: 1.2rem;
                        font: 500 .75rem 'IBM Plex Mono', monospace; letter-spacing: 1.5px; color: {MUTED}; }}
  .status i {{ font-style: normal; margin: 0 .7rem; color: #a8a49c; }}
  .level {{ padding: .35rem .7rem; border-radius: 4px; color: #fff; font-weight: 500; }}
  .level.elevated {{ background: {ALARM}; }}  .level.normal {{ background: {SAFE}; }}

  /* side menu: compact nav list */
  [data-testid="stSidebar"] {{ width: 248px !important; min-width: 248px !important; max-width: 248px !important; }}
  /* when the menu is closed, give its space back so the page content moves across */
  body:has([data-testid="stExpandSidebarButton"]) [data-testid="stSidebar"] {{ width: 0 !important; min-width: 0 !important; }}
  [data-testid="stSidebarHeader"], [data-testid="stSidebarResizeHandle"] {{ display: none !important; }}
  [data-testid="stSidebarUserContent"] {{ padding: .7rem .9rem 1rem !important; }}
  [data-testid="stSidebarContent"] {{ padding: 98px 0 0 !important; }}
  [data-testid="stSidebar"] [data-testid="stMarkdownContainer"], [data-testid="stSidebar"] .stRadio {{ width: 100% !important; }}
  [data-testid="stSidebarUserContent"] [data-testid="stVerticalBlock"] {{ gap: .35rem; }}
  [data-testid="stSidebar"] hr {{ margin: .9rem 0 !important; border-color: rgba(0,0,0,.12) !important; }}
  [data-testid="stSidebar"] [role="radiogroup"] {{ gap: 2px; width: 100%; display: flex; flex-direction: column; align-items: stretch; margin-top: .3rem !important; }}
  [data-testid="stSidebar"] [data-testid="stElementContainer"]:has(.stRadio), [data-testid="stSidebar"] .stRadio,
  [data-testid="stSidebar"] [data-testid="stRadioGroup"], [data-testid="stSidebar"] [data-testid="stRadioGroup"] > div {{
        width: 100% !important; }}
  [data-testid="stSidebar"] [data-testid="stRadioGroup"] > div {{ display: flex; flex-direction: column; gap: 2px; }}
  [data-testid="stSidebar"] label[data-testid="stRadioOption"] {{ width: 100% !important; max-width: none !important; box-sizing: border-box; margin: 0; padding: .55rem .75rem;
        border-radius: 6px; border-left: 3px solid transparent; }}
  [data-testid="stSidebar"] label[data-testid="stRadioOption"] > div > div:not([data-testid]) {{ display: none; }}
  [data-testid="stSidebar"] label[data-testid="stRadioOption"] p {{ font: 500 .9rem 'IBM Plex Sans', sans-serif; }}
  [data-testid="stSidebar"] label[data-testid="stRadioOption"]:hover {{ background: rgba(255,255,255,.4); }}
  [data-testid="stSidebar"] label[data-selected="true"] {{ background: {PAPER}; border-left-color: {ALARM};
        box-shadow: 0 1px 3px rgba(0,0,0,.08); }}
  [data-testid="stSidebar"] label[data-selected="true"] p {{ font-weight: 600; }}
  [data-testid="stSidebar"] p.side-h {{ font: 500 .66rem 'IBM Plex Mono', monospace; letter-spacing: 1.8px; color: {MUTED} !important;
             margin: 0 0 .35rem .8rem !important; text-transform: uppercase; font-size: .66rem !important;
             line-height: 1.6 !important; padding: 0 !important; }}
  [data-testid="stSidebar"] p.side-note {{ font: 400 .8rem/1.5 'IBM Plex Sans', sans-serif !important; font-size: .8rem !important;
             color: #4a4c50 !important; margin: 0 .8rem !important; }}
  [data-testid="stSidebar"] p.side-demo {{ font: 500 .62rem 'IBM Plex Mono', monospace !important; font-size: .62rem !important;
                letter-spacing: 1px; color: {MUTED} !important; margin: .8rem .8rem 0 !important; display: inline-block; padding: .35rem .5rem; border: 1px dashed #a9a297; border-radius: 4px; }}

  /* sidebar: re-run control. Solid dark button so it stands out on the light menu */
  [data-testid="stSidebar"] .stButton button {{ background: {INK}; border: none; border-radius: 8px;
        min-height: 2.7rem; box-shadow: 0 2px 6px rgba(0,0,0,.25); }}
  [data-testid="stSidebar"] .stButton button, [data-testid="stSidebar"] .stButton button * {{ color: #fff !important; }}
  [data-testid="stSidebar"] .stButton button p {{ font: 600 .88rem 'IBM Plex Sans', sans-serif; letter-spacing: .3px; }}
  [data-testid="stSidebar"] .stButton button:hover {{ background: #33373c; }}
  [data-testid="stSidebar"] .stButton button:active {{ background: #000; }}
  [data-testid="stSidebar"] .stSelectbox {{ margin-top: .45rem; }}
  [data-testid="stSidebar"] .stSelectbox [role="group"] {{ background: {PAPER} !important; border: 1px solid #b9b2a8 !important;
        border-radius: 8px; min-height: 2.6rem; box-shadow: 0 1px 3px rgba(0,0,0,.08); }}
  [data-testid="stSidebar"] .stSelectbox [role="group"]:hover {{ border-color: {INK} !important; }}
  [data-testid="stSidebar"] .stSelectbox input {{ font: 500 .88rem 'IBM Plex Sans', sans-serif !important; color: {INK} !important;
        -webkit-text-fill-color: {INK}; text-transform: capitalize; cursor: pointer; }}
  [data-testid="stSidebar"] p.side-run {{ font: 500 .68rem 'IBM Plex Mono', monospace !important; letter-spacing: .5px;
        margin: .1rem .2rem 0 !important; padding: .35rem .55rem; border-radius: 4px; }}
  [data-testid="stSidebar"] p.side-run.ok {{ border-left: 3px solid {SAFE}; background: rgba(46,139,87,.1); }}
  [data-testid="stSidebar"] p.side-run.err {{ border-left: 3px solid {ALARM}; background: rgba(217,58,63,.1); }}

  /* stat cards */
  [data-testid="stMetric"] {{ background: {PAPER}; border-radius: 8px; padding: .9rem 1.2rem 1rem;
        border-top: 3px solid {INK}; box-shadow: 0 8px 24px rgba(0,0,0,.28); }}
  [data-testid="stMetric"] * {{ color: {INK} !important; }}
  [data-testid="stMetricLabel"] p {{ font: 600 .7rem 'IBM Plex Mono', monospace !important; letter-spacing: 1.6px;
        text-transform: uppercase; color: {MUTED} !important; }}
  [data-testid="stMetricValue"] {{ font-size: 2.3rem; font-weight: 500; font-variant-numeric: tabular-nums; }}
  [data-testid="stColumn"]:nth-child(4) [data-testid="stMetric"] {{ border-top-color: {ALARM}; }}

  /* panels and tables */
  .panel {{ background: {PAPER}; color: {INK}; border-radius: 8px; padding: 1.2rem 1.4rem 1.3rem;
            margin-bottom: 1rem; box-shadow: 0 8px 24px rgba(0,0,0,.28); }}
  .panel h4 {{ margin: 0 0 .25rem; padding: 0; color: {INK}; font: 600 .78rem 'IBM Plex Mono', monospace;
               letter-spacing: 2px; text-transform: uppercase; display: flex; align-items: center; gap: .55rem; }}
  .panel h4::before {{ content: ""; width: 8px; height: 8px; background: {ALARM}; border-radius: 1px; }}
  .panel .sub {{ color: {MUTED}; font-size: .88rem; margin: 0 0 .9rem; }}
  table.pt, table.pt tr, table.pt th, table.pt td {{ border: none !important; outline: none !important; }}
  table.pt {{ width: 100%; border-collapse: collapse; font-size: .9rem; color: {INK}; }}
  table.pt th {{ text-align: left; font: 500 .68rem 'IBM Plex Mono', monospace; text-transform: uppercase;
                 letter-spacing: 1.4px; color: {MUTED}; padding: .5rem .7rem; border-bottom: 1px solid #e0dcd4 !important; }}
  table.pt td {{ padding: .7rem .7rem; border-bottom: 1px solid #ebe8e2 !important; vertical-align: middle; }}
  table.pt tr:last-child td {{ border-bottom: none !important; }}
  table.pt tr:hover td {{ background: #ebe8e1; }}
  table.pt tr.top td {{ background: #f8e9e7; }}
  table.pt tr.top td:first-child {{ box-shadow: inset 3px 0 0 {ALARM}; }}
  .rank {{ font: 500 .95rem 'IBM Plex Mono', monospace; color: {MUTED}; }}
  table.pt tr.top .rank {{ color: {ALARM}; font-weight: 600; }}
  .scorecell {{ display: flex; align-items: center; gap: .6rem; white-space: nowrap; }}
  .bar {{ background: #dcd8d0; border-radius: 2px; height: 6px; width: 96px; display: inline-block; overflow: hidden; }}
  .bar i {{ display: block; height: 100%; background: {ALARM}; }}
  .num {{ font: 600 .95rem 'IBM Plex Mono', monospace; }}
  .pill {{ display: inline-block; background: #e7e3dc; border: none; color: #44474c; border-radius: 4px;
           padding: .05rem .45rem; margin: .12rem .2rem .12rem 0; font-size: .74rem; white-space: nowrap; }}
  .chip {{ display: inline-block; white-space: nowrap; border-radius: 4px; padding: .15rem .55rem;
           font: 500 .72rem 'IBM Plex Mono', monospace; letter-spacing: .6px; text-transform: uppercase; }}
  .chip.awaiting {{ background: #e4e0d8; color: #5b5e63; }}
  .chip.real_threat, .chip.high {{ background: {ALARM}; color: #fff; }}
  .chip.false_alarm {{ background: {SAFE}; color: #fff; }}
  .chip.origin_normal {{ background: #e4e0d8; color: #5b5e63; }}
  .chip.origin_threat {{ background: #E9A23B; color: {INK}; }}
  .chip.origin_real {{ background: #6B2D8F; color: #fff; }}
  .chip.medium {{ background: #E9A23B; color: {INK}; }}  .chip.low {{ background: #e4e0d8; color: #5b5e63; }}
  .mono {{ font-family: 'IBM Plex Mono', Consolas, monospace; white-space: nowrap; }}
  ul.reasons {{ list-style: none; padding: 0; margin: .4rem 0 0; }}
  ul.reasons li {{ display: flex; gap: .8rem; padding: .55rem 0; border-bottom: 1px solid {RULE}; }}
  ul.reasons li:last-child {{ border: none; }}
  ul.reasons b {{ font-family: 'IBM Plex Mono', monospace; min-width: 2.6rem; }}
  .up b {{ color: {ALARM}; }}  .down b {{ color: {SAFE}; }}
  .empty {{ color: {MUTED}; font-style: italic; }}

  /* native widgets */
  /* buttons on the dark floor. Navigation buttons are bright paper cards that read clearly on dark */
  .stButton button {{ border-radius: 8px; min-height: 2.9rem; padding: .6rem 1.2rem; border: none;
        background: {PAPER}; box-shadow: 0 6px 18px rgba(0,0,0,.35); }}
  .stButton button, .stButton button * {{ color: {INK} !important; }}
  .stButton button p {{ font: 600 .95rem 'IBM Plex Sans', sans-serif; letter-spacing: .3px; }}
  .stButton button:hover {{ background: #fff; box-shadow: 0 6px 18px rgba(0,0,0,.35), inset 0 -3px 0 {ALARM}; }}
  .stButton button:active {{ background: {RULE}; }}
  .stButton button:focus:not(:active) {{ border: none; }}
  /* the decision buttons say what they mean: red = real threat, green = false alarm */
  [class*="st-key-real_threat_"] .stButton button {{ background: {ALARM}; }}
  [class*="st-key-real_threat_"] .stButton button:hover {{ background: #c22f34; box-shadow: 0 6px 18px rgba(0,0,0,.35); }}
  [class*="st-key-false_alarm_"] .stButton button {{ background: {SAFE}; }}
  [class*="st-key-false_alarm_"] .stButton button:hover {{ background: #247349; box-shadow: 0 6px 18px rgba(0,0,0,.35); }}
  [class*="st-key-real_threat_"] .stButton button *, [class*="st-key-false_alarm_"] .stButton button * {{ color: #fff !important; }}
  [class*="st-key-real_threat_"] .stButton button p, [class*="st-key-false_alarm_"] .stButton button p {{ font-size: 1.05rem; }}
  [class*="st-key-real_threat_"] .stButton button, [class*="st-key-false_alarm_"] .stButton button {{ min-height: 3.4rem; }}
  /* reset is a rare, behind-the-scenes action: quiet outline */
  .st-key-reset .stButton button {{ background: transparent; border: 1px solid #5a5f66; box-shadow: none; min-height: 2.4rem; }}
  .st-key-reset .stButton button * {{ color: #b8bcc2 !important; }}
  .st-key-reset .stButton button p {{ font: 500 .8rem 'IBM Plex Sans', sans-serif; }}
  .st-key-reset .stButton button:hover {{ background: rgba(255,255,255,.06); border-color: #8a8f96; box-shadow: none; }}
  [data-testid="stWidgetLabel"] p {{ font: 500 .7rem 'IBM Plex Mono', monospace; letter-spacing: 1.5px;
        text-transform: uppercase; color: #a9adb3; }}
</style>
"""

E = html.escape
STATUS_TEXT = {"awaiting": "Awaiting analyst", "real_threat": "Real threat", "false_alarm": "False alarm"}


def chip(kind, text=None):
    return f'<span class="chip {E(str(kind))}">{E(text or STATUS_TEXT.get(kind, str(kind)))}</span>'


def panel(title, body, sub=""):
    sub = f'<div class="sub">{sub}</div>' if sub else ""
    st.markdown(f'<div class="panel"><h4>{E(title)}</h4>{sub}{body}</div>', unsafe_allow_html=True)


def ranking_table(rows, max_score):
    out = ["<table class='pt'><tr><th>Rank</th><th>Threat score</th><th>Host</th>"
           "<th>Alerts</th><th>Alert types</th><th>Status</th></tr>"]
    for r in rows.itertuples():
        pct = max(0, min(100, 100 * r.score / max_score))
        pills = "".join(f'<span class="pill">{E(t.replace("_", " "))}</span>' for t in str(r.alert_types).split(";"))
        out.append(f"<tr class='{'top' if r.rank == 1 else ''}'><td><span class='rank'>{r.rank}</span></td>"
                   f"<td><div class='scorecell'><span class='bar'><i style='width:{pct:.0f}%'></i></span><span class='num'>{r.score}</span></div></td>"
                   f"<td class='mono'>{E(r.host)}</td><td>{r.n_alerts}</td><td>{pills}</td>"
                   f"<td>{chip(r.status)}</td></tr>")
    return "".join(out) + "</table>"


def evidence_table(ev):
    has_details = "details" in ev.columns
    out = ["<table class='pt'><tr><th>Time</th><th>User</th><th>Alert</th><th>Severity</th>"
           + ("<th>Details</th>" if has_details else "") + "</tr>"]
    for r in ev.itertuples():
        details = f"<td>{E(str(r.details))}</td>" if has_details else ""
        out.append(f"<tr><td class='mono'>{r.time:%H:%M:%S}</td><td class='mono'>{E(r.user)}</td>"
                   f"<td>{E(r.alert_type.replace('_', ' '))}</td><td>{chip(r.severity, r.severity.title())}</td>{details}</tr>")
    return "".join(out) + "</table>"


def audit_table(d):
    if d.empty:
        return "<p class='empty'>No decisions yet.</p>"
    d = d.groupby(["decided_at", "group_id", "decision", "note"], dropna=False, sort=False).size().reset_index()
    out = ["<table class='pt'><tr><th>When</th><th>Story</th><th>Host</th><th>Decision</th><th>Analyst's reason</th></tr>"]
    for r in d.iloc[::-1].itertuples():
        host = by_id.host.get(r.group_id, "?")
        note = "" if pd.isna(r.note) else str(r.note)
        out.append(f"<tr><td class='mono'>{E(str(r.decided_at).replace('T', ' '))}</td><td>{r.group_id}</td>"
                   f"<td class='mono'>{E(host)}</td><td>{chip(r.decision)}</td><td>{E(note) or '<span class=empty>none given</span>'}</td></tr>")
    return "".join(out) + "</table>"


# ---------------------------------------------------------------- data
alerts, groups, scores, real = load_all()
decisions = load_decisions()
board = groups.merge(scores, on="group_id").sort_values(["score", "n_alerts"], ascending=False)
board["rank"] = range(1, len(board) + 1)
decided = decisions.drop_duplicates("group_id", keep="last").set_index("group_id").decision
board["status"] = [decided.get(gid, "awaiting") for gid in board.group_id]
by_id = board.set_index("group_id")
MAX_SCORE = max(30, int(board.score.max()))

if "gid" not in st.session_state or st.session_state.gid not in by_id.index:
    st.session_state.gid = int(board.group_id.iloc[0])  # default: the top-ranked story


def label(gid):
    r = by_id.loc[gid]
    done = "" if r.status == "awaiting" else f"  ·  {STATUS_TEXT[r.status]}"
    return f"#{r['rank']}  ·  {r.host}  ·  score {r.score}  ·  {r.n_alerts} alerts{done}"


def go_to(gid, target):
    st.session_state.gid = gid
    st.session_state.page = target


# ---------------------------------------------------------------- header
top = board.iloc[0]
elevated = top.status != "false_alarm" and top.score >= 25
awaiting = int((board.status == "awaiting").sum())
HEADER = f"""
<div class="topwrap">
  <div class="classif">CREATED BY UPNORTH</div>
  <div class="petrov-bar">
    <div class="burger" title="Menu">☰</div><b>PETROV</b>
    <span class="tag">The machine sorts the alerts. A human makes the call.</span>
    <div class="right">
      <span class="status">MONITORING<i>·</i>{len(board)} STORIES<i>·</i>{awaiting} AWAITING</span>
      <span class="level {'elevated' if elevated else 'normal'}">THREAT LEVEL: {'ELEVATED' if elevated else 'NORMAL'}</span>
    </div>
  </div>
</div>"""
# (< and > are escaped because Streamlit's HTML sanitiser drops scripts that contain markup.)
# The header and all styling are placed straight into the page <body>, outside the part Streamlit
# redraws when you switch pages. Nothing can cover or blink it. The ☰ toggles the side menu by
# pressing Streamlit's own (hidden) sidebar buttons.
st.html(f"""<script>
(function () {{
  const html = {json.dumps(STYLE + HEADER).replace("<", "\\u003c").replace(">", "\\u003e")};
  let el = document.getElementById("petrov-top");
  if (!el) {{ el = document.createElement("div"); el.id = "petrov-top"; document.body.appendChild(el); }}
  if (el.dataset.h !== String(html.length) + html.slice(-400)) {{ el.innerHTML = html; el.dataset.h = String(html.length) + html.slice(-400); }}
  if (!window.__petrovBurger) {{
    window.__petrovBurger = true;
    document.addEventListener("click", (e) => {{
      if (!e.target.closest(".burger")) return;
      const open = document.querySelector('[data-testid="stExpandSidebarButton"]');
      const close = document.querySelector('[data-testid="stSidebarCollapseButton"] button');
      const btn = open ? (open.tagName === "BUTTON" ? open : open.querySelector("button") || open) : close;
      if (btn) btn.click();
    }});
  }}
}})();
</script>""", unsafe_allow_javascript=True)

# ---------------------------------------------------------------- menu (top left)
PAGES = ["Data Overview", "Investigate Story", "Analyst Decision"]
st.sidebar.markdown("<p class='side-h'>Navigation</p>", unsafe_allow_html=True)
page = st.sidebar.radio("Menu", PAGES, key="page", label_visibility="collapsed")
st.sidebar.divider()
st.sidebar.markdown("<p class='side-h'>Algorithm</p>", unsafe_allow_html=True)
run_level = st.sidebar.selectbox("Difficulty", ["standard", "stealthy", "nightmare"], key="run_level",
                                 label_visibility="collapsed")
use_dshield = st.sidebar.checkbox("Mix in real attackers (DShield)", key="use_dshield",
                                  help="Real attacker IPs, passwords and web-attack paths from the SANS Internet Storm Center")
if st.sidebar.button("↻  Re-run on a new day", width="stretch", key="rerun",
                     help="Generate new alerts, regroup them into stories and rescore them"):
    with st.spinner("Running..."):
        rerun_algorithm(run_level, use_dshield)
    st.rerun()
if "run_msg" in st.session_state:
    kind, msg = st.session_state.run_msg
    st.sidebar.markdown(f"<p class='side-run {kind}'>{E(msg)}</p>", unsafe_allow_html=True)
st.sidebar.divider()
st.sidebar.markdown("<p class='side-h'>Why Petrov</p><p class='side-note'>26 Sept 1983: a Soviet early-warning system "
                    "reported US missiles inbound. Stanislav Petrov judged it a false alarm, and he was right. "
                    "<b>Machines flag. People decide.</b></p>", unsafe_allow_html=True)
if data_source().startswith("DShield"):   # the ISC asks for credit wherever their data is shown
    st.sidebar.markdown("<p class='side-note' style='margin-top:.6rem !important'>Real attacker data: SANS Technology "
                        "Institute, Internet Storm Center, https://isc.sans.edu</p>", unsafe_allow_html=True)
if not all(real.values()):
    st.sidebar.markdown("<p class='side-demo'>DEMO MODE · BUILT-IN DATA</p>", unsafe_allow_html=True)

c1, c2, c3, c4 = st.columns(4, gap="large")
c1.metric("Raw Alerts", f"{len(alerts):,}")
c2.metric("Stories", f"{len(groups):,}")
c3.metric("Reduction", f"{100 * (1 - len(groups) / max(len(alerts), 1)):.0f}%")
c4.metric("Analyst Decisions", decisions.group_id.nunique())
st.write("")

# ---------------------------------------------------------------- page 1
if page == "Data Overview":
    top_n = len(board)
    panel("Ranking of stories", ranking_table(board, MAX_SCORE),
          sub=f"All {top_n} stories, highest threat first. Every score is explained on the next page.")
    a, b = st.columns([3, 1.2])
    pick = a.selectbox("Open a story", list(board.group_id.head(top_n)), format_func=label,
                       label_visibility="collapsed")
    b.button("Investigate  →", type="primary", width="stretch", on_click=go_to, args=(pick, "Investigate Story"))

# ---------------------------------------------------------------- page 2
elif page == "Investigate Story":
    ids = list(board.group_id.head(100))
    gid = st.selectbox("Story", ids, index=ids.index(st.session_state.gid) if st.session_state.gid in ids else 0,
                       format_func=label)
    st.session_state.gid = gid
    g = by_id.loc[gid]
    reasons = "".join(
        f'<li class="{"up" if r.startswith("+") else "down"}"><b>{E(r.split(":", 1)[0])}</b>'
        f'&nbsp; {E(r.split(":", 1)[-1].strip())}</li>' for r in str(g.reasons).split("|"))
    left, right = st.columns([1, 1.5], gap="large")
    with left:
        panel(f"Story #{g['rank']} · {g.host}",
              f"<table class='pt'><tr><td>Window</td><td class='mono'>{g.start:%d %b %H:%M} to {g.end:%H:%M}</td></tr>"
              f"<tr><td>Threat score</td><td><div class='scorecell'><span class='bar'><i style='width:{100 * g.score / MAX_SCORE:.0f}%'></i></span>"
              f"<span class='num'>{g.score}</span></div></td></tr><tr><td>Status</td><td>{chip(g.status)}</td></tr></table>")
        panel("Why it ranked here", f"<ul class='reasons'>{reasons}</ul>")
        st.button("Make the call  →", type="primary", width="stretch", on_click=go_to, args=(gid, "Analyst Decision"))
    with right:
        ev = alerts[alerts.group_id == gid].sort_values("time")
        panel("Evidence", evidence_table(ev), sub=f"{len(ev)} raw alerts, in time order")

# ---------------------------------------------------------------- page 3
else:
    # cycle through the stories: previous / pick any / next, in ranked order
    ids = list(board.group_id)
    pos = ids.index(st.session_state.gid)
    prev_col, pick_col, next_col = st.columns([1, 4, 1], vertical_alignment="center")
    prev_col.button("←  Previous", key="prev_story", width="stretch", disabled=pos == 0,
                    on_click=go_to, args=(ids[pos - 1], "Analyst Decision"))
    next_col.button("Next  →", key="next_story", width="stretch", disabled=pos == len(ids) - 1,
                    on_click=go_to, args=(ids[min(pos + 1, len(ids) - 1)], "Analyst Decision"))
    gid = pick_col.selectbox("Story", ids, index=pos, format_func=label, label_visibility="collapsed")
    st.session_state.gid = gid
    g = by_id.loc[gid]
    ev = alerts[alerts.group_id == gid]
    # rankings change after every decision, so "next" for the analyst = the top story still awaiting a call
    waiting = [i for i in ids if i != gid and by_id.loc[i].status == "awaiting"]
    pills = "".join(f'<span class="pill">{E(t.replace("_", " "))}</span>' for t in str(g.alert_types).split(";"))
    panel(f"Your call · story #{g['rank']} on {g.host}",
          f"<p>Threat score <b>{g.score}</b> &nbsp;·&nbsp; {g.n_alerts} alerts &nbsp;·&nbsp; currently {chip(g.status)}</p>{pills}")
    note = st.text_input("Reason for your decision (recorded in the audit log)", key=f"note_{gid}",
                         placeholder="e.g. phishing click followed by a new admin account and a large upload")
    b1, b2 = st.columns(2, gap="medium")
    for col, text, value in [(b1, "⚠  Real threat", "real_threat"), (b2, "✓  False alarm", "false_alarm")]:
        if col.button(text, width="stretch", key=f"{value}_{gid}"):
            save_decision(gid, sorted(set(ev.alert_type)), value, note)
            rescore()
            st.toast(f"Recorded: {STATUS_TEXT[value]} for story on {g.host}")
            st.rerun()
    origin = story_origin(ev) if g.status != "awaiting" else None
    if origin:   # only revealed once you've made the call
        kind, text = origin
        st.write("")
        panel("What it really was", f"<p>{chip(kind, ORIGIN_TEXT[kind])} &nbsp; you said {chip(g.status)}</p><p>{text}</p>")
    if g.status != "awaiting":
        if waiting:
            st.button(f"Next undecided story  →   ({len(waiting)} left)", key="next_waiting", type="primary",
                      width="stretch", on_click=go_to, args=(waiting[0], "Analyst Decision"))
        else:
            st.success("Every story has a decision.")
    st.write("")
    panel("Audit log", audit_table(decisions), sub="Every human decision, newest first")
    _, r = st.columns([3, 1])
    if r.button("Reset decisions", key="reset", width="stretch"):
        F_DECISIONS.unlink(missing_ok=True)
        rescore()
        st.rerun()
