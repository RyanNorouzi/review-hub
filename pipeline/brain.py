#!/usr/bin/env python3
"""
brain.py -- the one entrypoint that ties the knowledge layer to the humans.

It reads the persistent KB and emits the two human-facing dashboards:
  WORKLIST.md  one ranked "do this first" queue across every run/target
  YIELD.md     per-target fuzzing health: coverage, plateau verdict, next action

and it backfills the KB from what already exists on disk so both are useful
immediately, not only after the next instrumented run:
  --ingest-inbox   pull staged findings from drafts/*/meta.json into findings
  --ingest-state   pull per-target run counts/last-crashes from pipeline/state.json
  --novelty        run the novelty gate on findings (needs network; add --online)

Paths are derived from this file's location, so it runs on Windows (for testing)
and in WSL (for the real pipeline) without the /mnt/c path juggling.

stdlib only. Never sends; only reads the hub and writes the two .md dashboards + KB.
"""
import argparse
import json
import os
from pathlib import Path

import kb as kbmod
import worklist as wl
import yield_brain as yb

HUB = Path(__file__).resolve().parent.parent          # .../review-hub
PIPE = HUB / "pipeline"
DEFAULT_DB = PIPE / "kb.sqlite3"


def _load_json(p, default):
    try:
        return json.loads(Path(p).read_text(encoding="utf-8"))
    except Exception:
        return default


def _targets():
    return _load_json(PIPE / "targets.json", {"targets": []}).get("targets", [])


def _target_by_name(name):
    for t in _targets():
        if t.get("name") == name:
            return t
    return None


# ---------------------------------------------------------------------------
# backfill
# ---------------------------------------------------------------------------
def ingest_inbox(kb):
    """Backfill findings from staged packages so the worklist has real content."""
    n = 0
    for meta_path in sorted((HUB / "drafts").glob("*/meta.json")):
        pkg = meta_path.parent.name
        meta = _load_json(meta_path, {})
        if not meta:
            continue
        # ingest_meta reads the hub's real disclosure schema (status/disclosed_date)
        wl.ingest_meta(kb, pkg, meta)
        t = _target_by_name(meta.get("target", ""))
        if t:
            kb.upsert_target(t["name"], repo=t.get("repo"), status=t.get("status"),
                             entry=t.get("entry"), engine="native")
        n += 1
    return n


def ingest_state(kb):
    """Seed the runs table from state.json. state.json only keeps the LAST run per
    target, so this is a single 'last known' row per target (labelled as such);
    the real trajectory accrues as the instrumented orchestrator records runs."""
    import datetime
    st = _load_json(PIPE / "state.json", {})
    n = 0
    for name, s in st.items():
        t = _target_by_name(name)
        kb.upsert_target(name, repo=(t or {}).get("repo"), status=(t or {}).get("status"),
                         entry=(t or {}).get("entry"), engine="native")
        ts = None
        try:
            ts = datetime.datetime.fromisoformat(s.get("last_run")).timestamp()
        except Exception:
            pass
        # avoid duplicating the backfill row on re-ingest: only add if no runs yet
        if not kb.recent_runs(name, limit=1):
            kb.record_run(name, ended_at=ts, raw_crashes=s.get("last_crashes"),
                          strategy="baseline", note="backfilled from state.json (last run only)")
            n += 1
    return n


# ---------------------------------------------------------------------------
# yield dashboard
# ---------------------------------------------------------------------------
def render_yield(kb):
    lines = [
        "# Yield - fuzzing health per target",
        "",
        "_Reads AFL telemetry recorded per run. 'plateau' means the campaign stopped "
        "finding new coverage; the brain then escalates (dictionary + seed enrichment) "
        "or rotates. Rows with 'telemetry pending' predate instrumented runs._",
        "",
        "| target | engine | status | runs | last crashes | coverage | plateau | recommendation |",
        "|--------|--------|--------|------|--------------|----------|---------|----------------|",
    ]
    state = _load_json(PIPE / "state.json", {})
    for name in [t["name"] for t in _targets()]:
        t = _target_by_name(name) or {}
        runs = kb.recent_runs(name, limit=12)
        tgt = kb.get_target(name) or {}
        # state.json keeps a per-target run COUNTER (e.g. ufbx: 9 runs) and the
        # last run's crash count -- the real plateau evidence. Use it.
        s = state.get(name, {})
        run_count = s.get("runs") or len(runs)
        last_crashes = s.get("last_crashes") if "last_crashes" in s else (
            runs[0].get("raw_crashes") if runs else None)
        if not runs and not s:
            lines.append(f"| {name} | {tgt.get('engine','native')} | {t.get('status','?')} "
                         f"| 0 | - | telemetry pending | - | run once to populate |")
            continue
        latest = runs[0] if runs else {}
        cov = (f"{latest.get('map_density')}% / {latest.get('edges_found')} edges"
               if latest.get("map_density") is not None else "telemetry pending")
        summary = {
            "pending_favs": latest.get("pending_favs"),
            "time_wo_finds": None, "secs_since_find": latest.get("secs_since_find"),
            "cycles_wo_finds": None,
        }
        plat, exh, why = yb.judge_plateau(summary, runs[1:])
        # strongest signal available pre-instrumentation: many runs, 0 last crashes
        if run_count and run_count >= 3 and (last_crashes == 0):
            plat = True
            exh = exh or run_count >= 4
            why.append(f"{run_count} runs, last run found 0 crashes")
        rec = yb.recommend_next(summary, plat, exh, runs, t)
        plat_s = "YES" if plat else "no"
        rec_s = {
            "rotate": "rotate to a fresher target",
            "escalate": f"escalate -> {rec.get('strategy')}",
            "continue": "continue current campaign",
        }.get(rec["action"], rec["action"])
        lines.append(f"| {name} | {tgt.get('engine','native')} | {t.get('status','?')} "
                     f"| {run_count} | {last_crashes if last_crashes is not None else '-'} "
                     f"| {cov} | {plat_s} | {rec_s} |")
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------
def write_dashboards(db_path=DEFAULT_DB):
    """Regenerate WORKLIST.md + YIELD.md from the current KB. Called by analyze.py
    and the orchestrator after they update the KB, so the dashboards stay live."""
    kb = kbmod.open_kb(str(db_path))
    ranked = wl.rank(kb.all_findings())
    (HUB / "WORKLIST.md").write_text(wl.render(ranked), encoding="utf-8")
    (HUB / "YIELD.md").write_text(render_yield(kb), encoding="utf-8")
    kb.close()
    return len(ranked)


def main():
    ap = argparse.ArgumentParser(description="fuzzing-pipeline brain: dashboards from the KB")
    ap.add_argument("--db", default=str(DEFAULT_DB))
    ap.add_argument("--ingest-inbox", action="store_true")
    ap.add_argument("--ingest-state", action="store_true")
    ap.add_argument("--novelty", action="store_true", help="run novelty gate on findings")
    ap.add_argument("--online", action="store_true", help="allow network in novelty gate")
    ap.add_argument("--all", action="store_true", help="ingest everything + both dashboards")
    args = ap.parse_args()

    kb = kbmod.open_kb(args.db)
    did = []
    if args.ingest_inbox or args.all:
        did.append(f"ingested {ingest_inbox(kb)} inbox package(s)")
    if args.ingest_state or args.all:
        did.append(f"seeded {ingest_state(kb)} target run row(s) from state.json")

    if args.novelty or args.all:
        import novelty
        checked = 0
        for f in kb.all_findings(include_disclosed=False):
            t = _target_by_name(f.get("target", "")) or {}
            res = novelty.check(f, t.get("repo", ""), src_root=None, kb=kb, online=args.online)
            checked += 1 if res.get("checked") else 0
        did.append(f"novelty-checked findings ({'online' if args.online else 'offline/cache'}; {checked} with live data)")

    # dashboards
    ranked = wl.rank(kb.all_findings())
    (HUB / "WORKLIST.md").write_text(wl.render(ranked), encoding="utf-8")
    (HUB / "YIELD.md").write_text(render_yield(kb), encoding="utf-8")
    did.append("wrote WORKLIST.md + YIELD.md")

    print("[brain] " + "; ".join(did))
    print(f"[brain] {len(ranked)} finding(s) in the worklist; db={args.db}")
    kb.close()


if __name__ == "__main__":
    main()
