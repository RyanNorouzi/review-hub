#!/usr/bin/env python3
"""
Analysis stage -- the upgrade between "raw fuzz crashes" and "a disclosure a
human can trust". SEPARATE from the overnight orchestrator (which stays LLM-free);
run this by hand or on its own schedule. Resumable: re-running re-does the work and overwrites outputs.

Pipeline per staged inbox package:
  1. dedup      replay every staged PoC, group by crash signature
  2. minimize   shrink one representative per group (ddmin via file-arg replay)
  3. classify   ASan report -> class / access / CWE / severity / repro-rate
  4. review     (optional) multi-model proposer->reviewers->judge ensemble with a
                confidence gate; cross-vendor by config (hybrid: APIs + local)
  5. promote    confirmed -> mark draft; reject -> move to rejected/ with reason;
                otherwise leave as needs_human. NEVER sends anything.

Usage (run inside WSL: `wsl.exe -e python3 .../analyze.py ...`):
  analyze.py --list
  analyze.py --package 2026-11-27__libbeta                 # deterministic only + review bundle
  analyze.py --package 2026-11-27__libbeta --review        # + local/free model review
  analyze.py --package 2026-11-27__libbeta --review --live # + paid API models (hybrid ensemble)
  analyze.py --all --review --live
  add --release-check to also rebuild the latest release tag and replay the PoC
"""
import argparse, datetime, json, os, shutil, sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import enrich, review, backends
import orchestrate as orch   # reuse HUB/WORK, load_json, win_path, sh, ensure_build, rebuild_dashboard

HUB = orch.HUB
WORK = orch.WORK
CFG = orch.load_json(orch.PIPE / "analysis_config.json", {})
LIM = CFG.get("limits", {})


def log(m):
    print(f"[analyze] {m}")


def target_of(pkg):
    # package name is "YYYY-MM-DD__<target>"
    return pkg.split("__", 1)[1] if "__" in pkg else pkg


def target_entry(name):
    cfg = orch.load_json(orch.PIPE / "targets.json", {"targets": []})
    for t in cfg.get("targets", []):
        if t["name"] == name:
            return t
    return None


def ensure_harness(name):
    """Return path to a working harness_fuzz for `name`, rebuilding if needed."""
    d = WORK / name
    h = d / "harness_fuzz"
    if h.exists():
        return str(h)
    t = target_entry(name)
    if not t or not t.get("harness_c"):
        return None
    log(f"harness missing; rebuilding {name}")
    if orch.ensure_build(t, d) and h.exists():
        return str(h)
    return None


def poc_text_for(data):
    # Minimized PoCs are small and bounded, so show the whole thing -- a truncated
    # dump was a top complaint from reviewers (they could not verify header bytes).
    printable = sum(1 for b in data[:4000] if 9 <= b <= 13 or 32 <= b < 127)
    if data and printable / float(min(len(data), 4000)) > 0.9:
        txt = data.decode("utf-8", errors="replace")
        return txt if len(txt) <= 8000 else txt[:8000] + "\n... (truncated)"
    return enrich.hexdump(data, limit=4096)


def source_for(name, report, top_loc):
    """Crash-site source plus the allocation-site source (AllocateImage etc.), so a
    reviewer can see both where the bad write happens and how the buffer was sized."""
    src_root = str(WORK / name / "src")
    crash = enrich.source_context(src_root, top_loc)
    aloc = enrich.alloc_loc(report)
    if aloc and aloc != top_loc:
        alloc = enrich.source_context(src_root, aloc)
    else:
        af = enrich.alloc_func(report)
        alloc = enrich.source_by_function(src_root, af) if af else ""
    if alloc:
        return crash + "\n\n// ---- allocation site (how the buffer was sized) ----\n" + alloc
    return crash


def release_check(name, minimized_path):
    """Best-effort: clone the repo, checkout the newest tag, rebuild, replay the
    PoC. Returns (tag, crashed_bool) or (None, None)."""
    t = target_entry(name)
    if not t or not t.get("build_cmd") or not t.get("harness_c"):
        return None, None
    rel = WORK / name / "rel"
    shutil.rmtree(rel, ignore_errors=True)
    r = orch.sh(f"git clone --depth 80 {t['repo']} {rel}")
    if r.returncode != 0:
        return None, None
    tag = orch.sh(f"cd {rel} && git tag | sort -V | tail -1").stdout.strip()
    if not tag:
        return None, None
    orch.sh(f"cd {rel} && git checkout -q {tag}")
    (rel / "harness.c").write_text(t["harness_c"], encoding="utf-8")
    d = WORK / name / "rel_build"
    d.mkdir(parents=True, exist_ok=True)
    orch.sh(t["build_cmd"].format(src=rel, d=d))
    hb = d / "harness_fuzz"
    if not hb.exists():
        return tag, None
    crashed, _ = enrich.replay(str(hb), minimized_path, timeout=LIM.get("replay_timeout_s", 20))
    return tag, crashed


def analyze_package(pkg, do_review, permit_paid, do_release):
    inbox = HUB / "inbox" / pkg
    draftdir = HUB / "drafts" / pkg
    pocs_dir = inbox / "pocs"
    if not pocs_dir.exists():
        log(f"no pocs/ in {pkg}; skipping"); return
    name = target_of(pkg)
    harness = ensure_harness(name)
    if not harness:
        log(f"no harness for {name}; cannot analyze"); return

    pocs = sorted(str(p) for p in pocs_dir.iterdir() if p.is_file())
    cap = LIM.get("max_pocs_analyzed", 12)
    log(f"{pkg}: {len(pocs)} staged pocs (analyzing up to {cap})")

    groups = enrich.dedup(harness, pocs[: max(cap, len(pocs))], LIM.get("replay_timeout_s", 20))
    if not groups:
        log("no reproducible crashes among staged pocs"); return
    ordered = sorted(groups.items(), key=lambda kv: -len(kv[1]["paths"]))

    (inbox / "minimized").mkdir(exist_ok=True)
    analysis_rows, findings = [], []
    for i, (h, g) in enumerate(ordered[:cap]):
        rep = g["paths"][0]
        data = open(rep, "rb").read()
        sig = g["sig"]
        mindata, tries = enrich.minimize(harness, data, sig,
                                         time_budget=LIM.get("minimize_time_budget_s", 120),
                                         max_tries=LIM.get("minimize_max_tries", 3000),
                                         replay_timeout=LIM.get("replay_timeout_s", 20))
        minpath = inbox / "minimized" / f"min_{h}_{len(mindata)}b"
        minpath.write_bytes(mindata)
        rate = enrich.repro_rate(harness, str(minpath), sig,
                                 runs=LIM.get("repro_runs", 5),
                                 replay_timeout=LIM.get("replay_timeout_s", 20))
        c = g["class"]
        analysis_rows.append(
            f"- **{c['etype']}{(' ' + c['access']) if c['access'] else ''}** @ `{c['top_loc'] or c['top_frame']}` "
            f"-> {c['cwe']} ({c['severity']}{', DoS-only' if c['dos_only'] else ''}) | "
            f"{len(g['paths'])} inputs | minimized {len(data)}->{len(mindata)}B ({tries} tries) | repro {rate:.2f}")
        findings.append({
            "sig_hash": h, "group_size": len(g["paths"]),
            "classification": c, "repro_rate": rate, "repro_runs": LIM.get("repro_runs", 5),
            "min_path": str(minpath), "min_len": len(mindata),
            "target": name,
            "poc_len": len(mindata), "poc_text": poc_text_for(mindata),
            "asan": g["report"],
            "source": source_for(name, g["report"], c["top_loc"]),
        })

    # deterministic analysis report
    top = findings[0]
    rel_line = ""
    if do_release:
        tag, crashed = release_check(name, top["min_path"])
        if tag is not None:
            rel_line = f"\n**Release check:** latest tag `{tag}` -> {'REPRODUCES' if crashed else 'does not reproduce' if crashed is False else 'build failed'} on the minimized PoC.\n"
            top["release_affected"] = (f"{tag} confirmed" if crashed else f"{tag} not affected" if crashed is False else "build failed")
    (inbox / "ANALYSIS.md").write_text(
        f"# {name} - deterministic analysis ({datetime.date.today()})\n\n"
        f"{len(ordered)} distinct crash signature(s) across the staged corpus.\n{rel_line}\n"
        + "\n".join(analysis_rows) + "\n", encoding="utf-8")
    log(f"wrote ANALYSIS.md ({len(ordered)} signatures); top={top['classification']['etype']} "
        f"{top['classification']['cwe']} repro={top['repro_rate']:.2f}")

    meta_path = draftdir / "meta.json"
    existing_meta = orch.load_json(meta_path, {})
    tc = top["classification"]
    det_severity = (f"{tc['etype']}{('/' + tc['access']) if tc['access'] else ''} {tc['cwe']} "
                    f"({tc['severity']}{', DoS' if tc['dos_only'] else ''})")
    verdict, confidence, severity = "needs_human", None, det_severity
    # a deterministic-only pass must never downgrade a human-confirmed finding
    if not do_review and existing_meta.get("verdict") == "confirmed":
        verdict = "confirmed"
        severity = existing_meta.get("severity", det_severity)

    if not do_review:
        # emit a bundle a human (or a later live run) can complete
        bundle = (f"# Review bundle for {pkg}\n\nRun `analyze.py --package {pkg} --review [--live]` "
                  f"to have the model ensemble complete this.\n\n## Top finding\n\n"
                  f"Classification: {json.dumps(top['classification'], indent=2)}\n\n"
                  f"Repro rate: {top['repro_rate']:.2f}\n\n### Minimized PoC ({top['poc_len']}B)\n```\n"
                  f"{top['poc_text']}\n```\n\n### ASan\n```\n{top['asan'][:3000]}\n```\n\n"
                  f"### Source context\n```\n{top['source'][:4000]}\n```\n")
        (inbox / "REVIEW_BUNDLE.md").write_text(bundle, encoding="utf-8")
        log("review skipped (no --review); wrote REVIEW_BUNDLE.md")
    else:
        rec = review.run(CFG, top, LIM, permit_paid=permit_paid)
        (inbox / "REVIEW.json").write_text(json.dumps(rec, indent=2), encoding="utf-8")
        jd = rec.get("judge", {})
        if "_unavailable" in jd or rec["reviewers_responded"] == 0:
            # the ensemble couldn't actually run (no backends) -- don't clobber any
            # prior verdict with a false needs_human.
            log("review could not run (no backends available); keeping prior verdict")
            verdict = existing_meta.get("verdict", "needs_human")
            severity = existing_meta.get("severity", det_severity)
            confidence = existing_meta.get("confidence")
        else:
            verdict = rec["verdict"]
            confidence = rec.get("judge_confidence")
            severity = jd.get("severity") or det_severity
            if jd.get("patch"):
                (inbox / "PATCH_CANDIDATE.diff").write_text(str(jd["patch"]), encoding="utf-8")
        log(f"review verdict={verdict} agree={rec['reviewers_agree']}/{rec['reviewers_responded']} "
            f"conf={confidence} models={[s['backend']+':'+s['model'] for s in rec['models_used']]}")
        if rec["unavailable"]:
            log("unavailable backends: " + "; ".join(
                f"{u.get('role')}={u['spec']['backend']}:{u.get('reason')}" for u in rec["unavailable"]))

    # update draft meta + promote. A human-confirmed finding is frozen: re-analysis
    # must not rewrite the curated record (it still gets ANALYSIS.md for reference).
    if existing_meta.get("confirmed_by") == "human":
        log("human-confirmed finding; leaving its curated meta untouched")
    elif draftdir.exists():
        meta = dict(existing_meta)
        meta.update({
            "date": meta.get("date", str(datetime.date.today())), "target": name,
            "severity": severity, "verdict": verdict,
            "confidence": confidence,
            "repro": meta.get("repro", f"{sum(len(g['paths']) for _, g in ordered)} inputs / {len(ordered)} sigs"),
            "release_affected": top.get("release_affected", meta.get("release_affected", "not yet checked")),
            "cwe": top["classification"]["cwe"],
        })
        meta_path.write_text(json.dumps(meta, indent=2), encoding="utf-8")

    if verdict == "reject":
        rej = HUB / "rejected" / f"{pkg}__auto-reject"
        rej.mkdir(parents=True, exist_ok=True)
        (rej / "REASON.txt").write_text(
            f"Auto-rejected by analysis stage.\nJudge verdict: reject.\n"
            f"See inbox REVIEW.json rationale.\nClassification: {json.dumps(top['classification'])}\n",
            encoding="utf-8")
        log(f"verdict=reject -> logged to {rej} (package left in place for inspection)")

    # --- persist findings to the KB + novelty gate + refresh dashboards -----
    # Guarded: the brain layer is additive; a failure here must never lose the
    # analysis we just computed (ANALYSIS.md/REVIEW.json are already written).
    try:
        import kb as _kbmod
        import novelty as _nov
        import brain as _brain
        _kb = _kbmod.open_kb(orch.PIPE / "kb.sqlite3")
        t = target_entry(name) or {}
        _kb.upsert_target(name, repo=t.get("repo"), status=t.get("status"),
                          entry=t.get("entry"), engine="native")
        for i, f in enumerate(findings):
            cls = f["classification"]
            _kb.upsert_finding(
                f["sig_hash"], name, engine="native",
                etype=cls.get("etype"), access=cls.get("access") or None,
                top_frame=cls.get("top_frame"), top_loc=cls.get("top_loc"),
                cwe=cls.get("cwe"), severity=cls.get("severity"),
                dos_only=1 if cls.get("dos_only") else 0,
                repro_rate=f.get("repro_rate"),
                min_path=f.get("min_path"), min_len=f.get("min_len"),
                verdict=(verdict if i == 0 else None),
                confidence=(confidence if i == 0 else None),
                package=pkg,
            )
        # novelty gate on the top finding -- only in a review pass (it reaches the
        # network: OSV/GitHub) + the local clone for upstream fix commits.
        if do_review and findings:
            top_f = dict(findings[0]); top_f["target"] = name
            res = _nov.check(top_f, t.get("repo", ""),
                             src_root=str(WORK / name / "src"), kb=_kb, online=True)
            refs = "\n".join(f"- [{r['source']}] {r.get('title') or r.get('ref')} "
                             f"{r.get('url') or ''}".rstrip() for r in res["refs"]) or "- (none)"
            (inbox / "NOVELTY.md").write_text(
                f"# Novelty check - {name} ({datetime.date.today()})\n\n"
                f"**Verdict:** {res['verdict']}\n\n{res['rationale']}\n\n"
                f"Sources queried: {', '.join(res['sources']) or '(none)'}\n\n"
                f"## Matches\n{refs}\n", encoding="utf-8")
            log(f"novelty: {res['verdict']} - {res['rationale']}")
        _kb.close()
        n = _brain.write_dashboards(orch.PIPE / "kb.sqlite3")
        log(f"kb updated; worklist has {n} finding(s) -> WORKLIST.md / YIELD.md")
    except Exception as e:
        import traceback
        log(f"kb/novelty hook skipped (non-fatal): {e}\n{traceback.format_exc()}")

    orch.rebuild_dashboard()
    log(f"done: {pkg} -> verdict={verdict} severity={severity} conf={confidence}")


def list_packages():
    for p in sorted((HUB / "inbox").glob("*/")):
        if (p / "pocs").exists():
            m = orch.load_json(HUB / "drafts" / p.name / "meta.json", {})
            print(f"  {p.name:30s} verdict={m.get('verdict','unanalyzed')} conf={m.get('confidence','-')}")


def main():
    global CFG, LIM
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", help="override analysis_config.json (e.g. a single-vendor ensemble)")
    ap.add_argument("--package")
    ap.add_argument("--all", action="store_true")
    ap.add_argument("--list", action="store_true")
    ap.add_argument("--review", action="store_true", help="run the model ensemble")
    ap.add_argument("--live", action="store_true", help="permit paid API backends (anthropic/openai)")
    ap.add_argument("--release-check", action="store_true", help="rebuild latest release tag and replay PoC")
    args = ap.parse_args()

    if args.config:
        CFG = orch.load_json(args.config, {})
        LIM = CFG.get("limits", {})
        log(f"using config override: {args.config}")

    if args.list or not (args.package or args.all):
        list_packages()
        if not (args.package or args.all):
            print("\nPass --package NAME or --all. Add --review [--live] for model review.")
        return

    pkgs = ([args.package] if args.package else
            [p.name for p in sorted((HUB / "inbox").glob("*/")) if (p / "pocs").exists()])
    for pkg in pkgs:
        try:
            analyze_package(pkg, args.review, args.live, args.release_check)
        except Exception as e:
            import traceback
            log(f"ERROR on {pkg}: {e}\n{traceback.format_exc()}")


if __name__ == "__main__":
    main()
