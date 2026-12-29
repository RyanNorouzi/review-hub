#!/usr/bin/env python3
"""
Overnight fuzzing orchestrator (runs in WSL, python3). ONE cycle per invocation;
a scheduler fires it every ~8h.

Each cycle:
  1. SELECT a genuinely-worthwhile, runnable target (status 'ready', rotated by
     least-fuzzed). If none are ready, it logs which targets still need a one-time
     harness and exits cleanly -- it never flails.
  2. Build (afl-clang-fast + ASan) and run a TIME-BOXED campaign.
  3. TRIAGE crashes (replay, bucket by ASan error + top frame), keep repros.
  4. If memory-safety crashes reproduce, STAGE a package + a warm DRAFT email in
     the hub for review.

Hard rules (safe by construction):
  - NEVER sends email, opens PRs, pushes, or posts. Drafts only.
  - No LLM is called; all text is a deterministic template. It gives the same
    result every time and needs no API key.
  - Time-boxed, logged, and uses absolute paths (no fragile shell cd).

Make a target runnable by filling its harness_c (+ build_cmd) in targets.json.
Gmail drafts are created later from these packages during a Claude session; the
unattended job only stages local packages (it has no connector).
"""
import json, os, re, shutil, subprocess, sys, zipfile
from datetime import date, datetime
from pathlib import Path

HUB = Path(__file__).resolve().parent.parent
PIPE = HUB / "pipeline"
WORK = Path.home() / "fuzz-pipeline"
STATE = PIPE / "state.json"
FUZZ_SECONDS = int(os.environ.get("FUZZ_SECONDS", "21600"))   # 6h default; fits an 8h window
MAX_POCS = 30
DRY = "--dry-run" in sys.argv

# ASan error classes that are NOT memory corruption. These are resource-exhaustion
# (uncontrolled allocation / OOM, CWE-789) -- a DoS at worst, and almost always
# fuzzer noise when the harness passes no allocation limits. We log them so a run
# isn't silently empty, but we NEVER stage or draft them: reporting "your parser
# can be asked to allocate 30 GB" to a maintainer who already fuzzes is low signal
# and burns credibility. Only real memory-safety bugs get staged.
NON_CORRUPTION = {"out-of-memory", "allocation-size-too-big", "requested-allocation-size-exceeds-maximum-supported-size"}


def log(msg):
    line = f"[{datetime.now().isoformat(timespec='seconds')}] {msg}"
    print(line)
    try:
        (HUB / "logs").mkdir(parents=True, exist_ok=True)
        with open(HUB / "logs" / f"orchestrate_{date.today()}.log", "a", encoding="utf-8") as f:
            f.write(line + "\n")
    except Exception:
        pass


def win_path(p: Path) -> str:
    s = str(p)
    if s.startswith("/mnt/c/"):
        return "C:\\" + s[len("/mnt/c/"):].replace("/", "\\")
    return s


def load_json(p, default):
    try:
        return json.loads(Path(p).read_text(encoding="utf-8"))
    except Exception:
        return default


def save_state(state):
    try:
        STATE.write_text(json.dumps(state, indent=2), encoding="utf-8")
    except Exception as e:
        log(f"warn: could not save state: {e}")


def sh(cmd, timeout=None):
    return subprocess.run(cmd, shell=True, text=True, capture_output=True, timeout=timeout)


def select_target(targets, state):
    ready = [t for t in targets if t.get("status") == "ready" and t.get("harness_c")]
    if not ready:
        pending = [t["name"] for t in targets if t.get("status") == "pending"]
        log(f"No runnable target yet. Harness still needed for: {', '.join(pending) or '(none)'}.")
        return None
    ready.sort(key=lambda t: (state.get(t["name"], {}).get("runs", 0), t.get("priority", 99)))
    return ready[0]


def ensure_build(t, d):
    src = d / "src"
    (d / "seeds").mkdir(parents=True, exist_ok=True)
    if not src.exists():
        log(f"cloning {t['repo']}")
        r = sh(f"git clone --depth 1 {t['repo']} {src}")
        if r.returncode != 0:
            log(f"clone failed: {r.stderr[-300:]}"); return False
    (src / "harness.c").write_text(t["harness_c"], encoding="utf-8")
    build_tmpl = t.get("build_cmd") or (
        "cd {src} && AFL_USE_ASAN=1 afl-clang-fast++ -g -O1 -fsanitize=address -I. "
        "harness.c -lm -o {d}/harness_fuzz 2>&1 | tail -6"
    )
    log("building harness…")
    r = sh(build_tmpl.format(src=src, d=d))
    if not (d / "harness_fuzz").exists():
        log(f"build failed; skipping. tail:\n{(r.stdout or '')[-500:]}"); return False
    # seeds from repo, else keep whatever is already there, else minimal fallback
    sh(f"find {src} -iname '{t.get('seeds_glob','*')}' -size -256k -exec cp {{}} {d}/seeds/ \\; 2>/dev/null")
    if not any((d / "seeds").iterdir()):
        (d / "seeds" / "seed0").write_bytes(b"\x00" * 16)
    return True


def fuzz(d):
    log(f"fuzzing for {FUZZ_SECONDS}s…")
    # allocator_may_return_null=1: a single oversized malloc returns NULL instead of
    # aborting, so the fuzzer explores PAST the easy OOM wall into real code paths.
    # hard_rss_limit_mb: still catch genuine runaway growth (and protect the host),
    # but those get filtered as non-corruption in triage.
    env = ("AFL_SKIP_CPUFREQ=1 AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1 AFL_AUTORESUME=1 "
           "ASAN_OPTIONS=abort_on_error=1:detect_leaks=0:symbolize=0:"
           "allocator_may_return_null=1:hard_rss_limit_mb=2048")
    # If the yield brain wrote a format dictionary on a prior (plateaued) cycle,
    # use it -- dictionaries are the single biggest multiplier for structured
    # formats, and this is how a tapped-out target gets a fresh push.
    dict_opt = f"-x {d}/afl.dict " if (d / "afl.dict").exists() else ""
    if dict_opt:
        log("using yield-brain dictionary (afl.dict) for this campaign")
    try:
        sh(f"cd {d} && {env} timeout {FUZZ_SECONDS} afl-fuzz -i seeds -o out -m none -t 1000+ "
           f"{dict_opt}-- ./harness_fuzz >/dev/null 2>&1", timeout=FUZZ_SECONDS + 120)
    except subprocess.TimeoutExpired:
        pass
    return list((d / "out").glob("**/crashes/id*")) if (d / "out").exists() else []


def triage(d, crashes):
    """Replay each crash; bucket by (asan_error, top_frame). Return {bucket: [files]}."""
    buckets = {}
    skipped = {}
    for c in crashes:
        r = sh(f"ASAN_OPTIONS=detect_leaks=0:symbolize=1 timeout 20 {d}/harness_fuzz '{c}' 2>&1")
        out = (r.stdout or "") + (r.stderr or "")
        # Prefer ASan's SUMMARY line: it is normalized/hyphenated (e.g. "out-of-memory"),
        # whereas the ERROR line prints "out of memory" with spaces and a bare [\w-]+
        # would capture just "out" and slip past the filter.
        m = (re.search(r"SUMMARY: AddressSanitizer:\s+([\w-]+)", out)
             or re.search(r"ERROR: AddressSanitizer:\s+([\w-]+)", out))
        if not m:
            continue
        etype = m.group(1)
        if etype == "out":          # belt-and-suspenders for the spaced ERROR-line form
            etype = "out-of-memory"
        if etype in NON_CORRUPTION:
            skipped[etype] = skipped.get(etype, 0) + 1
            continue
        fm = re.search(r"#0 .*? in [^\n]*?([\w./+-]+:\d+)", out) or re.search(r"#0 0x\w+ in (\S+)", out)
        frame = fm.group(1) if fm else "unknown"
        buckets.setdefault((etype, frame), []).append(c)
    if skipped:
        log("triage: ignored non-corruption (DoS/OOM) crashes, not staged: "
            + ", ".join(f"{k}={v}" for k, v in skipped.items()))
    return buckets


WARM_TMPL = """Hi,

I hope you're doing well, and thank you for maintaining {target}. I've been fuzzing
it as part of some image/format security work, and I wanted to share something I
found, privately, before mentioning it anywhere public.

While fuzzing {entry} with AFL++ under AddressSanitizer, I hit a {etype} that
triggers just from parsing a small crafted input, which is what an application does
with any untrusted file. AddressSanitizer points at {frame}, and it reproduces
across {n} distinct inputs. I want to be clear that I haven't written any exploit; I
stopped at the crash and am sharing the reproducers so you can take a look.

I've attached the proof-of-concept inputs (zipped). I'm very happy to help narrow
down the root cause or test a fix, and of course to coordinate on timing and credit
however you prefer. There's no rush at all.

Thanks again for your work on {target},
{reporter_name}
{reporter_email}
"""


def _load_reporter():
    """Reporter identity used in drafts. Kept OUT of the repo (personal contact
    info): read from pipeline/reporter.json (gitignored) or env vars; neutral
    placeholders otherwise so a published checkout leaks no personal address."""
    data = load_json(PIPE / "reporter.json", {})
    name = data.get("name") or os.environ.get("FUZZ_REPORTER_NAME", "(your name)")
    email = data.get("email") or os.environ.get("FUZZ_REPORTER_EMAIL", "(your email)")
    from_addr = data.get("from") or os.environ.get("FUZZ_REPORTER_FROM", email)
    return name, email, from_addr


def stage(t, d, buckets):
    today = str(date.today())
    name = t["name"]
    pkgname = f"{today}__{name}"
    pkg = HUB / "inbox" / pkgname
    draftdir = HUB / "drafts" / pkgname
    (pkg / "pocs").mkdir(parents=True, exist_ok=True)
    draftdir.mkdir(parents=True, exist_ok=True)

    # representative PoCs (one+ per bucket, capped)
    reps, lines = [], []
    for (etype, frame), files in sorted(buckets.items(), key=lambda kv: -len(kv[1])):
        lines.append(f"- {etype} @ {frame}: {len(files)} inputs")
        for f in files[: max(1, MAX_POCS // max(1, len(buckets)))]:
            if len(reps) >= MAX_POCS:
                break
            dst = pkg / "pocs" / f"poc_{etype}_{len(reps):02d}"
            shutil.copy2(f, dst)
            reps.append(dst)
    zip_path = pkg / f"{name}_pocs.zip"
    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as z:
        for r in reps:
            z.write(r, r.name)

    top_etype, top_frame = sorted(buckets.items(), key=lambda kv: -len(kv[1]))[0][0]
    total = sum(len(v) for v in buckets.values())

    (pkg / "SUMMARY.md").write_text(
        f"# {name} — {today}\n\n- **Severity:** {top_etype} (needs manual confirmation)\n"
        f"- **Reproducing inputs:** {total}\n- **Buckets:**\n" + "\n".join(lines) +
        f"\n- **Status:** DRAFT STAGED — review, confirm, add maintainer + fix, then send.\n",
        encoding="utf-8",
    )

    reporter_name, reporter_email, reporter_from = _load_reporter()
    body = WARM_TMPL.format(target=name, entry=t.get("entry", "the loader"),
                            etype=top_etype.replace("-", " "), frame=top_frame, n=total,
                            reporter_name=reporter_name, reporter_email=reporter_email)
    (draftdir / "draft_email.txt").write_text(
        f"To: (fill in maintainer — check {t['repo']} profile / SECURITY.md)\n"
        f"From: {reporter_from}\n"
        f"Subject: Security: {top_etype} in {name} found via fuzzing\n\n{body}",
        encoding="utf-8",
    )
    (draftdir / "attachments.txt").write_text(win_path(zip_path), encoding="utf-8")
    meta = {
        "date": today, "target": name,
        "severity": f"{top_etype} (unconfirmed)", "repro": str(total),
        "release_affected": "not yet checked", "draft": win_path(draftdir / "draft_email.txt"),
    }
    (draftdir / "meta.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
    log(f"STAGED {name}: {total} repros in {len(buckets)} buckets -> {draftdir} (NOT sent)")


def rebuild_dashboard():
    rows = []
    for mj in sorted((HUB / "drafts").glob("*/meta.json")):
        m = load_json(mj, {})
        verdict = m.get("verdict", "unanalyzed")
        conf = m.get("confidence")
        conf_s = f"{conf:.2f}" if isinstance(conf, (int, float)) else "-"
        rows.append(f'| {m.get("date")} | {m.get("target")} | {m.get("severity")} | '
                    f'{m.get("repro")} | {m.get("release_affected")} | {verdict} | {conf_s} | '
                    f'`{m.get("draft")}` |')
    table = ("| date | target | severity | repro | release-affected | verdict | conf | draft |\n"
             "|------|--------|----------|-------|------------------|---------|------|-------|\n"
             + ("\n".join(rows) if rows else "| _(none)_ |  |  |  |  |  |  |  |"))
    (HUB / "DASHBOARD.md").write_text(
        "# Dashboard — auto-generated each run\n\n## Waiting on you (drafts to review + send)\n\n"
        + table + "\n\n_verdict/conf come from the analysis stage (analyze.py): "
        "**confirmed** cleared the multi-model gate, **needs_human** did not, "
        "**unanalyzed** hasn't been through analysis yet. Drafts are staged, never "
        "auto-sent. Review, confirm details, send._\n",
        encoding="utf-8")


def run_cycle(t, state):
    name = t["name"]
    d = WORK / name
    log(f"Target: {name} (priority {t.get('priority')}) -- {t.get('rationale','')}")
    if DRY:
        log(f"[dry-run] would clone {t['repo']}, build, fuzz {FUZZ_SECONDS}s, triage, stage.")
        return
    if not ensure_build(t, d):
        return
    crashes = fuzz(d)
    log(f"{name}: {len(crashes)} raw crashes")
    st = state.setdefault(name, {})
    st["runs"] = st.get("runs", 0) + 1
    st["last_run"] = datetime.now().isoformat(timespec="seconds")
    st["last_crashes"] = len(crashes)
    save_state(state)

    # --- yield brain: record coverage telemetry + escalate on plateau -------
    # Deterministic + stdlib only (no LLM, no network) -> safe in the unattended
    # loop. Fully guarded: any error here is logged and
    # swallowed so it can never break the core fuzz/triage/stage path.
    try:
        import yield_brain as _yb
        import kb as _kbmod
        _kb = _kbmod.open_kb(PIPE / "kb.sqlite3")
        prior = _kb.recent_runs(name, limit=12)
        run_cols, decision, dw, sa = _yb.post_campaign(
            str(d), str(d / "src"), t, prior, len(crashes), FUZZ_SECONDS)
        _kb.upsert_target(name, repo=t.get("repo"), status=t.get("status"), entry=t.get("entry"))
        _kb.record_run(name, **run_cols)
        _kb.close()
        log(f"yield: plateau={run_cols['plateau']} action={decision['action']} "
            f"(strategy {decision.get('strategy')}); dict+{dw} seeds+{sa}")
        if decision["action"] == "escalate":
            log(f"yield: next cycle escalates via {decision.get('afl_cmd', '')}")
        elif decision["action"] == "rotate":
            log(f"yield: {name} looks exhausted after escalation -- consider a fresher target")
    except Exception as e:
        log(f"yield hook skipped (non-fatal): {e}")

    if not crashes:
        log(f"{name}: no crashes this window; will continue next cycle.")
        return
    buckets = triage(d, crashes)
    if buckets:
        stage(t, d, buckets)
        rebuild_dashboard()
    else:
        log(f"{name}: crashes did not reproduce on replay; nothing staged.")


def main():
    log(f"=== orchestrate start (dry_run={DRY}, fuzz={FUZZ_SECONDS}s) ===")
    cfg = load_json(PIPE / "targets.json", {"targets": []})
    state = load_json(STATE, {})
    t = select_target(cfg.get("targets", []), state)
    if not t:
        log("Nothing to run this cycle. Exiting cleanly.")
        return
    try:
        run_cycle(t, state)
    except Exception as e:
        log(f"cycle error ({t.get('name')}): {e}")
    log("=== orchestrate end ===")


if __name__ == "__main__":
    main()
