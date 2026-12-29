#!/usr/bin/env python3
"""
yield_brain.py -- keep the fuzzer FINDING things.

The overnight loop had no idea when a target was tapped out: state.json shows
ufbx / dr_libs / tinyobjloader each fuzzed ~9 times (~54h each) now returning
ZERO crashes, while the orchestrator threw away all of AFL's telemetry
(`>/dev/null 2>&1`) and just kept grinding dead cycles. This module reads that
telemetry, decides when a target has plateaued, and -- instead of re-running the
same dead campaign -- automatically escalates: it builds a format DICTIONARY and
enriches the SEED corpus (the two biggest multipliers for structured-format
fuzzing), then recommends the next AFL command. When a target is genuinely
exhausted even after escalation, it recommends rotating to a fresher target.

Split so the hard logic is pure and unit-testable off synthetic data:
  parse_fuzzer_stats(text)              AFL++ fuzzer_stats -> dict (pure)
  judge_plateau(stats, prior, cfg)      -> (plateaued, reason)       (pure)
  extract_dict_tokens(sources, fmt)     source + curated -> tokens   (pure)
  format_afl_dict(tokens)               tokens -> AFL -x dict text   (pure)
  recommend_next(stats, plateau, hist)  -> next action/strategy      (pure)
The filesystem/live parts (reading out/default/, gathering seeds, writing the
dict) are thin wrappers that call the pure core; they run in WSL where the fuzz
work dir lives.

stdlib only. Never fuzzes destructively, never sends anything.
"""
import json
import os
import re
import time

# ---- defaults (override via analysis_config.json -> "yield") ---------------
DEFAULTS = {
    "plateau_secs_wo_find": 3 * 3600,   # no new coverage for 3h => stalling
    "plateau_cycles_wo_finds": 3,       # AFL finished 3 full queue cycles cold
    "exhausted_zero_crash_runs": 3,     # N consecutive runs with 0 crashes
    "max_dict_tokens": 500,
    "min_token_len": 2,
    "max_token_len": 32,
    "seed_size_cap_kb": 256,
}

# Curated high-value tokens per format. Domain knowledge the fuzzer can't derive
# cheaply on its own: container magics, chunk tags, and keyword vocabulary that
# gate deep parse paths. Keys are matched against the target's seeds_glob/entry.
CURATED = {
    "exr": [b"\x76\x2f\x31\x01", b"channels", b"compression", b"dataWindow",
            b"displayWindow", b"lineOrder", b"pixelAspectRatio", b"tiledesc",
            b"ZIP", b"PIZ", b"PXR24", b"B44", b"B44A", b"DWAA", b"DWAB", b"RLE",
            b"half", b"float", b"uint"],
    "gltf": [b"glTF", b"JSON", b"BIN\x00", b"asset", b"version", b"scenes",
             b"nodes", b"meshes", b"primitives", b"accessors", b"bufferViews",
             b"buffers", b"byteLength", b"byteOffset", b"byteStride",
             b"componentType", b"count", b"min", b"max", b"indices",
             b"attributes", b"POSITION", b"NORMAL", b"TEXCOORD_0", b"material",
             b"images", b"samplers", b"textures", b"data:application/octet-stream"],
    "fbx": [b"Kaydara FBX Binary  \x00\x1a\x00", b"FBXHeaderExtension",
            b"Objects", b"Connections", b"Geometry", b"Model", b"Material",
            b"Vertices", b"PolygonVertexIndex", b"LayerElementNormal"],
    "obj": [b"v ", b"vn ", b"vt ", b"vp ", b"f ", b"l ", b"p ", b"o ", b"g ",
            b"s ", b"mtllib ", b"usemtl ", b"newmtl ", b"Ka ", b"Kd ", b"Ks ",
            b"Ke ", b"Ns ", b"Ni ", b"d ", b"illum ", b"map_Kd ", b"map_Bump ",
            b"-1", b"//", b"1/1/1"],
    "wav": [b"RIFF", b"WAVE", b"fmt ", b"data", b"LIST", b"fact", b"cue ",
            b"bext", b"smpl", b"fLaC", b"ID3", b"\xff\xfb", b"\xff\xf3",
            b"OggS", b"\x00\x01\x00\x00"],  # dr_libs eats wav/flac/mp3
    "aseprite": [b"\xe0\xa5", b"\x11\x00", b"\x04\x20", b"\x05\x20", b"\x07\x20",
                 b"\x16\x20", b"\x18\x20", b"\x19\x20", b"\x22\x20", b"\x26\x20"],
}


def _cfg(cfg):
    out = dict(DEFAULTS)
    out.update((cfg or {}).get("yield", {}) if isinstance(cfg, dict) else {})
    return out


# ---------------------------------------------------------------------------
# 1. parse AFL++ fuzzer_stats
# ---------------------------------------------------------------------------
_NUMERIC = {
    "start_time", "last_update", "run_time", "cycles_done", "cycles_wo_finds",
    "time_wo_finds", "execs_done", "corpus_count", "corpus_favored",
    "pending_favs", "pending_total", "max_depth", "cur_item", "saved_crashes",
    "saved_hangs", "last_find", "last_crash", "last_hang", "edges_found",
    "total_edges", "slowest_exec_ms", "peak_rss_mb", "auto_dict_entries",
}
_FLOAT = {"execs_per_sec", "execs_ps_last_min", "stability", "bitmap_cvg"}


def parse_fuzzer_stats(text):
    """Parse AFL++ fuzzer_stats ('key : value' lines) into a typed dict.
    bitmap_cvg '12.34%' -> 12.34 (float). Unknown keys kept as stripped strings."""
    stats = {}
    for line in (text or "").splitlines():
        if ":" not in line:
            continue
        k, _, v = line.partition(":")
        k, v = k.strip(), v.strip()
        if not k:
            continue
        if k in _NUMERIC:
            try:
                stats[k] = int(v)
            except ValueError:
                try:
                    stats[k] = int(float(v))
                except ValueError:
                    stats[k] = v
        elif k in _FLOAT:
            try:
                stats[k] = float(v.rstrip("%"))
            except ValueError:
                stats[k] = v
        else:
            stats[k] = v
    return stats


def stats_summary(stats, now=None):
    """Derive the fields the rest of the pipeline cares about, robust to a
    missing field. secs_since_find uses last_update (AFL's own clock) so it is
    correct even if the file is read long after the run ended."""
    now = now if now is not None else time.time()
    last_find = stats.get("last_find") or 0
    ref = stats.get("last_update") or now
    secs_since_find = int(ref - last_find) if last_find else None
    return {
        "edges_found": stats.get("edges_found"),
        "total_edges": stats.get("total_edges"),
        "map_density": stats.get("bitmap_cvg"),
        "corpus_count": stats.get("corpus_count"),
        "pending_favs": stats.get("pending_favs"),
        "execs_done": stats.get("execs_done"),
        "exec_per_sec": stats.get("execs_per_sec"),
        "last_find_at": last_find or None,
        "secs_since_find": secs_since_find,
        "time_wo_finds": stats.get("time_wo_finds"),
        "cycles_wo_finds": stats.get("cycles_wo_finds"),
    }


# ---------------------------------------------------------------------------
# 2. plateau judgment
# ---------------------------------------------------------------------------
def judge_plateau(summary, prior_runs, cfg=None):
    """Decide if a target has stopped making progress. Combines AFL's own
    within-run stall signals with our cross-run crash history. Returns
    (plateaued: bool, exhausted: bool, reasons: [str]).

    plateaued  = this campaign stalled (escalation is worth trying)
    exhausted  = stalled AND repeated escalation already failed (rotate away)
    """
    c = _cfg(cfg)
    reasons = []
    pf = summary.get("pending_favs")
    tw = summary.get("time_wo_finds")
    ssf = summary.get("secs_since_find")
    cw = summary.get("cycles_wo_finds")

    no_fav_work = (pf == 0)
    cold_time = max(v for v in (tw, ssf) if v is not None) if (tw is not None or ssf is not None) else None
    long_cold = cold_time is not None and cold_time >= c["plateau_secs_wo_find"]
    many_cold_cycles = cw is not None and cw >= c["plateau_cycles_wo_finds"]

    plateaued = bool((no_fav_work and long_cold) or many_cold_cycles)
    if no_fav_work and long_cold:
        reasons.append(f"no favored work left and no new coverage for "
                       f"{cold_time // 3600}h{(cold_time % 3600) // 60}m")
    if many_cold_cycles:
        reasons.append(f"AFL completed {cw} full queue cycles with no new finds")

    # cross-run corroboration: a string of zero-crash runs is strong evidence
    zero_runs = 0
    for r in prior_runs:
        if (r.get("raw_crashes") or 0) == 0:
            zero_runs += 1
        else:
            break
    if zero_runs:
        reasons.append(f"{zero_runs} prior consecutive run(s) found 0 crashes")

    # exhausted: we've already escalated (dict/cmplog) and STILL plateaued, or
    # the zero-crash streak is long. Rotating is then the rational move.
    escalated_before = any((r.get("strategy") or "baseline") not in ("baseline", None)
                           for r in prior_runs[:c["exhausted_zero_crash_runs"]])
    exhausted = bool(plateaued and (escalated_before or
                     zero_runs >= c["exhausted_zero_crash_runs"]))
    if exhausted:
        reasons.append("escalation already tried or long zero-crash streak -> rotate")
    return plateaued, exhausted, reasons


# ---------------------------------------------------------------------------
# 3. dictionary generation
# ---------------------------------------------------------------------------
def _fmt_hint(target):
    """Map a target (name / seeds_glob / entry) to a curated-format key."""
    blob = " ".join(str(target.get(k, "")) for k in ("name", "seeds_glob", "entry")).lower()
    for key in CURATED:
        if key in blob:
            return key
    # a couple of aliases
    if "gl" in blob and "gltf" not in blob:
        return "gltf"
    if any(x in blob for x in ("wav", "flac", "mp3", "dr_libs", "audio")):
        return "wav"
    if "fbx" in blob:
        return "fbx"
    return None


_STR_LIT = re.compile(rb'"((?:[^"\\\n]|\\.){2,64})"')
_TAG_DEFINE = re.compile(
    r"#\s*define\s+(\w*(?:MAGIC|TAG|CHUNK|TYPE|SIG|FOURCC|ID)\w*)\s+(0x[0-9A-Fa-f]+|\d+)")


def _printable_ratio(b):
    if not b:
        return 0.0
    return sum(1 for x in b if 9 <= x <= 13 or 32 <= x < 127) / len(b)


def extract_dict_tokens(source_texts, fmt_hint=None, cfg=None):
    """Build a de-duplicated token list (list[bytes]) from:
      - curated format tokens (high value, domain knowledge),
      - string literals in the parser source (keywords/tags it compares against),
      - integer #defines whose name looks like a magic/tag/chunk/fourcc.
    `source_texts` is an iterable of (filename, text) for the cloned source.
    Pure: no filesystem access, so it unit-tests on synthetic source strings.
    """
    c = _cfg(cfg)
    seen, tokens = set(), []

    def add(tok):
        if not isinstance(tok, (bytes, bytearray)):
            tok = str(tok).encode("utf-8", "replace")
        tok = bytes(tok)
        if not (c["min_token_len"] <= len(tok) <= c["max_token_len"]):
            return
        if tok in seen:
            return
        seen.add(tok)
        tokens.append(tok)

    for t in CURATED.get(fmt_hint, []):
        add(t)

    for _fn, text in source_texts:
        raw = text if isinstance(text, (bytes, bytearray)) else text.encode("utf-8", "replace")
        for m in _STR_LIT.finditer(raw):
            lit = m.group(1)
            # decode common C escapes so "\x89PNG" etc. becomes the real bytes
            try:
                lit = lit.decode("unicode_escape").encode("latin-1", "replace")
            except Exception:
                pass
            if _printable_ratio(lit) >= 0.6 or len(lit) <= 4:
                add(lit)
            if len(tokens) >= c["max_dict_tokens"]:
                break
        # integer tag/magic #defines -> little- and big-endian byte forms
        if isinstance(text, (bytes, bytearray)):
            text = text.decode("utf-8", "replace")
        for name, val in _TAG_DEFINE.findall(text):
            try:
                n = int(val, 0)
            except ValueError:
                continue
            width = 2 if n <= 0xFFFF else 4
            try:
                add(n.to_bytes(width, "little"))
                add(n.to_bytes(width, "big"))
            except OverflowError:
                pass
        if len(tokens) >= c["max_dict_tokens"]:
            break

    return tokens[: c["max_dict_tokens"]]


def _escape_afl(tok):
    out = []
    for b in tok:
        if b == 0x22:      # "
            out.append('\\"')
        elif b == 0x5C:    # backslash
            out.append("\\\\")
        elif 32 <= b < 127:
            out.append(chr(b))
        else:
            out.append(f"\\x{b:02x}")
    return "".join(out)


def format_afl_dict(tokens):
    """Render tokens in AFL++ -x dictionary format: `name="escaped"` per line."""
    lines = ["# auto-generated by yield_brain.py -- format tokens to break plateaus"]
    for i, tok in enumerate(tokens):
        lines.append(f'tok_{i}="{_escape_afl(tok)}"')
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# 4. escalation / rotation decision
# ---------------------------------------------------------------------------
# The escalation ladder: each rung tried only after the previous plateaus.
LADDER = ["baseline", "dict", "dict+cmplog", "rotate"]


def _next_rung(prior_runs):
    """Highest rung reached in recent history (since the last productive run)."""
    reached = "baseline"
    for r in prior_runs:
        s = (r.get("strategy") or "baseline")
        if s in LADDER and LADDER.index(s) > LADDER.index(reached):
            reached = s
        if (r.get("raw_crashes") or 0) > 0:
            break  # a productive run resets the ladder
    nxt = LADDER[min(LADDER.index(reached) + 1, len(LADDER) - 1)]
    return reached, nxt


def recommend_next(summary, plateaued, exhausted, prior_runs, target, dict_path=None):
    """Decide the next action. Returns a dict the dashboard + orchestrator read."""
    reached, nxt = _next_rung(prior_runs)
    if not plateaued:
        return {"action": "continue", "strategy": reached,
                "reason": "still making progress; keep the current campaign"}
    if exhausted or nxt == "rotate":
        return {"action": "rotate", "strategy": "rotate",
                "reason": "escalation exhausted; move effort to a fresher target"}
    strat = nxt  # dict or dict+cmplog
    afl = _afl_cmd(target, strat, dict_path)
    return {"action": "escalate", "strategy": strat, "afl_cmd": afl,
            "reason": f"plateaued at rung '{reached}' -> escalate to '{strat}'"}


def _afl_cmd(target, strategy, dict_path):
    name = target.get("name", "TARGET")
    base = (f"cd ~/fuzz-pipeline/{name} && AFL_SKIP_CPUFREQ=1 "
            f"AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1 AFL_AUTORESUME=1 afl-fuzz "
            f"-i seeds -o out -m none -t 1000+")
    if dict_path:
        base += f" -x {dict_path}"
    if "cmplog" in strategy:
        base += " -c ./harness_cmplog   # needs a second build with AFL_LLVM_CMPLOG=1"
    return base + " -- ./harness_fuzz"


# ---------------------------------------------------------------------------
# 5. live wrappers (run in WSL, where ~/fuzz-pipeline lives)
# ---------------------------------------------------------------------------
def find_fuzzer_stats(out_dir):
    """Locate fuzzer_stats under an AFL -o dir (handles both -M/default/ and flat)."""
    for cand in ("default/fuzzer_stats", "fuzzer_stats"):
        p = os.path.join(out_dir, cand)
        if os.path.isfile(p):
            return p
    for root, _d, files in os.walk(out_dir):
        if "fuzzer_stats" in files:
            return os.path.join(root, "fuzzer_stats")
    return None


def read_source_texts(src_root, limit_files=400, max_bytes=512 * 1024):
    """Yield (filename, text) for C/C++ source under src_root, bounded."""
    exts = (".c", ".h", ".cc", ".cpp", ".hpp", ".cxx", ".hh")
    out, n = [], 0
    for root, _d, files in os.walk(src_root):
        for fn in files:
            if not fn.endswith(exts):
                continue
            try:
                data = open(os.path.join(root, fn), "rb").read(max_bytes)
            except OSError:
                continue
            out.append((fn, data))
            n += 1
            if n >= limit_files:
                return out
    return out


def gather_seeds(work_dir, src_root, seeds_glob, extra_seed_dirs=(), size_cap_kb=256):
    """Grow the seed corpus for an escalated run. Pulls (1) the repo's own test
    assets matching seeds_glob, (2) inputs AFL already saved as interesting
    (out/*/queue/*), (3) any minimized PoCs. Returns a count of seeds present.
    Live (filesystem) -- the logic of WHAT to pull is simple; the value is doing
    it at all. Idempotent: copies into work_dir/seeds without clobbering."""
    import glob
    import shutil
    seeds = os.path.join(work_dir, "seeds")
    os.makedirs(seeds, exist_ok=True)
    cap = size_cap_kb * 1024
    added = 0

    def take(path, tag):
        nonlocal added
        try:
            if not os.path.isfile(path) or os.path.getsize(path) > cap or os.path.getsize(path) == 0:
                return
        except OSError:
            return
        dst = os.path.join(seeds, f"{tag}_{os.path.basename(path)}")
        if not os.path.exists(dst):
            try:
                shutil.copy2(path, dst)
                added += 1
            except OSError:
                pass

    # (1) repo test assets, searched broadly (tests/, samples/, examples/, data/)
    for pat in {seeds_glob or "*", "*"}:
        for p in glob.glob(os.path.join(src_root, "**", pat), recursive=True):
            take(p, "repo")
    # (2) AFL's own interesting queue entries -> re-seed the escalated run
    for p in glob.glob(os.path.join(work_dir, "out", "**", "queue", "id*"), recursive=True):
        take(p, "queue")
    # (3) extra dirs (e.g. minimized PoCs from the hub inbox)
    for d in extra_seed_dirs:
        for p in glob.glob(os.path.join(d, "**", "*"), recursive=True):
            take(p, "poc")

    if added == 0 and not os.listdir(seeds):
        open(os.path.join(seeds, "seed0"), "wb").write(b"\x00" * 16)
    return added, len(os.listdir(seeds))


def post_campaign(work_dir, src_root, target, prior_runs, raw_crashes,
                  fuzz_seconds=None, cfg=None):
    """Called by the orchestrator right after a campaign. Reads AFL telemetry,
    judges plateau against prior runs, and -- if plateaued -- builds a dictionary
    from the parser source + curated tokens and enriches the seed corpus, so the
    NEXT cycle escalates instead of repeating a dead run. Returns
    (run_cols, decision, dict_tokens_written, seeds_added). stdlib only; never
    raises for a missing file (degrades to 'telemetry pending')."""
    out_dir = os.path.join(work_dir, "out")
    stats = {}
    fs = find_fuzzer_stats(out_dir) if os.path.isdir(out_dir) else None
    if fs:
        try:
            stats = parse_fuzzer_stats(open(fs, encoding="utf-8", errors="replace").read())
        except OSError:
            stats = {}
    summ = stats_summary(stats)

    # what did THIS run actually use? (a dict written by a prior cycle is active)
    dict_path = os.path.join(work_dir, "afl.dict")
    strategy_used = "dict" if os.path.exists(dict_path) else "baseline"

    # cross-run zero-crash streak strengthens the within-run plateau signal
    zero = 0
    for r in prior_runs:
        if (r.get("raw_crashes") or 0) == 0:
            zero += 1
        else:
            break
    plat, exh, why = judge_plateau(summ, prior_runs, cfg)
    if raw_crashes == 0 and (zero + 1) >= 2 and not plat:
        plat = True
        why.append(f"{zero + 1} consecutive run(s) with 0 crashes")
        exh = exh or (zero + 1) >= _cfg(cfg)["exhausted_zero_crash_runs"]

    decision = recommend_next(summ, plat, exh, prior_runs, target,
                              dict_path=dict_path if os.path.exists(dict_path) else None)

    dict_written, seeds_added = 0, 0
    if decision["action"] == "escalate":
        toks = []
        if src_root and os.path.isdir(src_root):
            toks = extract_dict_tokens(read_source_texts(src_root), _fmt_hint(target), cfg)
        if toks:
            try:
                open(dict_path, "w", encoding="utf-8").write(format_afl_dict(toks))
                dict_written = len(toks)
            except OSError:
                pass
        try:
            seeds_added, _tot = gather_seeds(work_dir, src_root, target.get("seeds_glob"),
                                             size_cap_kb=_cfg(cfg)["seed_size_cap_kb"])
        except Exception:
            pass
        decision["afl_cmd"] = _afl_cmd(target, decision["strategy"],
                                       dict_path if dict_written else None)

    run_cols = {
        "engine": "native", "fuzz_seconds": fuzz_seconds, "raw_crashes": raw_crashes,
        "edges_found": summ["edges_found"], "map_density": summ["map_density"],
        "corpus_count": summ["corpus_count"], "pending_favs": summ["pending_favs"],
        "execs_done": summ["execs_done"], "exec_per_sec": summ["exec_per_sec"],
        "last_find_at": summ["last_find_at"], "secs_since_find": summ["secs_since_find"],
        "plateau": 1 if plat else 0, "strategy": strategy_used, "note": "; ".join(why)[:300],
    }
    return run_cols, decision, dict_written, seeds_added


if __name__ == "__main__":
    # ---- unit tests on synthetic data (no WSL / no AFL needed) -------------
    SAMPLE = """start_time        : 1700000000
last_update       : 1700050000
run_time          : 50000
cycles_done       : 40
cycles_wo_finds   : 7
time_wo_finds     : 20000
execs_done        : 900000000
execs_per_sec     : 1800.00
corpus_count      : 512
pending_favs      : 0
bitmap_cvg        : 9.87%
edges_found       : 1234
total_edges       : 50000
saved_crashes     : 0
last_find         : 1700020000
"""
    s = parse_fuzzer_stats(SAMPLE)
    assert s["pending_favs"] == 0 and s["cycles_wo_finds"] == 7
    assert s["bitmap_cvg"] == 9.87 and s["edges_found"] == 1234
    summ = stats_summary(s)
    assert summ["secs_since_find"] == 30000, summ["secs_since_find"]
    plat, exh, why = judge_plateau(summ, prior_runs=[{"raw_crashes": 0, "strategy": "baseline"}] * 4)
    assert plat and exh, (plat, exh, why)

    src = [("tiny_obj_loader.h",
            'if (token == "mtllib") {} else if (prefix=="newmtl"){}\n'
            '#define OBJ_MAGIC_TAG 0x4F424A00\n')]
    toks = extract_dict_tokens(src, fmt_hint="obj")
    assert b"mtllib " in toks          # curated
    assert b"newmtl" in toks           # from source literal
    assert any(t == (0x4F424A00).to_bytes(4, "big") for t in toks)  # #define tag
    d = format_afl_dict(toks[:5])
    assert d.startswith("#") and 'tok_0="' in d

    rec = recommend_next(summ, True, False,
                         prior_runs=[{"raw_crashes": 0, "strategy": "baseline"}],
                         target={"name": "tinyobjloader", "seeds_glob": "*.obj"},
                         dict_path="/tmp/obj.dict")
    assert rec["action"] == "escalate" and rec["strategy"] == "dict", rec
    rec2 = recommend_next(summ, True, True, prior_runs=[], target={"name": "x"})
    assert rec2["action"] == "rotate", rec2
    # ---- post_campaign integration test (temp work dir, real file layout) --
    import tempfile
    wd = tempfile.mkdtemp(prefix="yb_")
    os.makedirs(os.path.join(wd, "out", "default"))
    open(os.path.join(wd, "out", "default", "fuzzer_stats"), "w").write(SAMPLE)
    srcd = os.path.join(wd, "src")
    os.makedirs(srcd)
    open(os.path.join(srcd, "tiny_obj_loader.h"), "w").write(
        'if (tok=="mtllib"){} else if(p=="newmtl"){}\n#define OBJ_CHUNK_TAG 0x4F424A00\n')
    rc, dec, dw, sa = post_campaign(
        wd, srcd, {"name": "tinyobjloader", "seeds_glob": "*.obj"},
        prior_runs=[{"raw_crashes": 0, "strategy": "baseline"}], raw_crashes=0,
        fuzz_seconds=21600)
    assert dec["action"] == "escalate" and dw > 0, (dec, dw)
    assert os.path.exists(os.path.join(wd, "afl.dict"))
    # this run USED baseline (no prior dict) but WROTE a dict -> next run escalates
    assert rc["plateau"] == 1 and rc["strategy"] == "baseline", rc
    assert dec["strategy"] == "dict", dec
    print("yield_brain.py unit tests OK")
    print("  sample plateau reasons:", "; ".join(why))
    print("  sample escalate cmd:", rec["afl_cmd"])
    print(f"  post_campaign: wrote {dw}-token dict, +{sa} seeds, strategy={rc['strategy']}")
