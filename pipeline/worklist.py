#!/usr/bin/env python3
"""
worklist.py -- one ranked "do this first" list across every run and target.

Before this, the dashboard showed isolated packages and you had to eyeball which
mattered; the modguard study stalled at 8/153 reviews for exactly this reason --
no prioritization. This turns the persistent findings DB into a single ordered
worklist so the highest-value, most-actionable, genuinely-novel finding is always
line 1, and known/disclosed/noise sinks to the bottom. It is the human-facing
spoon-feed layer of the brain.

Engine-agnostic: it ranks any finding in the KB (native crash, web vuln, ...),
since score + action are derived from generic fields.

Pure, unit-tested core:
  score_finding(f, weights)   -> number (higher = do sooner)
  derive_action(f)            -> the one next step for this finding
  rank(findings)              -> sorted, action-annotated list
  render(findings)            -> WORKLIST.md text
"""
import json
import os

# Scoring weights. Tuned so: a confirmed, novel, reliably-reproducing memory
# corruption tops the list; a known-upstream or already-disclosed finding sinks.
SEV_W = {"high": 40, "medium": 20, "low": 8, None: 15, "": 15}
NOV_W = {"new": 25, "unchecked": 15, None: 15, "possibly_known": 8, "known": -40}
VERDICT_W = {"confirmed": 10, "needs_human": 0, "unanalyzed": 0, None: 0}


_CWE_HIGH = {"CWE-787", "CWE-121", "CWE-122", "CWE-124", "CWE-415", "CWE-416", "CWE-562", "CWE-134"}
_CWE_MED = {"CWE-125", "CWE-824", "CWE-476", "CWE-369", "CWE-674", "CWE-190", "CWE-908"}
_CWE_LABEL = {
    "CWE-787": "out-of-bounds-write", "CWE-125": "out-of-bounds-read",
    "CWE-122": "heap-buffer-overflow", "CWE-121": "stack-buffer-overflow",
    "CWE-416": "heap-use-after-free", "CWE-415": "double-free",
    "CWE-908": "uninitialized-use", "CWE-824": "wild-pointer-deref",
    "CWE-476": "null-deref", "CWE-369": "divide-by-zero",
}


def _sev_key(f):
    # severity may be "heap-buffer-overflow/WRITE CWE-787 (high)", "high", or prose;
    # fall back to inferring the level from the CWE.
    s = (f.get("severity") or "").lower()
    for level in ("high", "medium", "low"):
        if level in s:
            return level
    cwe = (f.get("cwe") or "").upper()
    if cwe in _CWE_HIGH:
        return "high"
    if cwe in _CWE_MED:
        return "medium"
    return None


def parse_repro(v):
    """'37/37' -> 1.0, '3/5' -> 0.6, 0.8 -> 0.8, junk -> None."""
    if isinstance(v, (int, float)):
        return float(v)
    if isinstance(v, str):
        if "/" in v:
            a, _, b = v.partition("/")
            try:
                return round(int(a) / int(b), 2) if int(b) else None
            except ValueError:
                return None
        try:
            return float(v)
        except ValueError:
            return None
    return None


def parse_class(prose, cwe):
    """Infer (etype_label, access) from human severity prose + CWE."""
    p = (prose or "").lower()
    access = "WRITE" if "write" in p else ("READ" if "read" in p else "")
    etype = None
    if "heap" in p and ("overflow" in p or "oob" in p or "out-of-bounds" in p or "out of bounds" in p):
        etype = "heap-buffer-overflow"
    elif "stack" in p and "overflow" in p:
        etype = "stack-buffer-overflow"
    elif "use-after-free" in p or "uaf" in p or "use after free" in p:
        etype = "heap-use-after-free"
    elif "double" in p and "free" in p:
        etype = "double-free"
    if etype is None:
        etype = _CWE_LABEL.get((cwe or "").upper())
    return etype, access


def score_finding(f, weights=None):
    """Composite priority score (higher = work on sooner). Pure."""
    w = weights or {}
    sev = SEV_W.get(_sev_key(f), 15)
    nov = NOV_W.get(f.get("novelty"), 15)
    repro = float(f.get("repro_rate") or 0) * 15
    conf = float(f.get("confidence") or 0) * 15
    corruption_bonus = 0 if f.get("dos_only") else 5
    verdict = VERDICT_W.get(f.get("verdict"), 0)
    recurrence = min(int(f.get("times_seen") or 1) - 1, 5)  # keeps reappearing => real
    score = sev + nov + repro + conf + corruption_bonus + verdict + recurrence
    score += float(w.get("fanout_bonus", 0))  # reserved: apps-embedding-this-lib map
    if f.get("disclosed"):
        score *= 0.1  # done; keep visible but at the bottom
    return round(score, 1)


def derive_action(f):
    """The single next step for this finding. Pure."""
    if f.get("verdict") == "reject":
        return "DROP: judged not a real bug"
    if f.get("disclosed"):
        return "DONE: disclosed" + (f" ({f.get('cve')})" if f.get("cve") else "")
    if f.get("novelty") == "known":
        return "SKIP: already known upstream (see refs)"
    if f.get("novelty") == "possibly_known":
        return "CHECK refs first, then confirm"
    if f.get("verdict") == "confirmed":
        return "DISCLOSE: review staged draft and send"
    return "CONFIRM: needs human review"


def rank(findings, weights=None, include_rejected=False):
    out = []
    for f in findings:
        if not include_rejected and f.get("verdict") == "reject":
            continue
        g = dict(f)
        g["_score"] = score_finding(f, weights)
        g["_action"] = derive_action(f)
        out.append(g)
    out.sort(key=lambda x: -x["_score"])
    return out


def _short_class(f):
    et = f.get("etype") or "?"
    acc = f.get("access") or ""
    cwe = f.get("cwe") or ""
    return f"{et}{(' ' + acc) if acc else ''} {cwe}".strip()


def render(ranked):
    """Render WORKLIST.md. First actionable row is the thing to do next."""
    lines = [
        "# Worklist - one ranked queue across all runs",
        "",
        "_Highest-value, most-actionable, genuinely-novel finding first. Score blends "
        "severity, novelty, reproducibility, review confidence, and recurrence; known "
        "/ disclosed items sink._",
        "",
    ]
    actionable = [r for r in ranked if not r.get("disclosed")
                  and r.get("novelty") != "known" and r.get("verdict") != "reject"]
    if actionable:
        top = actionable[0]
        lines += [
            f"## >> Do next",
            f"**{top.get('target')}** - {_short_class(top)} "
            f"(repro {float(top.get('repro_rate') or 0):.2f}, "
            f"novelty {top.get('novelty') or 'unchecked'}) -> **{top['_action']}**",
            f"Package: `{top.get('package') or '-'}`",
            "",
        ]
    lines += [
        "| # | score | target | class / CWE | sev | repro | conf | novelty | seen | action | package |",
        "|---|-------|--------|-------------|-----|-------|------|---------|------|--------|---------|",
    ]
    for i, r in enumerate(ranked, 1):
        conf = r.get("confidence")
        conf_s = f"{float(conf):.2f}" if conf is not None else "-"
        rr = r.get("repro_rate")
        rr_s = f"{float(rr):.2f}" if rr is not None else "-"
        lines.append(
            f"| {i} | {r['_score']} | {r.get('target','?')} | {_short_class(r)} | "
            f"{_sev_key(r) or '?'} | {rr_s} | {conf_s} | "
            f"{r.get('novelty') or 'unchecked'} | {r.get('times_seen') or 1} | "
            f"{r['_action']} | `{r.get('package') or '-'}` |"
        )
    if not ranked:
        lines.append("| _(no findings yet)_ | | | | | | | | | | |")
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# backfill: pull findings that predate this system out of existing packages
# ---------------------------------------------------------------------------
def ingest_meta(kb, package, meta, disclosed=None):
    """Create/refresh one representative finding in the KB from a draft meta.json
    (used to backfill older targets etc. so the worklist isn't empty on day 1).
    Keyed by a stable pseudo-signature from target+cwe so re-ingest is idempotent.
    Reads the hub's real disclosure schema: status=='disclosed'/disclosed_date."""
    import hashlib
    target = meta.get("target") or package.split("__", 1)[-1]
    cwe = (meta.get("cwe") or "").upper()
    sig = f"pkg:{target}:{cwe or meta.get('severity','')}"
    sig_hash = hashlib.sha1(sig.encode()).hexdigest()[:12]

    if disclosed is None:
        disclosed = (meta.get("status") == "disclosed"
                     or bool(meta.get("disclosed_date"))
                     or bool(meta.get("disclosed")))
    etype, access = parse_class(meta.get("severity", ""), cwe)
    kb.upsert_finding(
        sig_hash, target, engine="native",
        etype=etype, access=access or None,
        cwe=cwe or None,
        severity=_sev_key({"severity": meta.get("severity"), "cwe": cwe}),
        verdict=meta.get("verdict"),
        confidence=meta.get("confidence"),
        repro_rate=parse_repro(meta.get("repro")),
        novelty=meta.get("novelty"),
        disclosed=1 if disclosed else 0,
        disclosure_date=meta.get("disclosed_date"),
        cve=meta.get("cve"),
        package=package,
        notes=meta.get("severity"),  # keep the human prose for reference
    )
    return sig_hash


if __name__ == "__main__":
    # ---- unit tests (pure, offline) ----------------------------------------
    findings = [
        {"target": "libalpha", "etype": "heap-buffer-overflow", "access": "WRITE",
         "cwe": "CWE-787", "severity": "high", "dos_only": 0, "repro_rate": 1.0,
         "confidence": 0.9, "verdict": "confirmed", "novelty": "new", "times_seen": 2,
         "package": "2026-11-23__libalpha"},
        {"target": "libbeta", "etype": "SEGV", "cwe": "CWE-824", "severity": "medium",
         "dos_only": 1, "repro_rate": 1.0, "confidence": 0.8, "verdict": "confirmed",
         "novelty": "new", "times_seen": 1, "package": "2026-11-27__libbeta"},
        {"target": "ufbx", "etype": "heap-buffer-overflow", "access": "READ",
         "cwe": "CWE-125", "severity": "medium", "dos_only": 0, "repro_rate": 0.6,
         "confidence": 0.5, "verdict": "needs_human", "novelty": "possibly_known",
         "times_seen": 1},
        {"target": "oldbug", "severity": "high", "repro_rate": 1.0, "verdict": "confirmed",
         "novelty": "known", "dos_only": 0},          # known -> should sink
        {"target": "sent", "severity": "high", "repro_rate": 1.0, "verdict": "confirmed",
         "novelty": "new", "dos_only": 0, "disclosed": 1, "cve": "CVE-2026-0001"},  # done
    ]
    r = rank(findings)
    assert r[0]["target"] == "libalpha", [x["target"] for x in r]   # confirmed+novel+high+corruption tops
    names = [x["target"] for x in r]
    assert names.index("oldbug") > names.index("ufbx"), names        # known sinks below possibly_known
    assert names[-1] in ("oldbug", "sent"), names                    # known/disclosed at the bottom
    assert derive_action(findings[0]) == "DISCLOSE: review staged draft and send"
    assert derive_action(findings[3]).startswith("SKIP")
    assert derive_action(findings[4]).startswith("DONE")
    md = render(r)
    assert "Do next" in md and "libalpha" in md
    print("worklist.py unit tests OK")
    print()
    print(md)
