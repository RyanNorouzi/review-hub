#!/usr/bin/env python3
"""
novelty.py -- "has this bug already been found?" gate.

The single fastest way to burn a maintainer's goodwill (and your own hours) is to
carefully confirm, minimize, and write up a bug that is already a known CVE, an
open issue, or fixed on main. release_check only replays the latest TAG; it can't
see advisories, issue trackers, or fixes that landed after that tag. This module
fills that gap: given an enriched finding, it checks public sources and labels the
finding `new` / `possibly_known` / `known` with the supporting links, so you only
spend effort on genuinely novel bugs.

Engine-agnostic by design: the matcher reasons over generic "records" (an
advisory, an issue, a fix commit), so it works for a web-app or dependency finding
just as well as a native crash -- it's part of the shared brain, not the native
fuzzing engine.

Sources (all BEST-EFFORT; any that fails is skipped, never fatal):
  - OSV.dev            public vuln DB (aggregates GHSA/OSS-Fuzz/...); no auth
  - GitHub issues      repo issue/PR search (via `gh` if present, else REST)
  - GitHub advisories  repo security advisories (GHSA)
  - upstream git log   fix commits touching the crash file in the clone

Privacy: outbound requests carry a generic User-Agent and NEVER the user's email,
name, or any personal data (per the pipeline's rules). Only the open-source target
identity (repo/lib name, crash file, function, CWE) leaves the machine.

stdlib only (urllib). Never sends disclosures, never writes outside the hub.
"""
import json
import os
import re
import subprocess
import urllib.request
import urllib.error

UA = "review-hub-novelty/1.0 (defensive-security-research; contact-in-repo)"

# etype -> vocabulary a human/advisory would use for the same class of bug
_TYPE_TERMS = {
    "heap-buffer-overflow": ["overflow", "out-of-bounds", "oob", "heap", "bounds"],
    "stack-buffer-overflow": ["overflow", "out-of-bounds", "oob", "stack", "bounds"],
    "global-buffer-overflow": ["overflow", "out-of-bounds", "oob", "global", "bounds"],
    "heap-use-after-free": ["use-after-free", "uaf", "use after free", "free"],
    "use-after-poison": ["use-after-free", "uaf", "use after free"],
    "double-free": ["double-free", "double free"],
    "SEGV": ["segv", "segfault", "null", "crash", "null pointer", "null deref"],
    "FPE": ["divide by zero", "fpe", "division"],
    "stack-overflow": ["stack overflow", "recursion", "stack-overflow"],
}
_SEC_TERMS = [
    "overflow", "out-of-bounds", "out of bounds", "oob", "underflow",
    "use-after-free", "use after free", "uaf", "double-free", "double free",
    "heap", "sanitizer", "asan", "segfault", "segv", "crash", "memory",
    "bounds", "vulnerab", "security", "cve", "null deref", "null pointer",
    "integer overflow", "fuzz",
]


# ---------------------------------------------------------------------------
# HTTP (best-effort)
# ---------------------------------------------------------------------------
def _get_json(url, timeout=20):
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode("utf-8", "replace"))


def _post_json(url, payload, timeout=20):
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(url, data=data, method="POST",
                                 headers={"User-Agent": UA, "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode("utf-8", "replace"))


def parse_repo(repo_url):
    """'https://github.com/example/libalpha(.git)' -> ('example','libalpha'). None if not GitHub."""
    m = re.search(r"github\.com[/:]([^/]+)/([^/.\s]+)", repo_url or "")
    return (m.group(1), m.group(2)) if m else (None, None)


# ---------------------------------------------------------------------------
# fetchers -> list of record dicts {source, ref, url, title, text, touches_file}
# ---------------------------------------------------------------------------
def fetch_osv(lib_name, timeout=20):
    """Query OSV.dev. C single-header libs that are fuzzed upstream live under the
    OSS-Fuzz ecosystem keyed by project name. (OSV requires an ecosystem for a
    package query, so a bare-name query is invalid -- we only issue valid ones;
    GitHub advisories/issues cover libs OSV doesn't track.)"""
    recs = []
    tried = []
    for eco, name in (("OSS-Fuzz", lib_name),):
        payload = {"package": {"name": name, "ecosystem": eco}}
        try:
            j = _post_json("https://api.osv.dev/v1/query", payload, timeout)
        except Exception as e:
            tried.append(f"osv({eco}): {type(e).__name__}")
            continue
        for v in (j.get("vulns") or []):
            vid = v.get("id", "")
            recs.append({
                "source": "osv", "ref": vid,
                "url": f"https://osv.dev/vulnerability/{vid}",
                "title": v.get("summary", "") or (v.get("aliases") or [""])[0],
                "text": (v.get("summary", "") + " " + v.get("details", ""))[:2000],
                "touches_file": False,
            })
    return recs, tried


def _gh_available():
    try:
        subprocess.run(["gh", "--version"], capture_output=True, timeout=8)
        return True
    except Exception:
        return False


def fetch_github_issues(owner, repo, terms, timeout=20):
    """Search the repo's issues/PRs for the finding's vocabulary. Prefers the
    authenticated `gh` CLI (higher rate limit); falls back to the public REST
    search API (works unauthenticated, just rate-limited)."""
    recs = []
    q_terms = " ".join(sorted(set(terms))[:6])
    if _gh_available():
        try:
            r = subprocess.run(
                ["gh", "search", "issues", "--repo", f"{owner}/{repo}",
                 q_terms, "--limit", "20", "--json", "number,title,url,state"],
                capture_output=True, text=True, timeout=timeout)
            if r.returncode == 0 and r.stdout.strip():
                for it in json.loads(r.stdout):
                    recs.append({"source": "issue", "ref": str(it.get("number")),
                                 "url": it.get("url"), "title": it.get("title", ""),
                                 "text": it.get("title", ""), "touches_file": False})
                return recs, []
        except Exception as e:
            return recs, [f"gh: {type(e).__name__}"]
    # REST fallback
    import urllib.parse
    q = urllib.parse.quote(f"repo:{owner}/{repo} {q_terms}")
    try:
        j = _get_json(f"https://api.github.com/search/issues?q={q}&per_page=20", timeout)
        for it in (j.get("items") or []):
            recs.append({"source": "issue", "ref": str(it.get("number")),
                         "url": it.get("html_url"), "title": it.get("title", ""),
                         "text": (it.get("title", "") + " " + (it.get("body") or ""))[:1500],
                         "touches_file": False})
        return recs, []
    except Exception as e:
        return recs, [f"gh-rest: {type(e).__name__}"]


def fetch_github_advisories(owner, repo, timeout=20):
    recs = []
    try:
        j = _get_json(f"https://api.github.com/repos/{owner}/{repo}/security-advisories?per_page=30", timeout)
        for a in (j if isinstance(j, list) else []):
            recs.append({"source": "ghsa", "ref": a.get("ghsa_id", ""),
                         "url": a.get("html_url"), "title": a.get("summary", ""),
                         "text": (a.get("summary", "") + " " + (a.get("description") or ""))[:2000],
                         "touches_file": False})
        return recs, []
    except Exception as e:
        return recs, [f"ghsa: {type(e).__name__}"]


def fetch_git_fixes(src_root, crash_file, func, limit=40, timeout=25):
    """Fix commits in the clone that touch the crash file or name the function.
    Best-effort: shallow clones have little history (graceful -> few records)."""
    recs = []
    if not src_root or not os.path.isdir(src_root):
        return recs, ["git: no src"]
    base = os.path.basename(crash_file) if crash_file else None

    def _log(args):
        try:
            r = subprocess.run(["git", "-C", src_root] + args,
                               capture_output=True, text=True, timeout=timeout)
            return r.stdout if r.returncode == 0 else ""
        except Exception:
            return ""

    seen = set()
    cmds = []
    if base:
        cmds.append(["log", "--oneline", "-n", str(limit), "--all", "--", f"*{base}"])
    if func:
        cmds.append(["log", "--oneline", "-n", str(limit), f"-S{func}"])
    cmds.append(["log", "--oneline", "-n", str(limit),
                 "--grep=overflow", "--grep=out-of-bounds", "--grep=use-after-free",
                 "--grep=security", "--grep=crash", "-i", "--all"])
    for args in cmds:
        for line in _log(args).splitlines():
            sha, _, subj = line.partition(" ")
            if not sha or sha in seen:
                continue
            seen.add(sha)
            recs.append({"source": "upstream-commit", "ref": sha, "url": None,
                         "title": subj, "text": subj,
                         "touches_file": bool(base and args[-1] == f"*{base}")})
    return recs, []


# ---------------------------------------------------------------------------
# the pure matcher (unit-tested)
# ---------------------------------------------------------------------------
def _terms_for(finding):
    et = (finding.get("etype") or "").strip()
    terms = list(_TYPE_TERMS.get(et, []))
    func = (finding.get("top_frame") or "").split("::")[-1].split("(")[0].strip()
    if func and len(func) >= 3:
        terms.append(func)
    return [t for t in terms if t]


def _word_in(needle, hay):
    if not needle or not hay:
        return False
    return re.search(r"(?<![A-Za-z0-9_])" + re.escape(needle) + r"(?![A-Za-z0-9_])",
                     hay, re.I) is not None


def score_record(finding, rec):
    """How strongly does one record match this finding? Returns (score, why)."""
    text = ((rec.get("title") or "") + " " + (rec.get("text") or "")).strip()
    tl = text.lower()
    func = (finding.get("top_frame") or "").split("::")[-1].split("(")[0].strip()
    base = os.path.basename(finding.get("top_loc", "").split(":")[0]) if finding.get("top_loc") else ""
    etype = finding.get("etype") or ""

    score, why = 0, []
    fix_context = (rec.get("source") in ("ghsa", "osv", "nvd", "upstream-commit")
                   or any(t in tl for t in _SEC_TERMS))
    if func and len(func) >= 3 and _word_in(func, text):
        score += 3; why.append(f"names function {func}")
    if base and (rec.get("touches_file") or base.lower() in tl):
        score += 2; why.append(f"touches {base}")
    if any(t in tl for t in _TYPE_TERMS.get(etype, [])):
        score += 1; why.append(f"same class ({etype})")
    if not fix_context:
        score = min(score, 1)  # a random mention with no security/fix context is weak
    # an authoritative advisory (GHSA/OSV/NVD) that already pins the function or
    # file is near-certainly the same bug -> nudge it over the 'known' line.
    if rec.get("source") in ("ghsa", "osv", "nvd") and score >= 2:
        score += 1
        why.append("authoritative advisory")
    return score, "; ".join(why)


def assess_novelty(finding, records):
    """Combine records into a verdict. Pure.
    Returns {verdict, refs, rationale, score}.
      known          >=5  (names the function/file in a fix/advisory context)
      possibly_known 2..4 (file/class overlap in a fix/advisory context)
      new            <2   (nothing credible)
    """
    hits = []
    for rec in records or []:
        s, why = score_record(finding, rec)
        if s >= 2:
            hits.append((s, rec, why))
    hits.sort(key=lambda x: -x[0])
    best = hits[0][0] if hits else 0
    verdict = "known" if best >= 5 else ("possibly_known" if best >= 2 else "new")
    refs = [{"source": r["source"], "ref": r.get("ref"), "url": r.get("url"),
             "title": r.get("title"), "score": s, "why": why} for s, r, why in hits[:8]]
    if verdict == "new":
        rationale = "No credible existing advisory, issue, or fix matched this crash site."
    else:
        top = hits[0]
        rationale = (f"{verdict.replace('_', ' ')}: {top[1]['source']} "
                     f"{top[1].get('ref', '')} - {top[2]}.")
    return {"verdict": verdict, "refs": refs, "rationale": rationale, "score": best}


# ---------------------------------------------------------------------------
# orchestration: fetch everything, assess, (optionally) cache to kb
# ---------------------------------------------------------------------------
def check(finding, repo_url, src_root=None, kb=None, online=True):
    """Full novelty check for one finding. Returns the assess_novelty dict plus
    'sources' (what ran) and 'errors' (what was skipped). Caches hits to kb."""
    owner, repo = parse_repo(repo_url)
    lib = repo or finding.get("target")
    terms = _terms_for(finding)
    records, errors, sources = [], [], []

    if online and lib:
        for fn, args in (("osv", (lib,)),):
            recs, errs = fetch_osv(*args)
            records += recs; errors += errs
            if recs is not None:
                sources.append(fn)
    if online and owner and repo:
        for fetch in (lambda: fetch_github_issues(owner, repo, terms),
                      lambda: fetch_github_advisories(owner, repo)):
            recs, errs = fetch()
            records += recs; errors += errs
        sources += ["github-issues", "github-advisories"]
    if src_root:
        base = finding.get("top_loc", "").split(":")[0]
        func = (finding.get("top_frame") or "").split("::")[-1].split("(")[0].strip()
        recs, errs = fetch_git_fixes(src_root, base, func)
        records += recs; errors += errs
        sources.append("git-log")

    result = assess_novelty(finding, records)
    result["sources"] = sources
    result["errors"] = errors
    result["checked"] = bool(records) or (bool(sources) and len(errors) < len(sources))
    # Honesty: "new" means we looked and found nothing; if nothing actually
    # answered, say so rather than implying a clean check.
    if not result["checked"] and result["verdict"] == "new":
        result["verdict"] = "unchecked"
        result["rationale"] = "Not checked (no novelty source responded)."

    if kb is not None and finding.get("sig_hash"):
        kb.upsert_finding(finding["sig_hash"], finding.get("target", lib),
                          novelty=result["verdict"],
                          novelty_refs=json.dumps(result["refs"]))
        for ref in result["refs"]:
            kb.cache_known_bug(finding.get("target", lib), ref["source"], ref.get("ref") or "",
                               url=ref.get("url"), title=ref.get("title"), matched_on=ref.get("why"))
    return result


if __name__ == "__main__":
    import sys

    # ---- unit tests for the pure matcher (offline, deterministic) ----------
    # fictional target/function -- keeps the test honest without naming any real
    # (possibly-unfixed) vulnerable site.
    finding = {
        "sig_hash": "t1", "target": "democodec", "etype": "heap-buffer-overflow",
        "access": "WRITE", "top_frame": "democodec::decode_tile",
        "top_loc": "codec.h:4521",
    }
    known_records = [
        {"source": "ghsa", "ref": "GHSA-abcd", "url": "http://x",
         "title": "Heap buffer overflow in decode_tile when parsing input",
         "text": "An out-of-bounds write in decode_tile...", "touches_file": False},
    ]
    r = assess_novelty(finding, known_records)
    assert r["verdict"] == "known", r            # names function + class + fix context
    maybe = [{"source": "upstream-commit", "ref": "deadbeef", "url": None,
              "title": "Fix bounds check in codec.h", "text": "", "touches_file": True}]
    r2 = assess_novelty(finding, maybe)
    assert r2["verdict"] == "possibly_known", r2  # file + fix context, no func name
    noise = [{"source": "issue", "ref": "12", "url": None,
              "title": "Add CMake option for examples", "text": "", "touches_file": False}]
    r3 = assess_novelty(finding, noise)
    assert r3["verdict"] == "new", r3            # unrelated, no security context
    print("novelty.py matcher unit tests OK")
    print("  known:", r["rationale"])
    print("  possibly:", r2["rationale"])

    # ---- optional live smoke test: OSV only, guarded ----------------------
    if "--live" in sys.argv:
        recs, errs = fetch_osv("libalpha")
        print(f"  live OSV(libalpha): {len(recs)} record(s); errors={errs}")
        for rec in recs[:3]:
            print("   -", rec["ref"], "|", (rec["title"] or "")[:70])
