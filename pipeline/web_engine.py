#!/usr/bin/env python3
"""
web_engine.py -- a WEB-APP finder that feeds the same brain (KB/novelty/worklist).

Proof that the pipeline is multi-engine: the native AFL/ASan engine finds memory
bugs in C/C++ parsers; this engine finds web-app issues (injection, misconfig,
exposed panels, known-CVE fingerprints) by wrapping an established scanner
(nuclei), and emits findings into the SAME kb.findings schema with engine='web',
so novelty + worklist + the draft-only disclosure flow all work unchanged.

!!! LEGAL / SAFETY BOUNDARY -- enforced in code, not just docs !!!
Scanning a web server sends live traffic to it. Doing that to a system you do not
own, without explicit authorization, is illegal (CFAA etc.). So scan() REFUSES any
target that is not either:
  - a local dev host (localhost / 127.0.0.1 / [::1] / *.localhost / *.test), or
  - a host you listed as authorized (passed in, or in pipeline/web_scope.allow).
There is no flag to disable this gate. This engine never runs destructive/active
exploitation; it is a finder, and like the rest of the pipeline it only drafts --
it never discloses on its own.

Pure, unit-tested core: is_authorized_target(url, allow), parse_nuclei(lines).
stdlib only. The actual scan shells out to `nuclei` if installed (guarded).
"""
import argparse
import hashlib
import json
import os
import shutil
import subprocess
import urllib.parse

LOCAL_SUFFIXES = (".localhost", ".test")
LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1", "[::1]"}
SCOPE_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "web_scope.allow")

# nuclei severities -> the pipeline's high/medium/low buckets
_SEV_MAP = {"critical": "high", "high": "high", "medium": "medium",
            "low": "low", "info": "low", "unknown": "low"}


def _host(url):
    if "://" not in url:
        url = "http://" + url
    return (urllib.parse.urlparse(url).hostname or "").lower()


def load_scope_allow(path=SCOPE_FILE):
    """Hosts the operator has explicitly authorized (one per line; # comments)."""
    out = set()
    if os.path.isfile(path):
        for line in open(path, encoding="utf-8", errors="replace"):
            line = line.split("#", 1)[0].strip().lower()
            if line:
                out.add(line)
    return out


def is_authorized_target(url, allow=()):
    """THE gate. True only for local dev hosts or explicitly-authorized hosts.
    Pure + conservative: anything it can't positively clear is refused."""
    host = _host(url)
    if not host:
        return False, "no host in URL"
    if host in LOCAL_HOSTS or any(host.endswith(s) for s in LOCAL_SUFFIXES):
        return True, f"local dev host ({host})"
    allowset = set(a.lower() for a in allow) | load_scope_allow()
    if host in allowset:
        return True, f"explicitly authorized ({host})"
    return False, (f"host '{host}' is not a local dev host and not in the authorized "
                   f"allowlist; refusing to scan a system you may not own")


def parse_nuclei(jsonl_text, package=None):
    """Map nuclei JSONL output -> KB finding dicts (engine='web'). Pure."""
    findings = []
    for line in (jsonl_text or "").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            o = json.loads(line)
        except json.JSONDecodeError:
            continue
        info = o.get("info", {}) or {}
        tid = o.get("template-id") or o.get("templateID") or "unknown"
        matched = o.get("matched-at") or o.get("matched") or o.get("host") or ""
        cls = info.get("classification") or {}
        cwes = cls.get("cwe-id") or cls.get("cwe") or []
        cwe = (cwes[0] if isinstance(cwes, list) and cwes else (cwes or None))
        cves = cls.get("cve-id") or cls.get("cve") or []
        cve = (cves[0] if isinstance(cves, list) and cves else (cves or None))
        sev = _SEV_MAP.get(str(info.get("severity", "")).lower(), "low")
        sig = hashlib.sha1(f"{tid}|{matched}".encode()).hexdigest()[:12]
        findings.append({
            "sig_hash": sig, "engine": "web",
            "etype": tid, "access": o.get("type") or "",
            "top_frame": info.get("name") or tid, "top_loc": matched,
            "cwe": (cwe.upper() if isinstance(cwe, str) else None),
            "severity": sev, "dos_only": 0, "repro_rate": 1.0,
            "verdict": "needs_human", "cve": (cve if isinstance(cve, str) else None),
            "package": package, "notes": info.get("name"),
        })
    return findings


def scan(url, target_name=None, kb=None, allow=(), extra_nuclei_args=None, timeout=1800):
    """Gate -> run nuclei -> parse -> (optionally) upsert to KB. Refuses any target
    that is not local/authorized. Returns {ok, reason|findings, ...}."""
    ok, why = is_authorized_target(url, allow)
    if not ok:
        return {"ok": False, "refused": True, "reason": why, "findings": []}
    if not shutil.which("nuclei"):
        return {"ok": False, "reason": "nuclei not installed (install ProjectDiscovery nuclei)",
                "authorized": why, "findings": []}
    name = target_name or _host(url)
    cmd = ["nuclei", "-u", url, "-jsonl", "-silent",
           "-severity", "low,medium,high,critical"] + (extra_nuclei_args or [])
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except Exception as e:
        return {"ok": False, "reason": f"nuclei run failed: {type(e).__name__}: {e}",
                "findings": []}
    findings = parse_nuclei(r.stdout, package=f"web__{name}")
    if kb is not None:
        kb.upsert_target(name, repo=url, status="scanned", entry=url, engine="web")
        for f in findings:
            kb.upsert_finding(f["sig_hash"], name, **{k: v for k, v in f.items()
                                                      if k not in ("sig_hash",)})
    return {"ok": True, "authorized": why, "findings": findings,
            "count": len(findings)}


def main():
    ap = argparse.ArgumentParser(description="web-app engine (authorized targets only)")
    ap.add_argument("url")
    ap.add_argument("--name")
    ap.add_argument("--allow", action="append", default=[], help="authorize a host for this run")
    args = ap.parse_args()
    res = scan(args.url, args.name, allow=args.allow)
    if res.get("refused"):
        print(f"[web_engine] REFUSED: {res['reason']}")
        return
    if not res["ok"]:
        print(f"[web_engine] {res['reason']}")
        return
    print(f"[web_engine] authorized: {res['authorized']}; {res['count']} finding(s)")
    for f in res["findings"][:20]:
        print(f"  [{f['severity']}] {f['etype']} @ {f['top_loc']} ({f['cwe'] or '-'})")


if __name__ == "__main__":
    import sys
    if len(sys.argv) > 1 and sys.argv[1] not in ("--test", "-t"):
        main()
    else:
        # ---- unit tests (pure, offline) ------------------------------------
        # scope gate
        assert is_authorized_target("http://localhost:3000/app")[0]
        assert is_authorized_target("https://myapp.test/")[0]
        assert is_authorized_target("http://127.0.0.1:8080")[0]
        ok, why = is_authorized_target("https://example.com")
        assert not ok, why                                   # third-party refused
        assert is_authorized_target("https://example.com", allow=["example.com"])[0]
        # nuclei parsing
        sample = json.dumps({
            "template-id": "git-config", "type": "http",
            "matched-at": "http://localhost:3000/.git/config",
            "info": {"name": "Exposed .git/config", "severity": "medium",
                     "classification": {"cwe-id": ["CWE-200"], "cve-id": []}},
        }) + "\n" + json.dumps({
            "template-id": "sqli-error", "type": "http",
            "matched-at": "http://localhost:3000/item?id=1",
            "info": {"name": "SQL injection", "severity": "critical",
                     "classification": {"cwe-id": ["CWE-89"], "cve-id": ["CVE-2024-9999"]}},
        })
        fs = parse_nuclei(sample, package="web__local")
        assert len(fs) == 2
        sqli = [f for f in fs if f["etype"] == "sqli-error"][0]
        assert sqli["severity"] == "high" and sqli["cwe"] == "CWE-89"  # critical->high
        assert sqli["cve"] == "CVE-2024-9999" and sqli["engine"] == "web"
        git = [f for f in fs if f["etype"] == "git-config"][0]
        assert git["severity"] == "medium" and git["cwe"] == "CWE-200"
        # a refused scan never touches the network
        r = scan("https://example.com")
        assert r["refused"] and not r["ok"]
        print("web_engine.py unit tests OK")
        print("  gate: localhost/.test allowed, third-party refused unless authorized")
        print("  parsed", len(fs), "web findings -> engine='web' into the same schema")
