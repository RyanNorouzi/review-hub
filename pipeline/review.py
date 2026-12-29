#!/usr/bin/env python3
"""
Multi-model review ensemble. Given a deterministically-enriched finding (ASan
report + minimized PoC + source context), it runs:

  proposer  -> first root-cause + candidate patch + CWE + self-confidence
  reviewers -> each INDEPENDENTLY + adversarially critiques the proposal:
               is the root cause actually supported by the evidence? does the
               patch overfit or risk regressions? (cross-vendor disagreement is
               the signal we want)
  judge     -> reconciles proposer + all reviews into a verdict + confidence

The whole point is to catch a hallucinated root cause BEFORE it reaches a
maintainer. Backends that are unavailable are skipped and recorded; if too few
succeed the caller keeps the finding as 'needs_human'. This module never sends
anything -- it returns a structured verdict.

Framing is strictly defensive: root-cause-to-fix. We never ask for or produce
exploitation steps.
"""
import json, re

import backends

SYS_PROPOSER = (
    "You are a careful memory-safety engineer doing DEFENSIVE root-cause analysis "
    "of a fuzzer-found crash in an open-source C/C++ parser, so it can be fixed and "
    "reported responsibly. Do not write or describe any exploit. Reason strictly "
    "from the ASan report, the minimized input, and the source shown. If the "
    "evidence is insufficient, say so and lower your confidence. Reply with ONLY a "
    "JSON object, no prose outside it."
)
SYS_REVIEWER = (
    "You are an adversarial reviewer of another engineer's crash analysis. Your job "
    "is to find where they are WRONG or unsupported: does the stated root cause "
    "actually follow from the ASan report and the source, or is it a guess? Would "
    "the proposed patch fix it without overfitting to this one input or regressing "
    "valid files? Be skeptical. Reply with ONLY a JSON object, no prose outside it."
)
SYS_JUDGE = (
    "You are the senior reconciler. Given a proposed root-cause analysis and several "
    "independent reviews, decide whether the finding is solid enough to disclose to "
    "the maintainer. Weigh disagreement honestly; do not rubber-stamp. Reply with "
    "ONLY a JSON object, no prose outside it."
)


def _finding_block(f):
    return (
        f"TARGET: {f['target']}\n"
        f"DETERMINISTIC CLASSIFICATION: {json.dumps(f['classification'])}\n"
        f"REPRODUCIBILITY: {f['repro_rate']:.2f} over {f['repro_runs']} runs\n"
        f"MINIMIZED POC ({f['poc_len']} bytes):\n{f['poc_text']}\n\n"
        f"ASAN REPORT (truncated):\n{f['asan'][:4000]}\n\n"
        f"SOURCE CONTEXT:\n{f['source'][:12000]}\n"
    )


def _loads(s):
    """json.loads tolerant of the two mistakes models make most: literal control
    chars inside strings (strict=False) and trailing commas before } or ]."""
    try:
        return json.loads(s, strict=False)
    except json.JSONDecodeError:
        return json.loads(re.sub(r",\s*([}\]])", r"\1", s), strict=False)


def _balance(s):
    """Scan a candidate string with awareness of JSON string literals (so braces
    and quotes inside values don't miscount). Returns (end_index_of_matching_close
    or -1 if truncated, in_string_at_end, open_depth_at_end)."""
    depth = 0
    in_str = False
    esc = False
    for i, ch in enumerate(s):
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return i, False, 0
    return -1, in_str, depth


def extract_json(text):
    if not text:
        raise ValueError("empty response")
    # Prefer a fenced block, greedy so it spans nested braces.
    m = re.search(r"```(?:json)?\s*(\{.*\})\s*```", text, re.S)
    if m:
        candidate = m.group(1)
    else:
        s = text.find("{")
        if s < 0:
            raise ValueError("no json object in response")
        candidate = text[s:]
    end, in_str, depth = _balance(candidate)
    if end >= 0:
        return _loads(candidate[:end + 1])
    # Truncated (never closed): salvage by closing an open string / braces, and if
    # that still fails, drop the trailing partial field and re-close.
    salvage = candidate + ('"' if in_str else "") + "}" * max(depth, 0)
    try:
        return _loads(salvage)
    except Exception:
        cut = candidate.rfind(",")
        if cut > 0:
            head = candidate[:cut]
            _, in_str2, depth2 = _balance(head)
            head += ('"' if in_str2 else "") + "}" * max(depth2, 0)
            return _loads(head)
        raise ValueError("unbalanced json")


_PERMANENT = ("401", "403", "insufficient_quota", "not set", "no backend config", "unknown backend")


def _ask(cfg, spec, system, user, limits, permit_paid=True):
    if spec.get("backend") in ("anthropic", "openai") and not permit_paid:
        return {"ok": False, "spec": spec, "reason": "paid backend disabled (pass --live)"}
    tries = max(1, int(limits.get("model_retries", 1)) + 1)
    last = None
    for _ in range(tries):
        try:
            raw = backends.call(cfg, spec, system, user,
                                max_tokens=limits.get("model_max_tokens", 2000),
                                timeout=limits.get("model_timeout_s", 120))
            return {"ok": True, "spec": spec, "json": extract_json(raw), "raw": raw[:4000]}
        except backends.ManualBackend:
            return {"ok": False, "spec": spec, "reason": "manual"}
        except Exception as e:
            last = f"{type(e).__name__}: {e}"
            # Don't burn a retry on failures that won't change (auth, quota, config).
            if any(tok in str(e) for tok in _PERMANENT):
                break
    return {"ok": False, "spec": spec, "reason": last}


def run(cfg, finding, limits, permit_paid=True):
    """Returns the full review record + aggregated verdict. `finding` is the dict
    assembled by analyze.py. permit_paid=False blocks anthropic/openai calls (local
    still runs), so a --review without --live can't spend money."""
    ens = cfg["ensemble"]
    gate = cfg["gate"]
    block = _finding_block(finding)

    proposer_prompt = (
        "Analyze this crash. JSON schema:\n"
        '{"root_cause": str, "cwe": str, "severity": "high|medium|low", '
        '"patch": str (unified diff or precise description), '
        '"regression_risk": str, "confidence": 0..1, "evidence": str}\n\n' + block
    )
    prop = _ask(cfg, ens["proposer"], SYS_PROPOSER, proposer_prompt, limits, permit_paid)

    reviews = []
    if prop["ok"]:
        prop_json = json.dumps(prop["json"])
        rprompt = (
            "Here is the proposed analysis to critique:\n" + prop_json +
            "\n\nAnd the underlying evidence:\n" + block +
            '\n\nReply JSON schema:\n{"agree_root_cause": bool, '
            '"supported_by_evidence": bool, "patch_sound": bool, '
            '"overfit_or_regression_risk": str, "issues": [str], '
            '"confidence": 0..1, "notes": str}'
        )
        for rspec in ens.get("reviewers", []):
            reviews.append(_ask(cfg, rspec, SYS_REVIEWER, rprompt, limits, permit_paid))

    judge = None
    if prop["ok"]:
        ok_reviews = [r for r in reviews if r["ok"]]
        jprompt = (
            "PROPOSED ANALYSIS:\n" + json.dumps(prop["json"]) +
            "\n\nREVIEWS:\n" + json.dumps([r["json"] for r in ok_reviews]) +
            "\n\nEVIDENCE:\n" + block +
            '\n\nReply JSON schema:\n{"verdict": "confirmed|needs_human|reject", '
            '"root_cause": str, "cwe": str, "severity": "high|medium|low", '
            '"patch": str, "confidence": 0..1, "rationale": str, '
            '"disclosure_ready": bool}'
        )
        judge = _ask(cfg, ens["judge"], SYS_JUDGE, jprompt, limits, permit_paid)

    # ---- aggregate against the gate (deterministic, not model-trusted) ----
    ok_reviews = [r for r in reviews if r["ok"]]
    agree = sum(1 for r in ok_reviews
                if r["json"].get("agree_root_cause") and r["json"].get("supported_by_evidence"))
    judge_conf = (judge["json"].get("confidence", 0.0) if (judge and judge["ok"]) else 0.0)
    judge_verdict = (judge["json"].get("verdict", "needs_human") if (judge and judge["ok"]) else "needs_human")

    corruption_ok = (not gate.get("corruption_only", True)) or finding["classification"].get("memory_corruption")
    gate_pass = (
        prop["ok"] and judge and judge["ok"]
        and agree >= gate.get("min_reviewers_agree", 2)
        and float(judge_conf or 0) >= gate.get("min_confidence", 0.7)
        and finding["repro_rate"] >= gate.get("min_repro_rate", 0.8)
        and corruption_ok
        and judge_verdict == "confirmed"
    )
    final = "confirmed" if gate_pass else ("reject" if judge_verdict == "reject" else "needs_human")

    models_used = [prop["spec"]] + [r["spec"] for r in ok_reviews] + ([judge["spec"]] if judge and judge["ok"] else [])
    unavailable = ([{"role": "proposer", **prop}] if not prop["ok"] else []) + \
                  [{"role": "reviewer", "spec": r["spec"], "reason": r.get("reason")} for r in reviews if not r["ok"]] + \
                  ([{"role": "judge", "spec": judge["spec"], "reason": judge.get("reason")}] if judge and not judge["ok"] else [])

    return {
        "verdict": final,
        "judge_verdict": judge_verdict,
        "reviewers_agree": agree,
        "reviewers_responded": len(ok_reviews),
        "judge_confidence": judge_conf,
        "gate": gate,
        "proposer": prop.get("json") if prop["ok"] else {"_unavailable": prop.get("reason")},
        "reviews": [r["json"] if r["ok"] else {"_unavailable": r.get("reason"), "spec": r["spec"]} for r in reviews],
        "judge": judge["json"] if (judge and judge["ok"]) else {"_unavailable": (judge or {}).get("reason", "not run")},
        "models_used": models_used,
        "unavailable": unavailable,
    }
