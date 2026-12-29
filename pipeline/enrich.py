#!/usr/bin/env python3
"""
Deterministic crash enrichment -- NO LLM, stdlib only. This is the half of the
analysis stage that is pure signal and runs for free today:

  - replay()        run a PoC under ASan, capture the report
  - signature()     (error-type, access, top-frame-func) -> stable crash identity
  - classify()      ASan report -> {class, access, address, cwe, severity, dos_only}
  - minimize()      ddmin-style byte block removal that preserves the signature
                    (works via the file-arg replay path -- the fork-server route
                    afl-tmin needs is what failed on these persistent harnesses)
  - dedup()         group PoCs by signature (collapses "N sites, one root cause")
  - repro_rate()    run a PoC K times -> fraction that still crashes the same way
  - source_context() pull the crashing function out of the cloned repo for the LLM

Everything is bounded (time + tries) so it can never wedge an unattended run.
"""
import hashlib, os, re, subprocess, tempfile, time

ASAN_OPTS = "detect_leaks=0:symbolize=1:abort_on_error=1:allocator_may_return_null=1:hard_rss_limit_mb=2048"

# ASan class -> (cwe, base_severity, is_memory_corruption). READ/WRITE refine it.
_CLASS = {
    "heap-buffer-overflow":   ("CWE-122", "high",   True),
    "stack-buffer-overflow":  ("CWE-121", "high",   True),
    "global-buffer-overflow": ("CWE-787", "high",   True),
    "heap-use-after-free":    ("CWE-416", "high",   True),
    "stack-use-after-return": ("CWE-562", "high",   True),
    "use-after-poison":       ("CWE-416", "high",   True),
    "double-free":            ("CWE-415", "high",   True),
    "stack-overflow":         ("CWE-674", "medium", False),  # recursion depth -> DoS
    "SEGV":                   ("CWE-476", "medium", False),  # refined below
    "FPE":                    ("CWE-369", "low",    False),
}


def replay(harness, path, timeout=20):
    """Run harness on a PoC file. Returns (crashed: bool, report: str)."""
    env = dict(os.environ, ASAN_OPTIONS=ASAN_OPTS)
    try:
        r = subprocess.run([harness, path], capture_output=True, text=True,
                           timeout=timeout, env=env)
    except subprocess.TimeoutExpired:
        return False, "__timeout__"
    except Exception as e:
        return False, f"__error__ {e}"
    out = (r.stdout or "") + (r.stderr or "")
    crashed = ("AddressSanitizer:" in out) or (r.returncode in (134, 139) and "ERROR" in out)
    return crashed, out


def _etype(out):
    m = (re.search(r"SUMMARY: AddressSanitizer:\s+([\w-]+)", out)
         or re.search(r"ERROR: AddressSanitizer:\s+([\w-]+)", out))
    if not m:
        return None
    t = m.group(1)
    return "out-of-memory" if t == "out" else t


def _frame_loc_func(line):
    """Parse one ASan frame body 'func(args...) /path/file.c:line:col' into
    (func, 'file.c:line'). Robust to C++ demangled signatures that contain spaces
    and parentheses -- the file:line is the trailing path:digits token, and the
    function is everything before it (arg list stripped)."""
    lm = re.search(r"([^\s:]+:\d+)(?::\d+)?\s*$", line)
    loc = _norm_loc(lm.group(1)) if lm else ""
    head = line[:lm.start()].strip() if lm else line
    func = head.split("(")[0].strip() or (head.split()[0] if head.split() else head)
    return func, loc


def _top_frames(out, k=3):
    frames = []
    for m in re.finditer(r"#\d+ 0x[0-9a-f]+ in (.+)", out):
        frames.append(_frame_loc_func(m.group(1).strip()))
        if len(frames) >= k:
            break
    return frames


_ALLOCATORS = ("malloc", "calloc", "realloc", "free", "operator new", "operator new[]",
               "operator", "aligned_alloc", "posix_memalign", "__interceptor")


def _alloc_block(out):
    m = re.search(r"allocated by thread.*?(?=\n\nSUMMARY|\n\n#0|\nSUMMARY|\Z)", out, re.S)
    return m.group(0) if m else ""


def alloc_loc(out):
    """Source file:line of the app-level frame in ASan's 'allocated by' stack (the
    allocation site, e.g. AllocateImage). Allocator internals carry no source
    file:line, so the first frame that does is the app code."""
    for fm in re.finditer(r"#\d+ 0x[0-9a-f]+ in (.+)", _alloc_block(out)):
        _f, loc = _frame_loc_func(fm.group(1).strip())
        if loc:
            return loc
    return ""


def alloc_func(out):
    """Name of the app-level function in the 'allocated by' stack, when the frame
    carries no line number (common for inlined/optimized allocators). Skips the
    allocator internals so we get e.g. 'libalpha::AllocateImage'."""
    for fm in re.finditer(r"#\d+ 0x[0-9a-f]+ in (.+)", _alloc_block(out)):
        f, _loc = _frame_loc_func(fm.group(1).strip())
        if f and not any(f.startswith(a) for a in _ALLOCATORS):
            return f
    return ""


def source_by_function(src_root, func, span=45):
    """Find a function's DEFINITION by name under src_root and return a window
    around it. Used when a stack frame names the function but gives no line."""
    func = (func or "").split("::")[-1].strip()
    if not func:
        return ""
    pat = re.compile(r"\b" + re.escape(func) + r"\s*\(")
    exts = (".c", ".h", ".cc", ".cpp", ".hpp", ".cxx", ".hh")
    for root, _dirs, files in os.walk(src_root):
        for fn in files:
            if not fn.endswith(exts):
                continue
            p = os.path.join(root, fn)
            try:
                lines = open(p, encoding="utf-8", errors="replace").read().splitlines()
            except OSError:
                continue
            for i, ln in enumerate(lines):
                if not pat.search(ln):
                    continue
                code = ln.split("//")[0]
                window = "\n".join(lines[i:i + 6])
                # a definition (brace follows), not a declaration/call (ends with ';')
                if "{" in window and ";" not in code:
                    a = max(0, i - 2)
                    b = min(len(lines), i + span)
                    numbered = [f"{j+1:6d}  {lines[j]}" for j in range(a, b)]
                    return f"// {fn} - {func} definition near line {i+1}\n" + "\n".join(numbered)
    return ""


def _norm_loc(loc):
    # strip the build-specific prefix: .../src/./tiny_gltf_v3.c:1945 -> tiny_gltf_v3.c:1945
    loc = loc.replace("/./", "/")
    return os.path.basename(loc)


def signature(out):
    """Stable identity of a crash: (etype, access, top-frame-func). file:line can
    drift across builds, so the function name anchors the bucket."""
    et = _etype(out)
    if not et:
        return None
    access = ""
    am = re.search(r"\b(READ|WRITE) of size", out)
    if am:
        access = am.group(1)
    frames = _top_frames(out, k=1)
    top = frames[0][0] if frames else "unknown"
    return (et, access, top)


def sig_hash(sig):
    return hashlib.sha1("|".join(str(x) for x in sig).encode()).hexdigest()[:12] if sig else "nosig"


def classify(out):
    """Turn an ASan report into a defensible severity/CWE verdict."""
    et = _etype(out) or "unknown"
    access = ""
    am = re.search(r"\b(READ|WRITE) of size", out)
    if am:
        access = am.group(1)
    addr = None
    hm = re.search(r"address 0x([0-9a-f]+)", out)
    if hm:
        try:
            addr = int(hm.group(1), 16)
        except ValueError:
            addr = None
    near_null = addr is not None and addr < 0x1000

    cwe, sev, corruption = _CLASS.get(et, ("CWE-unknown", "medium", et not in
                                          ("out-of-memory", "allocation-size-too-big")))
    # refine
    if et == "SEGV":
        if near_null:
            cwe, sev = "CWE-476", "low"           # plain null deref -> DoS
        else:
            cwe, sev = "CWE-824", "medium"         # wild/uninitialized pointer -> DoS (e.g. libbeta)
    elif "buffer-overflow" in et:
        if access == "WRITE":
            cwe, sev = "CWE-787", "high"           # OOB write -> often exploitable
        elif access == "READ":
            cwe, sev = "CWE-125", "medium"         # OOB read -> info leak / DoS
    frames = _top_frames(out, k=3)
    top_loc = frames[0][1] if frames else ""
    return {
        "etype": et, "access": access, "address": (hex(addr) if addr is not None else None),
        "near_null": near_null, "cwe": cwe, "severity": sev,
        "memory_corruption": bool(corruption),
        "dos_only": not corruption or et == "SEGV",
        "top_frame": (frames[0][0] if frames else "unknown"),
        "top_loc": top_loc,
        "frames": frames,
    }


def minimize(harness, data, sig, time_budget=120, max_tries=3000, replay_timeout=20):
    """Shrink `data` while keeping the same crash signature. Block-removal ddmin:
    repeatedly drop fixed-size blocks (large -> small), keeping any removal that
    preserves the signature. Bounded by time and try count."""
    start = time.time()
    tries = [0]
    tmpdir = tempfile.mkdtemp(prefix="min_")
    tmp = os.path.join(tmpdir, "cand")

    def still(cand):
        if not cand or time.time() - start > time_budget or tries[0] >= max_tries:
            return False
        tries[0] += 1
        with open(tmp, "wb") as f:
            f.write(cand)
        crashed, out = replay(harness, tmp, timeout=replay_timeout)
        return crashed and signature(out) == sig

    cur = bytes(data)
    size = max(1, len(cur) // 2)
    while size >= 1 and len(cur) > 1:
        i = 0
        while i < len(cur):
            cand = cur[:i] + cur[i + size:]
            if still(cand):
                cur = cand               # removed a block; retry same offset
            else:
                i += size
            if time.time() - start > time_budget or tries[0] >= max_tries:
                break
        size //= 2
    try:
        os.remove(tmp); os.rmdir(tmpdir)
    except OSError:
        pass
    return cur, tries[0]


def dedup(harness, poc_paths, replay_timeout=20):
    """Group PoCs by crash signature. Returns {sig_hash: {"sig":..,"class":..,"paths":[..]}}."""
    groups = {}
    for p in poc_paths:
        crashed, out = replay(harness, p, timeout=replay_timeout)
        if not crashed:
            continue
        sig = signature(out)
        h = sig_hash(sig)
        g = groups.setdefault(h, {"sig": sig, "class": classify(out), "paths": [], "report": out})
        g["paths"].append(p)
    return groups


def repro_rate(harness, path, sig, runs=5, replay_timeout=20):
    hits = 0
    for _ in range(runs):
        crashed, out = replay(harness, path, timeout=replay_timeout)
        if crashed and signature(out) == sig:
            hits += 1
    return hits / float(runs)


def source_context(src_root, top_loc, span=60):
    """Pull the crashing function's neighborhood out of the cloned source for the
    LLM. top_loc is 'file.c:1945'."""
    if not top_loc or ":" not in top_loc:
        return ""
    fname, _, lno = top_loc.rpartition(":")
    try:
        line = int(lno)
    except ValueError:
        return ""
    # find the file under src_root
    target = None
    for root, _dirs, files in os.walk(src_root):
        if os.path.basename(fname) in files:
            target = os.path.join(root, os.path.basename(fname))
            break
    if not target:
        return ""
    try:
        lines = open(target, encoding="utf-8", errors="replace").read().splitlines()
    except OSError:
        return ""
    a = max(0, line - span)
    b = min(len(lines), line + span)
    numbered = [f"{i+1:6d}  {lines[i]}" for i in range(a, b)]
    return f"// {os.path.basename(target)} lines {a+1}-{b} (crash at :{line})\n" + "\n".join(numbered)


def hexdump(data, limit=512):
    data = data[:limit]
    out = []
    for i in range(0, len(data), 16):
        chunk = data[i:i+16]
        hexs = " ".join(f"{b:02x}" for b in chunk)
        ascii_ = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        out.append(f"{i:06x}  {hexs:<47}  {ascii_}")
    tail = "" if len(data) < limit else "\n... (truncated)"
    return "\n".join(out) + tail
