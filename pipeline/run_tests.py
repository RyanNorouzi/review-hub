#!/usr/bin/env python3
"""
run_tests.py -- run every brain-layer module's self-test as a subprocess.

Each module (kb/yield_brain/novelty/worklist) has a __main__ block of asserts on
synthetic + real-layout data. This runs them all and reports pass/fail. Works on
Windows (`python run_tests.py`) and WSL (`python3 run_tests.py`).

    python run_tests.py            # offline unit tests only
    python run_tests.py --live     # also hit OSV.dev in novelty's live smoke test
"""
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
# modules whose self-test runs on bare invocation, vs ones with a CLI that need --test
MODULES = ["kb.py", "yield_brain.py", "novelty.py", "worklist.py"]
CLI_MODULES = ["harness_gen.py", "web_engine.py"]  # self-test behind a --test sentinel


def main():
    live = "--live" in sys.argv
    fails = 0
    for m in MODULES + CLI_MODULES:
        cmd = [sys.executable, os.path.join(HERE, m)]
        if m in CLI_MODULES:
            cmd.append("--test")
        if m == "novelty.py" and live:
            cmd.append("--live")
        r = subprocess.run(cmd, capture_output=True, text=True)
        ok = r.returncode == 0
        print(f"[{'PASS' if ok else 'FAIL'}] {m}")
        if not ok:
            fails += 1
            print("  stdout:", (r.stdout or "")[-1000:])
            print("  stderr:", (r.stderr or "")[-1000:])
    print("-" * 40)
    print("ALL BRAIN TESTS PASSED" if not fails else f"{fails} MODULE(S) FAILED")
    sys.exit(1 if fails else 0)


if __name__ == "__main__":
    main()
