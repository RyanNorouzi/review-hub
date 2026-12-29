@echo off
REM Overnight fuzzing cycle launcher (called by the SecFuzzOvernight scheduled task).
REM Runs the deterministic orchestrator in WSL. Drafts only -- never sends.
wsl.exe -e bash -lc "export FUZZ_SECONDS=21600; cd \"$(wslpath '%~dp0.')\" && python3 orchestrate.py"
