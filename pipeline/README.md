# Fuzzing + disclosure pipeline

Two stages, deliberately separated.

```
  overnight (unattended, LLM-free)              analysis (on demand, multi-model)
  ┌─────────────────────────────┐              ┌──────────────────────────────────┐
  │ orchestrate.py              │   stages a   │ analyze.py                        │
  │  select → build → fuzz 6h   │─── package ─▶│  dedup → minimize → classify      │
  │  → triage → stage draft     │   in inbox/  │  → repro → (review) → promote     │
  └─────────────────────────────┘              └──────────────────────────────────┘
        deterministic, drafts only                   confidence-gated, drafts only
                                                             │
                                               human reviews draft → sends manually
```

Nothing in either stage ever sends email, opens a PR, or pushes. The only
irreversible step — sending the disclosure — is a human click, always.

## Stage 1 — overnight (`orchestrate.py`)
One cycle per invocation; a scheduler fires it every ~8h. Picks the least-fuzzed
`ready` target from `targets.json`, builds an AFL++/ASan harness, fuzzes for 6h,
triages crashes (buckets by ASan type + top frame, filters OOM/DoS noise), and
stages a package in `inbox/<date>__<target>/` + a template draft in
`drafts/<date>__<target>/`. **No LLM runs here.** This stage is plain, deterministic scripts.

Add a target: fill its `harness_c` + `build_cmd` in `targets.json` and set
`status: "ready"`. Statuses: `pending` (needs a one-time harness), `ready`
(runnable), `done` (worked up / disclosed — skipped by the rotation).

## Stage 2 — analysis (`analyze.py`)
The upgrade: turns a raw crash pile into a disclosure a human can trust.

```
python3 analyze.py --list
python3 analyze.py --package 2026-11-27__libbeta                 # deterministic only + review bundle
python3 analyze.py --package 2026-11-27__libbeta --review        # + free/local model review
python3 analyze.py --package 2026-11-27__libbeta --review --live # + paid API models (hybrid ensemble)
python3 analyze.py --all --review --live
#   add --release-check to also rebuild the latest release tag and replay the PoC
```
Run it inside WSL: `wsl.exe -e python3 <...>/pipeline/analyze.py ...`

**Deterministic half (free, always runs)** — `enrich.py`
- **dedup** — replay every PoC, group by crash signature `(asan_type, access, top_frame)`.
- **minimize** — ddmin-style byte-block removal that preserves the signature, via
  the file-arg replay path (the route `afl-tmin` needs fails on these persistent
  harnesses — this replaces it).
- **classify** — ASan report → class / READ·WRITE / near-null vs wild / CWE /
  severity / DoS-only vs memory-corruption.
- **repro rate** — replay the minimized PoC K times.
- **source context** — pull the crashing function out of the clone for the models.

Outputs: `inbox/<pkg>/ANALYSIS.md`, `inbox/<pkg>/minimized/`.

**Multi-model review half (optional)** — `review.py` + `backends.py`
- **proposer** → first root-cause + candidate patch + CWE + self-confidence.
- **reviewers** → each independently + adversarially critiques it (is the root
  cause supported by the evidence? does the patch overfit / regress?).
- **judge** → reconciles into a verdict + confidence.
- A deterministic **gate** (not model-trusted) promotes to `confirmed` only when
  enough reviewers agree, judge confidence ≥ threshold, repro ≥ threshold, and the
  class is memory-corruption (`analysis_config.json → gate`). Otherwise the
  finding stays `needs_human`; a `reject` verdict logs a reason under `rejected/`.

Outputs: `inbox/<pkg>/REVIEW.json`, `PATCH_CANDIDATE.diff` (if produced); the
draft `meta.json` gets `verdict` + `confidence`, and `DASHBOARD.md` shows them.

### Backends (hybrid) — `analysis_config.json`
Each ensemble role names a `{backend, model}`. Backends:
- `anthropic` / `openai` — paid APIs; keys from env (`ANTHROPIC_API_KEY`,
  `OPENAI_API_KEY`). **Only called with `--live`.**
- `local` — any OpenAI-compatible endpoint (Ollama / llama.cpp / vLLM). Point
  `base_url` at your own server; free, so it runs on `--review` without `--live`.
- `manual` — no call; the finding bundle is written for a human to complete.

Mix providers freely — cross-vendor disagreement is the signal that catches a
hallucinated root cause. A backend that isn't configured is skipped and recorded;
if too few respond, the finding stays `needs_human` (never a false `confirmed`).

Only public open-source code and fuzz inputs are sent to models — never anything
personal. Paid calls cost money and leave your machine; that's why they're gated
behind `--live`.

### Running it all locally
Host a few coding models with Ollama or vLLM, set the ensemble's `local` reviewers
to them, and run `--review` without `--live`. There is no API cost and nothing
leaves your network.

## Files
| file | role |
|------|------|
| `orchestrate.py` | stage 1: unattended fuzz loop (deterministic) |
| `targets.json` | target queue + harnesses |
| `analyze.py` | stage 2: analysis CLI |
| `enrich.py` | deterministic enrichment (dedup/minimize/classify/repro) |
| `review.py` | multi-model ensemble (proposer/reviewers/judge) |
| `backends.py` | pluggable model backends (stdlib only) |
| `analysis_config.json` | ensemble, backends, gate thresholds |
| `state.json` | per-target run counters |
| `kb.py` | **brain:** persistent SQLite knowledge layer (runs, findings, known-bugs, repo prefs) |
| `yield_brain.py` | **brain:** plateau detection + auto dictionary/seed enrichment + escalation |
| `novelty.py` | **brain:** "already known?" gate (OSV / GitHub advisories+issues / upstream fixes) |
| `worklist.py` | **brain:** cross-run dedup + one ranked `WORKLIST.md` |
| `brain.py` | **brain:** entrypoint -> `WORKLIST.md` + `YIELD.md`; backfills from inbox/state |
| `harness_gen.py` | scaffold an AFL harness + targets.json entry from a C/C++ header |
| `web_engine.py` | multi-engine: web-app finder (wraps nuclei) feeding the same KB; scope-gated |
| `run_tests.py` | runs every brain module's self-test (`python run_tests.py [--live]`) |
| `kb.sqlite3` | the knowledge DB (generated, git-ignored) |

## Stage 3 — the brain (persistent memory across runs)

The first two stages were **stateless**: each run and package was analyzed in
isolation, so the pipeline couldn't tell a target had gone dry, re-reported bugs
already known upstream, or show a single prioritized queue. The brain is a shared
SQLite layer (`kb.py`) that three features build on:

```
            kb.sqlite3  (runs · findings · known_bugs · repo_meta)
     ┌───────────────┼────────────────┐
 yield_brain      novelty           worklist
 plateau +        already-known?    ranked "do this first"
 dict/seed        OSV/GHSA/fix      across all runs
```

- **Yield** — the overnight loop now records AFL `fuzzer_stats` (previously
  discarded) each cycle. When a target plateaus (no favored work + long cold
  streak, or a run-count of zero-crash cycles), it auto-builds a format
  **dictionary** (curated tokens + parser source literals + tag `#define`s) and
  **enriches seeds** (repo test assets + AFL's own queue), so the next cycle
  escalates (`-x afl.dict`) instead of repeating a dead run; a truly exhausted
  target is flagged to **rotate**. All deterministic + stdlib, so it stays in the
  LLM-free overnight loop. Surfaced in `YIELD.md`.
- **Novelty** — before you spend credibility disclosing, `novelty.py` checks
  OSV.dev, GitHub issues/advisories, and upstream fix commits, labelling each
  finding `new` / `possibly_known` / `known` with links. Runs in the analysis
  stage (it reaches the network). Writes `inbox/<pkg>/NOVELTY.md`.
- **Worklist** — `worklist.py` ranks every finding across all runs into one
  `WORKLIST.md` (severity × novelty × repro × confidence × recurrence; known /
  disclosed sink), so line 1 is always the thing to do next.

Run it:
```
python3 brain.py --all                 # backfill inbox + state, write both dashboards
python3 brain.py --novelty --online     # also run the novelty gate (network)
python3 run_tests.py                    # verify the whole brain layer
```
The orchestrator and `analyze.py` call the brain automatically (guarded: a
brain-layer error is logged and swallowed, never breaking fuzz/triage/stage).

### Multi-engine (web apps and more) — design + boundary
Findings carry an `engine` tag (`native` today, `web` via `web_engine.py`). The
brain — KB, novelty, worklist, draft-only disclosure — is **engine-agnostic**: a
different *finder* emits findings into the same schema and reuses all of it. The
native AFL/ASan engine does **not** itself extend to web apps (different bug
classes, different tools) — `web_engine.py` is a separate adapter that wraps
nuclei. **Legal boundary (enforced in code):** `web_engine.scan()` refuses any
target that is not a local dev host (`localhost` / `*.test`) or a host you listed
in `web_scope.allow`. It runs only against apps you own / are building, or targets
with explicit written authorization. Never third-party systems.

### New targets, fast — `harness_gen.py`
```
python3 harness_gen.py path/to/lib.h --name mylib            # print a harness skeleton
python3 harness_gen.py path/to/lib.h --name mylib --emit-json # a targets.json entry
```
Finds the bytes-in entry (`*_from_memory`, `ParseFromString`, ...) and emits a
harness in the pipeline's shape. It is a **review-required scaffold** (verify the
call + add the cleanup/free), not a fully-automatic harness.
