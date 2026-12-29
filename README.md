# Review Hub

A fuzzing and disclosure pipeline for open source file parsers. It fuzzes a library overnight, sorts the crashes, works out what is new and writes up a package for a person to review. **It never sends anything.** Reporting a bug to a maintainer is always done by hand.

## How a run works

1. Pick a target, build it with AddressSanitizer and fuzz it with AFL++.
2. Group the crashes, drop the noise and shrink each test case.
3. Classify each bug, then check public advisories and fixes to see if it is already known.
4. Put a dated package in `inbox/` with a summary, root cause, test cases, a proposed patch and a draft report.
5. Rank everything that is waiting, so the next thing to do is clear.

[pipeline/README.md](pipeline/README.md) explains each part.

## Folders

| Folder | What goes there |
| --- | --- |
| `pipeline/` | The code |
| `inbox/` | New packages to review |
| `drafts/` | Reports waiting to be read and sent by hand |
| `archive/` | Packages that are finished |
| `logs/` | Logs for each run |

Findings, test cases and drafts are git-ignored on purpose. Bugs stay private until they are fixed or a disclosure date is agreed.

## Setup

The fuzzing runs on Linux or WSL and needs AFL++ and clang. Copy `pipeline/targets.example.json` to `targets.json` and `pipeline/reporter.example.json` to `reporter.json`, then fill them in.

```bash
cd pipeline
python3 run_tests.py      # checks every module, no fuzzing
python3 orchestrate.py    # one fuzzing cycle
```

The web module only accepts targets you list as authorized. Only test software and systems you have permission to test.
