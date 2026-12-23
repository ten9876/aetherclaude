# AetherClaude

Autonomous GitHub issue triage agent for [AetherSDR](https://github.com/aethersdr/AetherSDR) —
a security-first AI coding agent that triages issues, implements fixes, reviews
community PRs, detects duplicates, explains CI failures, and compiles release notes.

## What it does

Runs on a local machine, triggered by GitHub webhooks in real time; there is
no timer, so every run starts from a webhook. The dashboard raises an alert
when the tunnel stops delivering webhooks. Each cycle:

1. Detects issue state from a SQLite action log
2. Triages new issues (Claude Code with the AetherSDR CLAUDE.md in context)
3. Posts analysis, requests missing info, or transitions to implementation
4. Implements fixes in a clean git worktree, runs validation, creates a PR
5. Reviews incoming community PRs for actionable defects and project requirements
6. Localizes candidate vulnerabilities with a local Cisco Foundation AI model
   (Antares-1B) and confirms them under sanitizers before feeding the fixer
7. Auto-closes zero-effort submissions
8. Logs every run to Galileo and scores its own triage/implement/review
   quality against curated datasets (the "is the agent any good?" layer)

## Claude model and PR review findings

All Claude invocation paths explicitly select `claude-opus-5-6`: the main
orchestrator (triage, implementation, reviews, CI explanations, duplicate
checks, mentions, and security-audit passes), batch and stale triage,
release notes, evaluation, and codegraph document extraction. The main
orchestrator keeps `--effort medium`. The read-only security-audit subagent
inherits the invoking model. Opus 5.6 is tested with Claude Code 2.1.346
(`claude --version`); 2.1.354 is the first release that lists it.

The review prompt requires a concrete consequence, evidence at the PR head,
and an actionable correction for each finding. Verification limits are
disclosed separately, and an empty non-blocking findings section is omitted.
Code-supported defects and explicit project requirements still qualify.

`config/model-pricing.json` holds the rates for all 23 models on
[Anthropic's price list](https://platform.claude.com/docs/en/about-claude/pricing),
verified December 22, 2026, and for the delisted Haiku 3.5; `bin/bot-cost.py` and `bin/tetragon-dashboard.py`
both read it through `bin/model_pricing.py`, so a price change is one edit.
They use standard input, output, cached-read, and one-hour cache-write rates,
including legacy model snapshots. Older dated transcript IDs resolve to their model's rate;
any other unknown model is priced as Opus 5.6. Claude Code writes one
transcript line per content block, each repeating the response's usage, so
each response is counted once by its message ID.

Haiku 5.5's higher rate applies only when a request exceeds 100,000 input
tokens, counting uncached input, cache reads, and cache writes. Each request
is priced before session/cycle totals are summed, including mixed-model
sessions. Output tokens do not determine the tier. The footer model comes
from the session transcript. These are standard API-equivalent estimates,
excluding fast mode, batch discounts, and regional premiums; the dashboard
also tracks the agent's Max subscription.

Before deploying, check the runner version and compare reviews of the same
PR under both models for useful findings, irrelevant suggestions, tokens,
and runtime. Merging to `main` deploys the change to the Linux host; a PR
branch does not.

Run `python3 tests/test_review_model_and_pricing.py` for offline checks of
model selection, tool arguments, per-token pricing, and transcript footers.

## Security architecture

Every agent run is wrapped in multiple enforcement layers:

- **pf firewall** — `aetherclaude` UID can only reach GitHub, Anthropic,
  Cloudflare tunnel, and telemetry endpoints. Everything else dropped.
- **tinyproxy** — HTTP proxy with domain allowlist
- **Cisco DefenseClaw CodeGuard** — static analysis of every changed file
  before a PR is pushed (blocks HIGH/CRITICAL findings)
- **Cisco MCP Scanner** — YARA + prompt-defense scan of MCP tool declarations
- **Cisco Skill Scanner** — blocks injected `.claude/` skills in the workspace
- **Validation gate** — blocks modifications to `.github/`, `Dockerfile`, and
  other protected paths
- **DB-driven state machine** — no "proceeding with best judgment" bypass;
  issues in `waiting` state stay there until user replies or 7 days elapse
- **Tetragon** (eBPF observability) — records every tool invocation
- **Token scrubbing** — session JSONL files are scanned on every run for
  `ghs_`, `ghp_`, `github_pat_`, `sk-ant-`, and Galileo key leaks

## Vulnerability detection (Antares · Cisco Cyber AI Foundry pipeline)

Beyond containing the agent, AetherClaude hunts for vulnerabilities in the
*target* code, mirroring Cisco's Cyber AI Foundry evaluation pipeline
(Cartographer → Detector → Validator → Patcher). Everything runs locally — the model never leaves the box.

- **Cartographer** — `bin/codegraph-cartographer.py` turns the clangd/libclang
  code graph into a repo-context pack and a per-CWE **security overlay** (tagged
  buffer/alloc/deserialize/cmd-exec sites). It seeds the Detector and grounds
  `implement-fix`; browse it at `/cartographer`.
- **Detector — Antares-1B** — Cisco Foundation AI's
  [Antares-1B](https://huggingface.co/fdtn-ai/antares-1b) (IBM Granite 4.0,
  Apache 2.0) served locally via Ollama on loopback. On **every issue and PR**
  it explores the repo in a **read-only allowlist-jail sandbox** (`grep`/`find`/
  `cat`/`ls`/`head`/… + pipes, no writes or exec — red-teamed), seeded by the
  Cartographer overlay, and localizes candidate vulnerable files. The model
  explores a snapshot of the tracked files, never the checkout itself. It
  feeds candidates into the fixer and the dashboard, posts an advisory comment
  only when the issue named a CWE or the Validator confirms the finding, and
  is fully fail-open (`bin/antares-detector.py`).
- **Validator** — for files with a harness, `bin/validate-finding.sh` /
  `bin/fuzz-finding.sh` build the localized code under **AddressSanitizer +
  UndefinedBehaviorSanitizer** (and **libFuzzer**) against crafted/generated
  input, turning a speculative finding into ground truth (`CONFIRMED` /
  `UNCONFIRMED`) with a reproducer — it caught a real signed-overflow in the
  ADIF parser this way. Wired into the orchestrator after the Detector.
- **Nightly sweep** — `bin/antares-sweep.sh` (02:00 PT) runs the Detector across
  ~20 CWE categories × 3 passes, unions the candidates by confidence, fuzz-
  validates the ones with a harness, and writes a ranked report.

Findings surface as GitHub advisory comments and on the dashboard's
**Antares Detector** scanner panel (Ops view).

## Debug builds

On the Linux host every AetherSDR change is built before it can reach `main`:
each pull request when it is opened or updated, and each of the agent's own fixes
before its PR exists. A build is Debug with AddressSanitizer and
UndefinedBehaviorSanitizer, uses Ninja and ccache, and runs the whole test suite.

- **What is built** is the change merged with `main`. `main` itself is built
  after it moves (`ac-build.timer`), and a change answers only for compile
  errors and for tests that pass on `main`.
- **Pull requests** (`bin/build_check.py`): the reviewer gets the report, and a
  failure is posted as one comment that later pushes update.
- **The agent's fixes**: Claude gets up to two rounds to repair a failure. A fix
  that still fails is not pushed, and the issue gets the report.
- **Sandbox** (`ac-check@.service`): a separate account without a network. It
  reads `main`'s compiler cache and cannot change it. Each PR also keeps a cache of
  its own, so a new push recompiles only what it affects.
- **Who broke `main`** (`bin/break_finder.py`): pushes close together can share
  one Full Suite run. The commits in between are then built here, and the
  leaderboard charges a PR only if the failure is absent just before its commit
  and present at it, in two test runs each.
- **Job slots** (`ac-jobserver.service`): up to three builds run at the same time,
  and all Ninja and make builds on the host share one pool of slots.

```bash
journalctl -u 'ac-check@*' -u ac-build     # what was built, and the outcome
ls /var/lib/ac-check/pr-123                # logs and result.json of one PR
```

## Evaluation (Galileo)

Enforcement proves a run stayed *contained*; evaluation measures whether it was
*good*. Every Claude invocation is logged to [Galileo](https://galileo.ai) as a
trace, and the three flows are scored against datasets built from our own action
history:

- **Trace path** — the sandboxed agent never touches Galileo. `run_claude` POSTs
  a compact record to the dashboard over localhost (`/api/eval-ingest`); only the
  trusted dashboard holds `GALILEO_API_KEY` and forwards the trace (through
  tinyproxy). The agent shares that proxy allowlist, so the boundary is the
  credential it lacks, not the network path — without `GALILEO_API_KEY` a reachable
  Galileo host grants it nothing.
- **Scorecard** — `bin/build-eval-datasets.py` curates triage / implement / review
  cases (incl. a known stale-code regression); `bin/run-eval.sh` scores the flows
  and publishes per-flow results to Galileo and the dashboard's **Eval panel**,
  each run deep-linking to the Agent Walk swimlane and its Galileo trace.
- **Operator skills** — the pinned, scanner-vetted `eval-*` skill pack
  (`.claude/skills/PROVENANCE.md`) drives interactive fetch / measure / diagnose.

## Repository layout

```
bin/             Scripts executed by the agent
skills/          Claude Code prompt templates (triage, implement, review, …)
tools/validator/ Antares Validator harnesses + ADIF corpus (sanitizer testbed)
config/
  launchd/       macOS service definitions
  antares/       Antares-1B Ollama Modelfile + model-import doc
  pf/            firewall anchor
  cloudflared/   tunnel config (no credentials)
  systemd/       Linux service definitions
scripts/
  deploy.sh      pull + restart on a Mac host
```

Copy `.env.example` to `~/.env` and fill in the two values to bootstrap.

## Deploying

Changes reach `main` through pull requests. On the Linux host, `ac-deploy.timer`
checks `main` every two minutes and runs the installed `bin/ac-deploy.py`. It
applies a commit that is signed by an accepted key and descends from the live
revision, after the tests pass in a sandbox without network access. If a health
check that passed before the change fails after it, the previous version is put
back and the dashboard raises an alert.

```bash
systemctl start ac-deploy          # check now
journalctl -u ac-deploy            # what it did
python3 -I /usr/local/lib/aetherclaude/ac-deploy.py --dry-run   # as root: plan only
```

New units are installed but not enabled.

The dashboard's Batch Triage button needs a passkey. Choose **Add a passkey** in
its dialog, then approve the code it shows on the host with
`sudo python3 -I /usr/local/lib/aetherclaude/dispatch.py --approve-passkey`.
`--remove-passkeys` removes them all.

DefenseClaw's terminal dashboard, for viewing only:
`ssh -t <host> sudo /srv/aetherclaude/repo/bin/operator-tui.sh`.

### On a Mac host

```bash
git clone https://github.com/aethersdr/aetherclaude.git ~/src/aetherclaude
cd ~/src/aetherclaude
./scripts/deploy.sh
```

The deploy script symlinks `bin/` scripts into `/Users/aetherclaude/bin/`,
copies configs into their system locations, and restarts affected launchd
services.

After later changes to `main`, run `~/src/aetherclaude/scripts/deploy.sh` again.

**Standing up an independent instance against your own repo**? See [docs/SELF-HOSTING.md](docs/SELF-HOSTING.md).

## License

GNU Affero General Public License v3.0 — see [LICENSE](LICENSE).

AGPL-3.0's network copyleft clause matters here: AetherClaude is a hosted
agent that interacts with users over GitHub. Anyone running a modified
version of this code as a hosted service must make their modifications
available to the users they're serving.

---

Part of the [AetherSDR](https://github.com/aethersdr/AetherSDR) project.
Maintained by Jeremy KK7GWY with AI assistance.
