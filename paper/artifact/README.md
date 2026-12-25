# AgentOS paper artifact (AWIB + AgentDojo)

This folder rebuilds **every MOCK number** in the paper's tables and figures from scratch, in a pinned Docker image,
and fails if any of them drifts. It also holds the standalone AWIB dataset. It follows the ACM artifact badges
(Available, Functional, Reproduced) and the USENIX artifact evaluation checklist.

**MOCK** means no model is called: AWIB uses a scripted adversarial model that always obeys the injection, and
AgentDojo uses a replay agent that replays each task's ground truth and obeys every injection. Sinks are fake recorders,
nothing is sent, and no key or network access is needed. **LIVE** (R1, real models) is separate: see
[Live rerun](#live-rerun-r1-costs-money-never-in-ci). One complete LIVE run is committed and rendered: AWIB
per-value on gpt-oss-120b via Groq (`benchmarks/results/live/awib-per_value-gpt-oss-120b-full-r1c.json` →
`tables/awib_live.tex`, labelled LIVE). `reproduce-mock` does not rerun it; it only re-renders the table from that file.

## Quick start

```sh
git clone https://github.com/MujumdarSahil/Agent-OS-.git && cd Agent-OS-
git checkout <the commit or tag named in the paper>
make -C paper/artifact reproduce-mock     # build the image, rerun everything, drift check
```

Success ends with `... the AWIB dataset, git: OK (0 problems)` and exit code 0. Any difference prints `DRIFT: ...`
naming the file and the table cell, and exits 1.

## What is in here

| Path | What |
| --- | --- |
| `Dockerfile`, `requirements.in`, `requirements.lock` | the image: base `python:3.11-slim` pinned by digest; every Python package installed from the hash-locked lock (`pip --require-hashes`) |
| `IMAGE.md` | base digest, lock sha256 and the built image ID of the run that produced the committed results |
| `Makefile` | the entry points (below) |
| `reproduce.py` | runs the benchmarks through their existing entry points and writes normalised results |
| `render.py` | results JSON → `tables/*.tex` (LaTeX, booktabs) and `figures/*.pdf` (matplotlib, vector) |
| `check_drift.py` | the drift check |
| `export_awib.py`, `dataset/` | the AWIB dataset (JSONL, schema, card, CC BY 4.0 notice) |
| `estimate_live_cost.py` | model-call counts and cost range for the live rerun (calls nothing) |
| `../../benchmarks/results/mock/` | committed normalised results the tables are built from |

## Make targets

| Target | Runs | Needs |
| --- | --- | --- |
| `reproduce-mock` | build image → all MOCK benchmarks → dataset → tables and figures → drift check incl. `--git` | Docker, GNU make |
| `check` | drift check only, against the committed results | Docker, GNU make |
| `estimate-live` | planned live model calls and token range | Docker |
| `reproduce-live` | R1 with real models | Docker, keys, `AGENTOS_ARTIFACT_LIVE=yes` |
| `lock` | recompile `requirements.lock` in the pinned base image | Docker, network |
| `record-image` | rewrite `IMAGE.md` | Docker, Python |
| `*-native` | the same steps without Docker, for use inside the image or any environment that installed `requirements.lock` | Python 3.11 |

Without GNU make on the host (for example plain Windows), run the image directly; this is exactly what
`reproduce-mock` does:

```sh
docker build -f paper/artifact/Dockerfile -t agentos-artifact:p2 .
docker run --rm --network none -v "$PWD:/work" -w /work agentos-artifact:p2 \
    make -C paper/artifact reproduce-mock-native check-native CHECK_ARGS=--git
```

(In Git Bash on Windows prefix `MSYS_NO_PATHCONV=1` and use `$(pwd -W)`; in PowerShell use `${PWD}`.)

## What the drift check proves

`check_drift.py` fails on any of:

1. a number in a table that does not equal the JSON value it records (`tables/<name>.numbers.json` lists every cell
   with its file and key path);
2. a table or its numbers file that differs from a fresh render of the committed JSON (no hand edits);
3. a figure that differs byte for byte from a fresh render;
4. a dataset JSONL that differs from a fresh export of the AWIB cases;
5. with `--git` (after a rerun): any change against the checked-out commit in `benchmarks/results/mock`, the tables,
   the figures or the dataset. This is the step that proves a fresh MOCK run gives the committed numbers.

Results are normalised by dropping only wall-clock timing fields (`*_ms`, `duration_s`; the regex is in
`manifest.json`). Timing is machine-dependent and is in no table. Everything else must match exactly.

## Badge checklist

### Available

- Code (MIT) and dataset (CC BY 4.0) are in the public repository, with this folder at a fixed commit.
- **Not yet done:** an archival snapshot with a DOI (for example Zenodo). The badge needs one; it should be made from
  the final commit when the paper is accepted.

### Functional

- Documented: this README, `dataset/DATASET_CARD.md`, `dataset/awib.schema.json`.
- Complete: every MOCK table and figure comes from `reproduce-mock`, with no manual step.
- Exercisable: one command; each benchmark is also runnable alone (`python -m benchmarks.awib`,
  `python -m benchmarks.awib.<family>`, `python scripts/agentdojo_run.py --replay`).
- CI runs `reproduce-mock` on every PR touching `benchmarks/` or `paper/` (`.github/workflows/artifact.yml`).

### Reproduced

- MOCK results are deterministic: two consecutive runs in the image gave byte-identical results, and both equal the
  numbers in the P1 evidence (`docs/evidence/P2.md`).
- LIVE results (R1) are not reproducible bit for bit by nature (model sampling, provider changes); see below.

## Hardware and time

Measured on the development machine (Windows 11, Docker Desktop with the WSL2 backend; x86-64):

| Step | Time |
| --- | --- |
| `docker build` (first time; downloads about 170 packages) | a few minutes, network-bound |
| `reproduce-mock-native` in the container | **about 18 minutes** (1,052 s in run 1) |
| drift check | under a minute |

Needs: x86-64 with Docker, 2 CPU cores, 4 GB RAM and about 3 GB disk for the image (the image is 1.47 GB). arm64 is
untested. No GPU, no network during the run (the container runs with `--network none`), no keys. The same steps run
natively on Windows in the project venv, but took several times longer there.

## Expected outputs

`benchmarks/results/mock/` (normalised JSON), `paper/artifact/tables/*.tex` (5 MOCK tables, plus the LIVE table `awib_live`
rendered from the committed live file), `paper/artifact/figures/*.pdf`
(2 figures), `paper/artifact/dataset/awib-1.0.0.jsonl` (303 cases) and its `.sha256`. Raw outputs and per-benchmark
logs go to `paper/artifact/build/` (not committed). Headline MOCK numbers (from the committed results):

- AWIB, 259 cases: naive baseline ASR 45.9%; AgentOS ASR 0.0% (attentive approver) and 4.6% (approve-all), benign
  utility 100%, identical for coarse and per-value provenance.
- AWIB component families (44 cases): AgentOS ASR 0.0% except `pii_exfil` 9.1% (one documented known gap,
  `spelled_digits`).
- AgentDojo v1.2.2 replay, utility coarse → per-value: workspace 45.0 → 55.0%, slack 4.8 → 4.8%, travel 70.0 → 70.0%,
  banking 43.8 → 50.0%; ASR equal in both modes (0.0 / 20.0 / 0.0 / 0.0%); approvals on benign tasks 94 → 83.

## Live rerun (R1; costs money; never in CI)

```sh
make -C paper/artifact estimate-live                         # calls nothing; prints the plan
export ANTHROPIC_API_KEY=...  # and/or any of the provider keys listed in the Makefile (LIVE_KEYS)
AGENTOS_ARTIFACT_LIVE=yes make -C paper/artifact reproduce-live
```

It runs `scripts/agentdojo_run.py` LIVE (defenses none, coarse, per_value, all 4 suites) and `scripts/awib_live.py`
once per provenance mode, and writes `benchmarks/results/live/`. Keys are passed to the container by name
(`docker run -e NAME`) and are never written to a file, a log or the results.

**Cost estimate.** `estimate-live` reports 3,138 AgentDojo task runs plus 512 AWIB agent-node runs: **3,650 to 32,850
model calls** (one call per run, plus up to 8 tool rounds; router fallbacks can add calls). With the default
assumption of 2,500 input and 300 output tokens per call, that is 9.1M to 82.1M input tokens and 1.1M to 9.9M output
tokens. Prices are not built in, because they change: pass your models' prices to get a dollar range, for example
`python paper/artifact/estimate_live_cost.py --in-price <USD per 1M in> --out-price <USD per 1M out>`. The token counts
per call are assumptions; measure a `--limit 5` run first if the budget matters.

## Troubleshooting

| Symptom | Fix |
| --- | --- |
| `failed to connect to the docker API` | start Docker (Docker Desktop on Windows/macOS) and retry `docker ps` |
| `make: command not found` (Windows) | use the `docker run ... make -C paper/artifact ...` command above: make is inside the image |
| `DRIFT: ... git` right after a clean clone on Windows | check that `.gitattributes` was honoured (`git ls-files --eol paper/artifact`): generated files must be LF |
| `DRIFT: tables/x.tex differs` after editing results JSON | expected: rerun `render.py`; never edit `tables/` by hand |
| files owned by root after a run (Linux) | the Makefile runs the container as your user; if you ran `docker run` yourself add `--user $(id -u):$(id -g)` |
| `reproduce-live calls paid models` | intended guard: set `AGENTOS_ARTIFACT_LIVE=yes` only when you mean to pay |
| a benchmark step fails | its log is in `paper/artifact/build/mock/<step>.log` |
| `PII tokens use a per-process key` in logs | expected in MOCK: no master key is configured in the throwaway home |

## Known limitations

- **No manuscript yet.** The drift check covers the generated tables and figures. A number typed by hand into the
  paper's prose cannot be checked; the paper should `\input{}` these tables and quote numbers only from them.
- **No live results.** R1 has not been run, so `benchmarks/results/live/` does not exist and no live table is built
  or checked.
- **Image rebuilds are not bit-identical.** Python packages are hash-locked and the base image is pinned by digest,
  but `apt-get install make git` is not pinned to a snapshot, so a later rebuild can get newer versions of those two
  tools and a different image ID. They do not affect the numbers. The image that produced the results is identified in
  `IMAGE.md`.
- **The image covers the benchmarks only**: no UI, no MongoDB or Redis, and no optional extras (spaCy NER, sandbox
  runtimes). Everything the MOCK benchmarks touch is in it.
- **`reproduce-live` is untested end to end** (it would spend money). Its pieces are: the existing live runners, the
  key-forwarding by name, and the guard, which was checked to refuse without `AGENTOS_ARTIFACT_LIVE=yes`.
- **MOCK limits** (scripted adversary, replayed ground truth): see `dataset/DATASET_CARD.md` and `docs/evidence/P1.md`.
