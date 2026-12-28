# Implementation plan

Status: plan, written 2026-12-28. The milestone list M0–M6 with its done-when conditions is [design.md](design.md) §11; this document breaks the milestones into work items, states the dependency order, and marks what builds in parallel. Readers: the operator who implements or delegates the work, and each lane's agent.

## 1. Decisions

| # | Decision | Verdict | Status |
| --- | --- | --- | --- |
| P1 | Three parallel lanes: A (ingest and store), B (intelligence), C (integration and publishing); one owner per lane; three agents run in parallel, matching the operator's working style | recommended | taken (operator, 2026-12-28) |
| P2 | The contract files — `cli.py`, the store migrations, `config.py`, `taxonomy.py` — are written once in M0 by lane A, then owned by lane A; every other lane reads them and requests changes through the integrator | recommended | taken (operator, 2026-12-28) |
| P3 | One writer per file at any time; a lane ships its tests with its code and runs the [AGENTS.md](../AGENTS.md) gates before handing the milestone in | recommended | taken (operator, 2026-12-28) |
| P4 | Operator-in-the-loop steps are serial and gate the lanes (§5): the program token, fixture recording, the first real sync, the eval acceptance, the first advisory review | recommended | taken (operator, 2026-12-28) |
| P5 | A milestone is done when its lane's work items and the integration checklist (§4) both hold; the done-when of [design.md](design.md) §11 stays authoritative | recommended | taken (operator, 2026-12-28) |

## 2. The lanes and the critical path

```mermaid
%% id: plan-lanes
flowchart TD
  subgraph A["Lane A - ingest and store"]
    A0["M0: schema, repository, job queue"]
    A1["M1: full sync + raw archive"]
    A2["M1: incremental sync + detail worker"]
    A3["M1: attachments + FTS5 + tokens"]
  end
  subgraph B["Lane B - intelligence"]
    B0["M0: config + taxonomy loaders"]
    B1["M2: llm provider, routing, cost"]
    B2["M2: injection wrapper, prompts, schemas"]
    B3["M2: scope, component, classify, summarizer, brief"]
    B4["M3: bge-m3 embedder + LanceDB tables"]
    B5["M3: hybrid search + duplicate detection"]
    B6["M4: review-file parser + registry"]
    B7["M4: matcher, judge, metrics, lessons"]
  end
  subgraph C["Lane C - integration and publishing"]
    C0["M0: cli skeleton, doctor, auth, audit"]
    C1["M5: github releases + gates"]
    C2["M5: publish actions + templates"]
    C3["M5: import-h1, advisory, comment, cve sync"]
    C4["M3/M6: web UI"]
    C5["M6: run, status, backup, corpus export"]
  end

  A0 --> A1 --> A2 --> A3
  B0 --> B1 --> B2 --> B3 --> B4 --> B5 --> B7
  B6 --> B7
  C0 --> C1 --> C2 --> C3
  C0 --> C4
  A2 -.->|reports exist| B3
  A3 -.->|lexical side of hybrid| B5
  C2 -.->|actions.py is the only write path| B5
  B5 -.->|comparison needs search| B7
  A3 -.-> C4
  B3 -.-> C3
```

The critical path is A0 → A2 → B3 → B4 → B5 → B7: nothing downstream of the enricher can be finished before real reports exist, so lane A's sync is the first priority and lane B builds the model stack while it runs. Lane C is the shortest; when C finishes M5 early it absorbs M6 operations work.

## 3. Milestones and work items

### M0 — skeleton

| Work item | Files | Depends on | Done when |
| --- | --- | --- | --- |
| Project, pinned deps, `.gitignore` | `pyproject.toml`, `uv.lock` | nothing | `uv sync --frozen` passes; `lancedb`, `pyarrow` import; the `local-embeddings` extra resolves |
| Configuration and taxonomy | `src/h1bridge/config.py`, `taxonomy.py`, `config.example.toml`, `taxonomy.example.toml` | nothing | unknown keys fail; `h1b config validate` prints resolved values; the taxonomy version is loadable |
| Store | `store/migrations/V1__init.sql`, `store/repository.py`, `store/jobs.py`, `store/rawstore.py` | configuration | migrations apply on an empty file; the job queue claims and completes one job in a test |
| HackerOne client | `h1/client.py`, `h1/auth.py`, `h1/scopes.py` | configuration | paginates by `links.next` over fixtures; a 429 honors `Retry-After`; Basic auth from Keychain or env |
| GitHub auth | `github/auth.py` | configuration | token resolution order works; a probe request is signed |
| CLI, doctor, audit | `cli.py`, `audit/log.py`, `h1b doctor`, `h1b auth login`, `h1b config validate` | all of the above | `h1b doctor` passes against the real program with read permissions (operator step) |

Parallel: every row of M0 builds beside the others once `config.py` and the schema are drafted in the first session; lane A owns store and client, lane B owns config and taxonomy, lane C owns cli, doctor and audit.

### M1 — sync and search

| Work item | Files | Depends on | Done when |
| --- | --- | --- | --- |
| Full sync | `sync/scopes.py`, `sync/full.py` | M0 store, client | pages `GET /v1/reports` to exhaustion; `reports_full_done_at` set |
| Raw archive | `store/rawstore.py` end-to-end | M0 store | every detail fetch lands in `raw/` keyed by content hash; retention holds |
| Detail worker | `sync/details.py` | full sync | 4 workers at 240 requests per minute; upserts every table; enqueues jobs |
| Incremental sync | `sync/incremental.py` | detail worker | watermark advances only after the last page; the overlap re-reads nothing twice; both safety-net queries run |
| Attachments | `sync/attachments.py` | detail worker | quarantined, hashed, size-capped; only `text/*` indexed |
| FTS and identifiers | `store/fts.py`, `search/query.py` | M0 store | BM25 ranking works on fixtures; the filter grammar parses the design's examples |
| Read commands | `h1b report get`, `h1b search --mode fts` | the above | golden output over fixtures |

Parallel: the detail worker, incremental sync and FTS build at the same time against the recorded fixtures; the operator records fixtures once (serial, §5).

### M2 — enrichment and brief

| Work item | Files | Depends on | Done when |
| --- | --- | --- | --- |
| LLM stack | `llm/provider.py`, `llm/routing.py`, `llm/cost.py` | M0 config | JSON-schema calls against the fake provider; budget pause works |
| Untrusted wrapper | `enrich/injection.py`, the injection fixture corpus | nothing | instruction-bearing reports change no verdict and no action |
| Prompts and schemas | `enrich/prompts/v1/`, `enrich/schemas.py` | wrapper | every task class validates against its pydantic model |
| Rules | `enrich/scope.py`, `enrich/component.py` | M0 taxonomy | the seeded rules classify the fixture reports with recorded evidence |
| Classify and summarize | `enrich/classify.py`, `enrich/summarizer.py`, `enrich/entities.py` | LLM stack, prompts | every fixture report gets a summary and a component with `*_source` provenance |
| Brief and known | `triage/brief.py`, `export/known.py`, `search/query.py` filters | the above | `h1b brief --last` names module and scope; `export known` emits one title per line |

Parallel: the LLM stack, the wrapper, the rules and the brief are four disjoint units; the classify and summarize work needs the prompts, so it follows them inside the same lane.

### M3 — vectors and triage

| Work item | Files | Depends on | Done when |
| --- | --- | --- | --- |
| Embedder | `index/embeddings.py` | M2 | bge-m3 loads and returns 1,024-dim vectors; revision and input hash recorded; `embedding_cache` hits on re-run |
| Vector store | `store/vectors.py` | M0 store | the two LanceDB tables create, upsert, pre-filter and answer a probe query |
| Indexer | `index/indexer.py` | embedder, vector store | one command indexes every enriched report; `--reindex --model` rebuilds beside the old vectors |
| Hybrid search | `search/hybrid.py` | FTS, vector store | reciprocal rank fusion over fixtures; `--mode fts/vector/hybrid` all answer |
| Duplicates | `triage/newset.py`, `triage/duplicates.py` | hybrid search, M2 | candidates retrieved and judged on fixtures; thresholds read from config |
| Write path and decisions | `publish/actions.py`, `triage/decisions.py` | M0 client | dry run by default; `--yes` sends one state change; request hash idempotency proven in a test |
| Web UI v1 | `web/app.py`, `web/views.py`, templates | store, search | dashboard, report table and report page render sanitized fixtures; CSP and CSRF hold |

Parallel: the embedder and vector store are independent of the judge work; the write path (lane C) lands before `triage/decisions.py` uses it.

### M4 — compare

| Work item | Files | Depends on | Done when |
| --- | --- | --- | --- |
| Review parser | `compare/review_source.py` | M0 store | a real review file's `Issues` table and `### <id>.` sections parse into rows; a degraded table is flagged |
| Registry | `compare/registry.py` | parser | scanning `.review-work` registers runs idempotently and indexes issues (FTS + LanceDB) |
| Matcher | `compare/matcher.py` | registry, hybrid search | candidates pass the component, path and date gates on golden pairs |
| Judge and metrics | `compare/judge.py`, `compare/metrics.py` | matcher | golden pair → golden verdict; the metrics block computes from `comparison_item` |
| Lessons and report | `compare/lessons.py`, `compare/report.py` | judge | `compare/<id>.md` and `proposals.md` render; lessons start `proposed` |

Parallel: the parser and registry need no search and can start during M3; the matcher and judge wait for hybrid search. The golden review fixtures must be sanitized before they are committed (operator step).

### M5 — publishing

| Work item | Files | Depends on | Done when |
| --- | --- | --- | --- |
| Releases and gates | `github/releases.py`, `publish/gates.py` | M0 github auth | fix sha found from a PR; the compare-based release containment answers for gonka tags |
| Templates | `publish/templates.py` | M2 enrichment | advisory summary and description, the H1 comment with marker, and the import body render from fixtures |
| Write path hardening | `publish/actions.py` end-to-end, `publish/plan.py`, `publish/checklist.py` | M3 write path | the checklist prints; every request is dry-run until `--yes`; a re-run posts nothing twice |
| Import | `publish/import_h1.py` | templates | a review finding imports with weakness, scope, source and attachments; `finding_link` written |
| Advisory flow | `github/advisories.py` end-to-end, `publish/cve_sync.py` | gates | draft → publish → CVE request → CVE write-back, all idempotent, against the real repository (operator approved) |
| Reconciliation | `h1b publish status`, the `\[H1 #(\d+)\]` matching | the above | reporter-created copies in state `triage` are matched to reports |

Parallel: releases/gates and templates are disjoint; the advisory flow needs a live repository and is the last item.

### M6 — operations

| Work item | Files | Depends on | Done when |
| --- | --- | --- | --- |
| Pipeline runner | `run.py`, `h1b run` | all stages | one pass: sync → enrich → index → triage → brief, resumable after a kill |
| Schedule | `launchd/com.gonka.hackerone-bridge.run.plist` | runner | the plist installs and fires on the operator's machine |
| Status, backup, logs | `h1b status`, `h1b backup`, `h1b log tail` | store | `VACUUM INTO` plus the LanceDB copy plus attachments land in one backup directory |
| Corpus export | `export/corpus.py`, `export/html.py` | M2, filters | the rewarded corpus exports as markdown and JSONL; reporter names omitted by default |
| Category pages | web UI completion | M3 web v1 | the component, scope, kind and CWE pages render with bounty sums |

## 4. Parallelism rules

- Lane ownership: lane A owns `store/`, `sync/`, `h1/`; lane B owns `enrich/`, `llm/`, `index/`, `search/`, `triage/`, `compare/`, `export/`; lane C owns `cli.py`, `web/`, `github/`, `publish/`, `launchd/`, `run.py`. Lane A additionally owns the four contract files of P2 after M0.
- Cross-lane changes go through the integrator (lane A) as named requests: "add column `X` to `report_enrichment`", never a direct edit of another lane's file.
- Integration checkpoint at every milestone boundary: the full gate suite (`uv sync --frozen`, `ruff check`, `ruff format --check`, `mypy src`, `pytest -q`), `h1b doctor`, the fixture tests, and one live smoke (M1: one real sync page; M3: one real embedding and one hybrid query; M5: one dry-run publication plan).
- Three agents in parallel is the working maximum; a fourth joins only when a lane is blocked on an operator step (§5).
- Everything test-facing runs on fixtures and fakes; no lane needs the network except at the integration checkpoints.

## 5. Operator-in-the-loop (serial) steps

| # | Step | Gates |
| --- | --- | --- |
| 1 | Store the HackerOne token: `h1b auth login` with the organization token identifier and secret | M0 exit |
| 2 | `h1b doctor` against the real program: handle, scopes, weaknesses, GitHub permission | M0 exit |
| 3 | Record sanitized fixtures from real payloads (`h1b sync --record-fixtures`, identities stripped by hand) | M1 entry |
| 4 | First full sync of the real program (the ~9 minutes per 2,000 reports run) | M1 exit |
| 5 | Name the LLM endpoints and keys in `config.toml`; `h1b doctor` verifies them | M2 entry |
| 6 | Accept the retrieval eval numbers (recall@20/@8 on the program's duplicate pairs) | M3 and M4 exit |
| 7 | Confirm the repository advisory permission and review the first real advisory draft | M5 entry and exit |
| 8 | Install the launchd plist and let the base run unattended for a week | M6 exit |

## 6. Suggested sequencing

The Status column is the progress tracker: it updates at every milestone boundary, and the Milestones column traces each step back to the work items of §3. The Implementer column names the desired model per lane cell, following the standing mapping: `deepseek-v4-pro` (billed) for code whose tests are the gate, `glm-5.4` for semantic, security and judge work (prompts, templates, lessons, integrator reviews), `deepseek-flash` for mechanical and bulk work (`glm-5.3-flash` as the fallback tier); `local-ollama` is a runtime fallback, never an implementer. Model ids are the harness ids; the routing rows in `config.example.toml` use the provider names. Substitution rule: the review-system routing classes in `.claude/routing/routing.toml` decide a cell's class; when the zai coding-plan quota for `glm-5.4` is exhausted, a 5.4-class cell runs on the cursor paid model of the same class — `cursor/claude-sonnet-5-6#High` for writer/security cells — instead of downgrading the class.

| Step | Milestones | Lane A (ingest, store) | Lane B (intelligence) | Lane C (integration, publish) | Implementer per cell | Status |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | M0 | schema, repository, jobs, rawstore | config and taxonomy loaders | cli, doctor, auth, audit | A/B/C `deepseek-v4-pro` | done 2026-12-28 (`d6ad7da`); implemented in-session on `glm-5.3-flash`; M0's done-when closes with the operator's `h1b auth login` |
| 2 | M1 + M2 + M5 | full sync, raw archive end-to-end | llm stack, wrapper, prompts | releases and gates | A `deepseek-v4-pro` · B `deepseek-v4-pro`, prompts `glm-5.4` · C `deepseek-v4-pro` | code complete 2026-12-28, in-session on `glm-5.3-flash`; raw-archive end-to-end lands with the detail worker in step 3 |
| 3 | M1 + M2 + M5 | detail worker, incremental sync | rules, classify, summarizer | templates, write path | A `deepseek-v4-pro` · B `glm-5.4` · C `deepseek-v4-pro` + `glm-5.4` (templates) | code complete 2026-12-28 (lanes via subagents, integrated in-session); exit smokes await live data |
| 4 | M1 + M2 | attachments, FTS, read commands — M1 exit smoke | brief and known export — needs reports from step 3 | import-h1 | A `deepseek-v4-pro` + `deepseek-flash` · B `cursor/claude-sonnet-5-6#High` (writer class via cursor paid: coding-plan quota) · C `deepseek-v4-pro` | code complete 2026-12-28; M1 exit smoke awaits live data |
| 5 | M1 + M3 + M5 | integration: M1 done-when checklist | embedder, LanceDB, indexer | advisory flow (operator approved) | A `glm-5.4` (review) · B `deepseek-v4-pro` · C `glm-5.4` | pending |
| 6 | M3 + M6 | support lane B: schema additions via the integrator | hybrid search, duplicates, decisions — M3 exit smoke | web UI v1 | A `deepseek-v4-pro` · B `deepseek-v4-pro` · C `deepseek-v4-pro` + `deepseek-flash` | pending |
| 7 | M4 + M6 | integrator review of lanes B and C | parser, registry (could start at step 3) | runner, schedule, status, backup | A `glm-5.4` · B `deepseek-v4-pro` · C `deepseek-flash` | pending |
| 8 | M4 + M6 | corpus export and category pages with lane C | matcher, judge, lessons — M4 exit smoke | unattended week, fixes | A `deepseek-flash` · B `glm-5.4` + `deepseek-v4-pro` · C `glm-5.4` | pending |

Steps 1–3 run three lanes in parallel; from step 4 the lanes hand work to each other through the checkpoints of §4. Every implementer works under the same gates (`uv sync --frozen`, `ruff`, `mypy`, `pytest`) and the same test-first discipline: the model tier is a cost choice, not a correctness gamble.

## 7. Risks

| Risk | Mitigation |
| --- | --- |
| First-run downloads block lane B (torch and the 2.3 GB bge-m3 weights) | install the `local-embeddings` extra and warm the model cache in step 1, before M3 |
| JSON:API pagination and the 60-second `links.last` cache behave differently in production | fixtures recorded from real payloads; the watermark rules tested against them before the first live sync |
| Review-file format drift breaks the parser | golden fixtures from real review files, sanitized; a degraded parse is flagged, not fatal |
| HackerOne write permissions are narrower than expected | `h1b doctor` and the first dry-run write path exercise Report Management in M0/M3, not in M5 |
| LanceDB and SQLite drift apart on a crash | the job queue finishes unfinished index rows; `h1b doctor` counts reports missing vectors |
| The web UI grows past read-only scope creep | v1 stays read-only until M6; every write button is M5's publish service behind a confirmation |

## 8. Deliberately not planned

A Go port, a hosted-embedding switch, the Discord brief sink, attachment OCR and multi-program support stay out until the base has run unattended for a week ([design.md](design.md) §12). When one of them is wanted, it enters as a new milestone row here and in design.md §11, not as a change inside an existing one.
