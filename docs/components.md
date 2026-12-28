# Components

Every component `hackerone-bridge` needs, with its responsibility, inputs, outputs and dependencies. Paths are relative to `hackerone-bridge/`. "M" is the milestone of [design.md](design.md) §11 that delivers the component. Nothing here exists yet; this is the inventory the implementation builds from.

## 1. Interfaces

| Component | Responsibility | Inputs | Outputs | Depends on | M |
| --- | --- | --- | --- | --- | --- |
| `src/h1bridge/cli.py` | The Typer application; command groups `auth`, `config`, `doctor`, `sync`, `rebuild`, `enrich`, `index`, `search`, `report`, `brief`, `triage`, `compare`, `publish`, `export`, `serve`, `run`, `status`, `backup`, `log`; every command prints a table by default and JSON with `--json` | The parsed configuration, the command line | Exit code 0 on success, 2 on a usage error, 3 on an unresolved dependency (token, endpoint), 4 on a refused write without the yes flag | `config.py`, every stage and service | M0–M6 |
| `src/h1bridge/web/app.py` | The FastAPI application: session token, `Content-Security-Policy: default-src 'self'`, CSRF check on every POST, routes that call the same services the CLI calls | HTTP on `web.host:web.port` | HTML and JSON | `web/views.py`, stages, services, store | M3 |
| `src/h1bridge/web/views.py`, `web/templates/*.html`, `web/static/htmx.min.js` | The pages: dashboard, `/reports`, `/reports/{id}`, `/categories/...`, `/compare/{id}`, `/publish/{id}`; htmx is vendored at a pinned version so no third-party script loads | Template data from the services | Sanitized HTML (report markdown through `nh3`, no raw HTML) | `app.py` | M3, M6 |
| `launchd/com.gonka.hackerone-bridge.run.plist` | An example launchd agent that runs `h1b run` every 900 seconds; installed by hand with `launchctl`, never by the project | The schedule | One `h1b run` per interval | `cli.py` | M6 |

## 2. Clients

| Component | Responsibility | Inputs | Outputs | Depends on | M |
| --- | --- | --- | --- | --- | --- |
| `src/h1bridge/h1/client.py` | HTTP Basic authentication, base URL `https://api.hackerone.com/v1`, the two token buckets, `Retry-After` on 429, exponential backoff on 5xx, the pagination helper that follows `links.next`, JSON:API error parsing, the user agent `hackerone-bridge/<version>` | Requests from the other `h1/` modules | Parsed JSON:API documents or a typed error | `h1/auth.py`, `httpx` | M0 |
| `src/h1bridge/h1/auth.py` | Resolves the token identifier and token from `H1BRIDGE_H1_API_IDENTIFIER` and `H1BRIDGE_H1_API_TOKEN`, then from Keychain (`security find-generic-password -s hackerone-bridge -a h1-api`); `h1b auth login` stores them | Environment, Keychain | Credentials in memory | none | M0 |
| `src/h1bridge/h1/scopes.py` | `GET /v1/me/programs`, `GET /v1/programs/{handle}`, `GET /v1/programs/{handle}/structured_scopes`, `GET /v1/programs/{handle}/weaknesses` | The handle | Program, scopes and weaknesses | `client.py` | M0 |
| `src/h1bridge/h1/reports.py` | `GET /v1/reports` with the filters and sort, `GET /v1/reports/{id}`, `POST /v1/reports` (import) | Filters, ids, the import payload | Report documents | `client.py` | M0, M5 |
| `src/h1bridge/h1/activities.py` | `GET /v1/incremental/activities`, `GET /v1/activities/{id}`, and the report writes `POST /v1/reports/{id}/activities`, `POST /v1/reports/{id}/state_changes`, `POST /v1/reports/{id}/severities`, `POST /v1/reports/{id}/summaries`, `PUT /v1/reports/{id}/cves`, `POST /v1/reports/{id}/issue_tracker_reference_id`, `POST /v1/reports/{id}/disclosure_requests` | The watermark, the write payloads | Activities, updated reports | `client.py` | M1, M3, M5 |
| `src/h1bridge/h1/attachments.py` | `POST /v1/reports/attachments` (multipart) and the download of an `expiring_url` under the size cap | Files, URLs | Attachment ids, quarantined files with SHA-256 | `client.py` | M1, M5 |
| `src/h1bridge/github/auth.py` | The token from `GH_TOKEN`, then `gh auth token`, then Keychain (`-a github`); the header `X-GitHub-Api-Version: 2026-03-10` | Environment, `gh`, Keychain | The token in memory | none | M5 |
| `src/h1bridge/github/advisories.py` | `GET` and `POST /repos/{owner}/{repo}/security-advisories`, `GET` and `PATCH /repos/{owner}/{repo}/security-advisories/{ghsa_id}`, `POST .../{ghsa_id}/cve`, `GET /advisories?ghsa_id=` | The advisory fields | Advisory documents | `auth.py`, `httpx` | M5 |
| `src/h1bridge/github/releases.py` | `GET /repos/{owner}/{repo}/pulls/{n}`, `GET .../tags`, `GET .../releases`, `GET .../compare/{base}...{head}` to decide whether a tag contains the fix commit | PR number or commit sha | The fix sha, the first release tag that contains it | `auth.py` | M5 |

## 3. Store

| Component | Responsibility | Inputs | Outputs | Depends on | M |
| --- | --- | --- | --- | --- | --- |
| `src/h1bridge/store/migrations/V<n>__<name>.sql` | The schema of [design.md](design.md) §5 and its migrations, applied when the database opens | The database file | A migrated database | `sqlite3` | M0 |
| `src/h1bridge/store/repository.py` | The connection (WAL, foreign keys, busy timeout), the unit of work, the upserts of every table, the selection queries the services use | Rows | Rows | schema | M0 |
| `src/h1bridge/store/jobs.py` | The queue: claim a `pending` job in one transaction, heartbeat, `done`, `failed` after `attempts`, `needs_operator` | `job` rows | Claimed jobs | `repository.py` | M0 |
| `src/h1bridge/store/fts.py` | The FTS5 table, the identifier splitter for `report_token`, the BM25 query | Text | Ranked report ids | `repository.py` | M1 |
| `src/h1bridge/store/vectors.py` | Opens the LanceDB directory, creates the `report_vectors` and `review_issue_vectors` tables (one row per document and embedding model, with `component`, `kind`, `state`, `model` as pre-filter columns), creates the ANN index past roughly 10,000 rows, upserts and queries with `where()` filters | Vectors, filters | Ranked document ids | `lancedb`, `pyarrow` (pinned) | M3 |
| `src/h1bridge/store/rawstore.py` | Writes and reads the zstd raw archive, computes the content hash, applies the retention rule | Report payloads | `raw/report/<id>/<fetched_at>.json.zst` | `zstandard` | M1 |

## 4. Pipeline stages

| Component | Responsibility | Inputs | Outputs | Depends on | M |
| --- | --- | --- | --- | --- | --- |
| `src/h1bridge/sync/scopes.py` | Syncs the program, the structured scopes and the weaknesses; writes `sync_state.scopes_synced_at` | The handle | `program`, `structured_scope`, `weakness` rows | `h1/scopes.py`, store | M0 |
| `src/h1bridge/sync/full.py` | Pages through `GET /v1/reports` and upserts the summaries; writes `reports_full_done_at` | The handle | `report` rows without details | `h1/reports.py`, store | M1 |
| `src/h1bridge/sync/incremental.py` | Pages through the incremental activities with the overlap, advances the watermark after the last page, collects the affected report ids, runs the two safety-net queries | The watermark | `activity` rows, the report ids to refresh, the new-report set | `h1/activities.py`, `h1/reports.py`, store | M1 |
| `src/h1bridge/sync/details.py` | Fetches `GET /v1/reports/{id}` for the selected ids with `h1.concurrency` workers, writes the raw archive, upserts `report`, `report_body`, `activity`, `bounty`, `swag`, `summary`, `attachment`, enqueues the jobs | Report ids | The stored reports, `job` rows | `h1/reports.py`, `rawstore.py`, store | M1 |
| `src/h1bridge/sync/attachments.py` | Downloads attachments when enabled, under the two size caps, into the quarantine directory; extracts `text/*` into the index | `attachment` rows | Files, `attachment.local_path`, `sha256` | `h1/attachments.py`, `fts.py` | M1 |
| `src/h1bridge/enrich/scope.py` | Maps a report's `structured_scope` to the `structured_scope` row | `report` | `report.scope_id` | store | M2 |
| `src/h1bridge/enrich/component.py` | Applies the `[[components]]` rules of `taxonomy.toml` to the scope asset, the title and the body; records the rule id and the matched text | `report`, `report_body`, `taxonomy.toml` | A component with `component_source = "rule:<id>"` and evidence | `taxonomy.py` | M2 |
| `src/h1bridge/enrich/classify.py` | The LLM fallback for the component and the proposal of kind and CWE | The untrusted-wrapped text, the closed lists | A component or `unmapped`, a kind, a CWE, each with its source | `llm/`, `injection.py`, `schemas.py` | M2 |
| `src/h1bridge/enrich/summarizer.py` | Writes `summary_short`, `impact_summary`, `entities` and `keywords` | The untrusted-wrapped text | `report_enrichment` fields with `model`, `prompt_version`, `input_hash` | `llm/`, `injection.py`, `schemas.py` | M2 |
| `src/h1bridge/enrich/injection.py` | The untrusted-text wrapper, the size cap, the instruction-like output filter | Text | A wrapped prompt, a flag | none | M2 |
| `src/h1bridge/enrich/prompts/v<n>/*.md`, `enrich/schemas.py` | The versioned prompt templates of the five task classes and the pydantic models their outputs must pass | — | — | `pydantic` | M2–M5 |
| `src/h1bridge/index/embeddings.py` | The embedder: `BAAI/bge-m3` through sentence-transformers on MPS or CPU by default (`embeddings.model`, `embeddings.revision` pinned), a hosted `openai-embeddings` model row as the opt-in; document and query instruction modes; writes `embedding_cache`; records model, revision and input hash with every vector | Text batches, instruction modes | Vectors with provenance | `sentence-transformers`, `torch` (extra `local-embeddings`), config | M3 |
| `src/h1bridge/index/indexer.py` | Writes `report_fts`, `report_token` and the LanceDB vector rows for a report; `h1b index --reindex --model <name>` rebuilds one embedding model from `embedding_cache` | `report`, `report_enrichment`, `report_body` | Index rows | `fts.py`, `vectors.py`, `embeddings.py` | M3 |
| `src/h1bridge/triage/newset.py` | Computes the new-report set and keeps it after every sync | `report` rows | The set of untriaged ids | store | M3 |
| `src/h1bridge/triage/duplicates.py` | Retrieves the candidates, prefers the same scope or component, cuts to `dedupe.judged`, asks the `duplicate_judge` task, writes `duplicate_candidate` rows | The new report, `search/hybrid.py`, `llm/` | Candidates with verdicts | search, llm | M3 |
| `src/h1bridge/triage/decisions.py` | Records `duplicate_candidate.decided` and `triage_decisions` for unique reports; applies the decisions through `publish/actions.py` when the yes flag is given | Operator decisions | `audit_log`, HackerOne writes | `publish/actions.py` | M3 |
| `src/h1bridge/triage/brief.py` | Builds `triage_brief` and its items, renders markdown and JSON, posts to the optional webhook | The new-report set, the candidates | `exports/brief/<ts>.md`, the webhook post | store | M2 |
| `src/h1bridge/compare/review_source.py` | Parses a review file: the title line (repository, PR, title), the header fields (head sha, date, skill, version), `## Decisions` (`### D<n>. <title>`), the `## Issues` table and the `### <id>. <title>` sections with their `**Where:**`, `**Flow.**`, `**Severity:**`, `**Role:**`, `**When:**`, `**Status:**` paragraphs; later a second source adapter for the review store | Review markdown | `review_run`, `review_issue` rows | store | M4 |
| `src/h1bridge/compare/registry.py` | Scans `compare.review_roots`, hashes each file, registers new or changed runs idempotently, and indexes their issues (`review_issue_fts` in SQLite, `review_issue_vectors` in LanceDB) | The roots | Registered and indexed runs | `review_source.py` | M4 |
| `src/h1bridge/compare/matcher.py` | Per report: candidate review issues by hybrid retrieval, then the component, path and date gates | The report, the registry | Candidate pairs | search, store | M4 |
| `src/h1bridge/compare/judge.py` | Runs the `compare_judge` task on at most `compare.judged` pairs per report | Pairs | Verdicts with `why_code`, confidence and evidence | `llm/` | M4 |
| `src/h1bridge/compare/metrics.py` | Recall and precision by component, kind, severity and bounty | `comparison_item` rows | The metrics block | store | M4 |
| `src/h1bridge/compare/lessons.py`, `compare/report.py` | Maps every `missed` and `partial` verdict to a lesson with the proposed artefact for the review skill; renders `compare/<id>.md` and `proposals.md` | Verdicts, `taxonomy.toml` `[[why_codes]]` | `lesson` rows, two markdown files | store | M4 |
| `src/h1bridge/publish/plan.py` | Builds the `publication` record per report: the linked review issue, the fix PR and sha, the release tag, the advisory fields, the checklist | The report, its enrichment, `github/releases.py` | `publication` rows, the checklist markdown | github | M5 |
| `src/h1bridge/publish/gates.py` | Decides `fix merged` (the PR is merged) and `release tagged` (`compare/{tag}...{sha}` is `behind` or `identical`), and never lets `publish advisory` run before both hold unless the operator passes `--override-gate <name>` | The PR, the sha, the tags | The gate states | `github/releases.py` | M5 |
| `src/h1bridge/publish/templates.py` | Renders the advisory summary (`advisory_title_prefix` + title), the description (impact, attack path, affected versions, fix, references, "Reported through HackerOne" with the report URL, credits), the HackerOne comment (advisory link, CVE, marker) and the import report body | The report, the enrichment, the review issue | Text | none | M5 |
| `src/h1bridge/publish/import_h1.py` | Imports a review finding that is not on HackerOne: resolves `weakness_id` from the CWE, uploads the proof-of-concept attachments, posts `POST /v1/reports` with `source = "hackerone-bridge/review:<run>"`, writes `finding_link` | The review issue | A HackerOne report id | `h1/reports.py`, `h1/attachments.py` | M5 |
| `src/h1bridge/publish/actions.py` | The only path to a write: dry-run by default, `--yes` to execute, one `publish_action` row per request, the marker search before a comment, the refusal when the same request hash already succeeded | A planned action | The request, the response, the ledger rows | `h1/`, `github/`, `audit/` | M3, M5 |
| `src/h1bridge/publish/cve_sync.py` | After `request_cve`: polls the advisory on every `h1b run`, and when `cve_id` appears writes it to the publication, to `PUT /v1/reports/{id}/cves` and, best effort, to `POST /v1/reports/{id}/issue_tracker_reference_id` | The publication | The CVE on both sides | `github/advisories.py`, `h1/activities.py` | M5 |

## 5. Services

| Component | Responsibility | Inputs | Outputs | Depends on | M |
| --- | --- | --- | --- | --- | --- |
| `src/h1bridge/search/hybrid.py` | Reciprocal rank fusion of the FTS and vector lists with `search.rrf_k`, the filters, `top_k` | A query, filters | Ranked report ids with both ranks | `fts.py`, `vectors.py` | M3 |
| `src/h1bridge/search/query.py` | The filter grammar shared by `h1b search`, `h1b export corpus` and the web UI: `state in (resolved, triaged) and rewarded and component = devshard and submitted after 2026-11-01` | A filter string | SQL predicates | `repository.py` | M2 |
| `src/h1bridge/llm/provider.py` | The OpenAI-compatible chat client with `response_format` of kind JSON schema, timeout `llm.request_timeout_seconds`, `llm.max_retries`, temperature from the routing row | Messages, the schema | Parsed JSON or a typed error | `httpx` | M2 |
| `src/h1bridge/llm/routing.py` | Resolves a task class to the first model of its `[[routing.tasks]]` chain that answers; `--routing <file>` replaces the table for one command | The task class | The model row | config | M2 |
| `src/h1bridge/llm/cost.py` | Writes `llm_call` (tokens, latency, model, prompt version, input hash) and enforces `llm.daily_token_budget` | Every call | `llm_call` rows, the budget state | store | M2 |
| `src/h1bridge/export/corpus.py` | The training corpus under `exports/corpus/<date>/` in markdown or JSONL, with the sanitization of [design.md](design.md) §6.6 | The filter string | Files | `search/query.py` | M6 |
| `src/h1bridge/export/known.py` | The titles-only `--known` file for the review skill | Component, state | One title per line | store | M2 |
| `src/h1bridge/export/markdown.py`, `export/html.py` | Report and brief renderings for `h1b report get --markdown` and `h1b export html` | Rows | Markdown, static HTML | store | M3 |
| `src/h1bridge/audit/log.py` | `log/audit.jsonl`: one line per write, decision, gate override and token change, with the request hash and never a credential | Events | The log | none | M0 |
| `src/h1bridge/run.py` | One pipeline pass in the order sync, `enrich`, `index`, `triage`, `brief`; compare and publish are never scheduled | The queue | The run summary | every stage | M6 |

## 6. Configuration and taxonomy

| Component | Responsibility | Inputs | Outputs | Depends on | M |
| --- | --- | --- | --- | --- | --- |
| `src/h1bridge/config.py` | The pydantic models of every key in [config.example.toml](../config.example.toml) with `extra = "forbid"`; unknown keys fail; `h1b config validate` prints the resolved values | `config.toml`, environment | The validated configuration | `pydantic` | M0 |
| `config.toml` | The operator's file; git-ignored; `config.example.toml` is the template | — | — | — | M0 |
| `src/h1bridge/taxonomy.py` | Loads and validates `taxonomy.toml` (`version`, `[[components]]` with their rules, `kinds`, `cwe_to_kind`, `[[why_codes]]` with their targets); the loaded version is part of `input_hash` | `taxonomy.toml` | The taxonomy | `pydantic` | M2 |
| `taxonomy.toml` | Operator-owned data; `taxonomy.example.toml` is the seed for gonka | — | — | — | M2 |

## 7. Tooling

| Component | Responsibility | M |
| --- | --- | --- |
| `pyproject.toml`, `uv.lock` | The uv project: `requires-python = ">=3.12"`, every dependency pinned in the lock file; `lancedb` with `pyarrow` are core (the vector store), `sentence-transformers` with `torch` live in the extra `local-embeddings`, and `dev` carries pytest, ruff, mypy | M0 |
| `.gitignore` | `.venv/`, `__pycache__/`, `data/`, `*.sqlite*`, `config.toml`, `.pytest_cache/`, `.mypy_cache/`, `.ruff_cache/`; `taxonomy.toml` is committed because it holds no report data | M0 |
| `tests/conftest.py` | The fake HackerOne and GitHub transports (the `httpx.MockTransport` handler), the scripted fake LLM, the fake embedder (deterministic hashed vectors), the injected clock, the temporary data directory (SQLite and LanceDB) | M0 |
| `tests/fixtures/h1/*.json` | Sanitized recordings: a list page, a full report, an activities page, a 429 with `Retry-After`, a 404 | M1 |
| `tests/fixtures/reviews/*.md` | Golden review files in the real format, one with the `Issues` table and issue sections, one truncated | M4 |
| `tests/fixtures/injection/*.md` | Reports whose text tries to instruct the model or the operator | M2 |
| `tests/test_*.py` | One module per component group; the cases listed in [design.md](design.md) §9 | M0–M6 |
| `scripts/render-diagrams.sh` | Renders `docs/diagrams/*.mmd` to SVG and PNG with `@mermaid-js/mermaid-cli` 12.2.0 through npx, using the system Chrome when it exists | now |
| `docs/` | The design, this inventory, the API notes, the runbook, the comparison method and the diagrams | now |

## 8. External services the system depends on and does not build

| Service | What it gives | Called by |
| --- | --- | --- |
| HackerOne API v1 (Customer API) | Reports, activities, scopes, weaknesses, the triage and import writes | `h1/` |
| GitHub REST API | Repository security advisories, CVE requests, PRs, tags, releases, compare | `github/` |
| LLM endpoints (OpenAI-compatible chat completions with JSON schema output) | `summary`, `classify`, `duplicate_judge`, `compare_judge`, `advisory_writer` | `llm/` |
| Embedding endpoint (OpenAI-compatible `/embeddings`) or sentence-transformers | Vectors for `report_embedding` | `index/embeddings.py` |
| The review files under `.review-work/` | The review skill's results | `compare/review_source.py` |
| macOS Keychain, launchd | Secret storage and the schedule | `auth.py`, `launchd/` |
