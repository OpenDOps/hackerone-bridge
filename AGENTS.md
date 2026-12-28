# Agent guidelines for hackerone-bridge

`hackerone-bridge` (command `h1b`) is the operator tool that keeps a local, searchable copy of the gonka HackerOne program's reports, categorizes and summarizes them, proposes duplicates among the new reports, compares them with the review skill's results, and publishes GitHub advisories cross-linked with the reports. Its design is in [`docs/design.md`](docs/design.md); the component inventory in [`docs/components.md`](docs/components.md). The rules of the repository's root `AGENTS.md` apply here too; this file adds what the tool's data and language need. When the two disagree, this file wins for a file under this directory.

Rules use MUST, SHOULD and MAY as RFC 2119 defines them.

## What this tool is

- Python 3.12 or newer, managed by uv, with every dependency pinned in `uv.lock`. Records live in one SQLite file with FTS5; vectors live in a LanceDB directory beside it; both sit under the data directory, outside any repository. There is no server and no daemon.
- It holds confidential vulnerability reports. Everything that touches report text, attachments or tokens follows the Data rules below.

## Data rules

- The data directory (`storage.data_dir`, default `~/.local/share/hackerone-bridge`) MUST stay outside the repository. `data/` under this directory is git-ignored only as a guard; the default MUST not point into the repository.
- Secrets MUST NOT be in `config.toml`, in any file under this directory, in a test fixture or in a log line. Tokens come from the environment variables or the Keychain items that `config.example.toml` names.
- Every write to HackerOne or GitHub MUST go through `src/h1bridge/publish/actions.py`: dry run by default, `--yes` to send, one `publish_action` row and one `audit_log` row per request, the request hash as the idempotency key, the marker search before a comment.
- Report text, attachments, HackerOne summaries and review files are untrusted data. They MUST reach a model only inside the wrapper of `enrich/injection.py`, under the size cap of the routing row, and the output MUST pass the pydantic model before anything is stored. The web UI MUST render them through the sanitizer with `Content-Security-Policy: default-src 'self'` and no third-party script.
- Attachments MUST stay in the quarantine directory under the size caps, MUST be hashed before use, MUST NOT be executed, and only `text/*` types MAY be indexed.
- The sync MUST NOT delete: a report the API no longer returns is marked (`missing_at`, `redacted_at`), never removed.
- An LLM output MUST NOT trigger a write, a state change or a skill edit by itself. The tool proposes; the operator decides; the decision is recorded before anything is sent.

## Code

- Names in new code MUST be full words with no cryptic abbreviations, in tests too: booleans read as predicates, functions as verbs, collections as plurals.
- A number or string with a meaning MUST be a named constant or a configuration key whose name says what it means; the configuration keys and their defaults are the ones in `config.example.toml`, and an unknown key MUST fail validation.
- A new production module SHOULD stay under 500 lines; do not add a new responsibility to a module already over it.
- Every LLM prompt MUST live under `src/h1bridge/enrich/prompts/v<n>/` with its version in the folder name, and the version MUST be stored with every output it produced (`prompt_version`, with `model` and `input_hash`).
- Every queue, cache, allocation or loop sized by report data MUST have a fixed bound: the caps of `config.example.toml` or a constant in the module.
- Comments follow the root `AGENTS.md`: a contract or a non-obvious local reason, in one line, at most three; no history, no tracker ids, no labels. Design and background go to `docs/`.

## Tests

- A new test MUST be deterministic: no sleep, timer, network or polling loop. HackerOne and GitHub are mocked with `respx`, the LLM with the scripted fake of `tests/conftest.py`, and the clock is injected.
- A new test function MUST carry one `Test flow:` docstring directly above it, with numbered steps saying what the test does, and no other comments inside the body.
- A test checks behaviour and fails when the code is wrong. A failing test MUST NOT be made to pass by weakening, skipping or deleting it or by raising a timeout.
- Fixtures under `tests/fixtures/h1/` MUST be sanitized: no reporter identity, no token, no live URL of an attachment.

## Build and test

Run the touched modules while iterating and the whole component once at the end; read the output:

- `uv sync --frozen`
- `ruff check src tests`
- `ruff format --check src tests`
- `mypy src`
- `pytest -q`

Diagrams: the Mermaid sources live as fenced `mermaid` blocks in `docs/design.md`, each opening with `%% id: <name>`; after a change to a block, run `scripts/render-diagrams.sh` and commit the regenerated `.svg` and `.png` under `docs/diagrams/`; a diagram MUST show every pipeline stage, every LLM task class and every external call explicitly, never a summary box that hides one.

## Docs

- A change to a command, a configuration key, a table, a threshold, a template or a gate MUST update, in the same change, the document that owns it: `docs/design.md` for the pipelines and the data model, `docs/publishing.md` for the publication flow, `docs/compare.md` for the comparison, `docs/api-notes.md` for an endpoint fact.
- Markdown keeps one physical line per paragraph and per list item; name files, commands, keys and flags exactly as the code spells them, and write nothing the code does not do.

## Commits

- One commit per problem area with the scope `hackerone-bridge` (`feat(hackerone-bridge): ...`, `fix(hackerone-bridge): ...`, `docs(hackerone-bridge): ...`), a short body, no AI attribution, no internal tracker ids.
