# hackerone-bridge

`hackerone-bridge` (command `h1b`) is the operator tool of the gonka HackerOne program: it keeps a local, searchable copy of every report the program received, gives each report a short summary and categories (scope, component, kind, CWE), detects duplicates among the reports that wait for triage, measures the review skill against the reports, and publishes GitHub security advisories that are cross-linked with the reports. It is not a network component and nothing of it ships.

Status: design (2026-12-28). Nothing under `src/` exists yet; the documents here are the contract the implementation follows.

## Read in this order

| Document | What it holds |
| --- | --- |
| [`docs/design.md`](docs/design.md) | The system design: decisions, architecture, data model, pipelines, security, configuration, testing, milestones, open questions |
| [`docs/components.md`](docs/components.md) | Every component with its responsibility, inputs, outputs and dependencies |
| [`docs/api-notes.md`](docs/api-notes.md) | The HackerOne and GitHub endpoints the design uses, with limits, permissions and caveats |
| [`docs/embeddings.md`](docs/embeddings.md) | How embeddings are computed and indexed: document templates, `BAAI/bge-m3`, the LanceDB layout, the cache and the retrieval eval |
| [`docs/overview-plan.md`](docs/overview-plan.md) | The implementation plan: work items per milestone, the three parallel lanes, the operator-in-the-loop steps, the risks |
| [`docs/publishing.md`](docs/publishing.md) | The publication runbook: gates, templates, the two-way link, idempotency, approvals |
| [`docs/compare.md`](docs/compare.md) | The comparison with the review skill: parser contract, gates, judge contract, the why-not list, lessons |
| [`docs/diagrams/`](docs/diagrams/) | Rendered SVG and PNG exports of the diagrams, whose Mermaid sources live inline in [`docs/design.md`](docs/design.md) |
| [`config.example.toml`](config.example.toml) | Every configuration key with its default |
| [`taxonomy.example.toml`](taxonomy.example.toml) | Components, kinds, CWE seeds and the why-not list, seeded for gonka |
| [`AGENTS.md`](AGENTS.md) | The rules and gates of this directory for agents and engineers |

## Diagrams

The Mermaid sources live inline in [`docs/design.md`](docs/design.md) as fenced `mermaid` blocks — VS Code (Mermaid preview) and GitHub render them in place. `scripts/render-diagrams.sh` exports every block to this directory as SVG and PNG:

- [Architecture](docs/diagrams/architecture.svg): the five layers and every component.
- [Dataflow](docs/diagrams/dataflow.svg): from the HackerOne API to the indexes, the brief, the comparison and the publication, with every LLM task class.
- [Sync sequence](docs/diagrams/sequence-sync.svg), [triage sequence](docs/diagrams/sequence-triage.svg), [compare sequence](docs/diagrams/sequence-compare.svg), [publish sequence](docs/diagrams/sequence-publish.svg).

Each has a `.png` beside the `.svg`.

## Quick start (what the implementation MUST satisfy)

```shell
cd hackerone-bridge
uv sync --frozen
cp config.example.toml config.toml && cp taxonomy.example.toml taxonomy.toml
h1b auth login                      # stores the HackerOne token identifier and token in the Keychain
h1b doctor                          # token, program handle, database, models, GitHub permission
h1b sync --full                     # every report, with the raw archive
h1b enrich && h1b index             # summaries, categories, FTS and vectors
h1b brief --last                    # new reports by module and scope, with duplicate proposals
h1b triage list && h1b triage apply # decide, then send the decisions with --yes
h1b compare register-reviews && h1b compare run --reports new-since:2026-11-01
h1b publish plan --report <id>      # the checklist; every following publish command is a dry run until --yes
h1b serve                           # http://127.0.0.1:8765
```

## Layout the implementation creates

```
hackerone-bridge/
  AGENTS.md  README.md  .gitignore  pyproject.toml  uv.lock
  config.toml (git-ignored)  taxonomy.toml (committed)  config.example.toml  taxonomy.example.toml
  docs/        design.md, components.md, api-notes.md, publishing.md, compare.md, diagrams/
  scripts/     render-diagrams.sh, render_diagrams.py
  src/h1bridge/  cli.py, config.py, taxonomy.py, run.py
                 h1/, github/, store/, sync/, enrich/, index/, triage/, compare/, publish/, search/, llm/, export/, audit/, web/
  launchd/     com.gonka.hackerone-bridge.run.plist (example)
  tests/       conftest.py, fixtures/, test_*.py
```

`hackerone-bridge/` sits in the gonka repository root as its own git repository (a plain nested repo, not a submodule). The outer repo ignores the path through `.git/info/exclude`, the same local-only mechanism that hides `.review-work/`, so the bridge's history and remote are independent and nothing of it enters the outer repository's commits.
