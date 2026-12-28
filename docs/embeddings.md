# Embeddings

Purpose: how `hackerone-bridge` turns reports and review issues into vectors, where those vectors live, and how a model or a threshold change is justified before it ships. Readers: the operator who runs `h1b index`, `h1b search` and `h1b compare run`, and the engineer who changes `src/h1bridge/index/` and `src/h1bridge/store/vectors.py`. Decisions: D9 (the embedder and the store), D3 (the stack).

## 1. Decisions

| # | Decision | Verdict | Status |
| --- | --- | --- | --- |
| E1 | The embedder | `BAAI/bge-m3`, run locally through sentence-transformers, revision pinned to a commit of the model repository; MIT license, 1,024 dense dimensions, 8,192-token context, no instruction prefixes, CLS pooling | taken (D9) |
| E2 | The vector store | LanceDB, embedded under `storage.data_dir` / `storage.vectors_dir`; tables `report_vectors` and `review_issue_vectors`; SQLite stays the source of truth and LanceDB is derivable from it | taken (D3) |
| E3 | What is embedded | A fixed, field-labelled document template of the enriched fields plus the body head — never the raw report | taken |
| E4 | A model or template change | Indexed beside the old vectors under its own model name, then measured with the retrieval eval (§6) before the configuration flips | taken |
| E5 | Hosted embeddings | Opt-in through the `openai-embeddings` model row; every quality claim about a hosted model must pass the same eval first | taken |

## 2. What gets embedded

The embedding document is assembled by a versioned template (`index/templates.py`, `template_version` recorded on every vector), field-labelled so the model sees the roles:

Report:

```
Title: <report title>
Component: <component> | Kind: <kind> | CWE: <cwe> | Severity: <team severity>
Summary: <summary_short>
Impact: <impact_summary>
Entities: <entities — file paths, endpoints, message types, functions, versions>
Body: <first body_head_tokens tokens of the plain text, steps-to-reproduce preferred over proof-of-concept output>
```

Review issue: `Title`, `Severity`, `Kind`, `Where` (the rules and `file.go::Func` paths), `Flow` (the call chain), `Affects` — the fields the review file already carries, so an issue document names the same code anchors a report names.

Why the LLM summary is inside the document: duplicate detection compares root causes, and the summary is the root-cause statement the report's own noisy text hides. The cost is a dependency: a change to the summary model or prompt changes the vectors, which is why `input_hash` (the enrichment hash) is part of every vector row and why the template version is recorded. A body-only alternative stays available as a template variant for A/B runs of the eval.

## 3. Normalization, modes and pooling

- Text normalization before the model: Unicode NFC, whitespace collapsed, Markdown markers stripped except inside code spans and fenced blocks (identifiers survive intact), truncation at the model context (8,192 tokens for bge-m3; the template keeps documents near 1,000 to 3,000 tokens, so nothing is cut in practice).
- Modes: the stored vectors are **document** vectors. The web UI and `h1b search` embed short natural-language queries in **query** mode. Duplicate and compare matching is document-to-document — the new report's document vector queries the stored report or issue vectors — because both sides are long texts. bge-m3 uses no prefixes; for Qwen3, E5 or nomic the `instruction_document` and `instruction_query` keys carry the prefixes those models require.
- Pooling and normalization: the model's own pooling (CLS for bge-m3), then L2 normalization, so cosine similarity is a dot product.

## 4. The store

`storage.vectors_dir` (default `lancedb`, under the data directory) holds one LanceDB database with two tables:

| Table | Rows | Columns |
| --- | --- | --- |
| `report_vectors` | One per report and embedding model | `report_id`, `vector` (fixed-size list of 1,024 float32), `embedding_model`, `model_revision`, `template_version`, `input_hash`, `component`, `kind`, `state`, `severity`, `submitted_at` |
| `review_issue_vectors` | One per registered review issue and embedding model | `run_id`, `issue_id`, `vector`, `embedding_model`, `model_revision`, `component`, `status` |

Rules:

- Below roughly 10,000 rows a table searches flat, which is exact; `vectors.py` creates the ANN index once a table passes that size and records the index state in `sync_state` so `h1b status` can show it.
- `component`, `kind`, `state` and `model` are scalar columns used as `where()` pre-filters: the duplicate retrieval filters to non-spam reports, the compare retrieval filters to the report's component, every query filters to the current model and revision.
- SQLite is the source of truth. `h1b index --rebuild` drops and refills the LanceDB tables from the SQLite rows and `embedding_cache` without calling the model again; the two stores are kept consistent by writing both inside one indexer transaction per report.
- The price of two stores is real: a crash between the SQLite write and the LanceDB write leaves a report without vectors. The indexer marks such reports in the `job` queue (`kind = index`), so the next `h1b run` finishes them; `h1b doctor` reports a count of rows present in SQLite but missing from the vector tables.

## 5. Cache and provenance

- `embedding_cache` in SQLite: key `sha256(model, revision, instruction, text)`, value the vector. Re-indexing, re-enriching or rebuilding never re-computes an unchanged text, and the cache is what makes a model swap cheap to evaluate.
- Every vector row carries `embedding_model`, `model_revision`, `template_version` and `input_hash`. The revision is pinned in `embeddings.revision` at setup (a commit sha of the model repository); a floating `main` is allowed only for a first evaluation run.
- A model swap: `h1b index --model <name> --reindex` (vectors land beside the old ones), `h1b eval retrieval --model <name>`, and only then flip `embeddings.model`. The old vectors are dropped with `h1b index --drop-model <name>` after the flip.

## 6. Retrieval evaluation

The program labels the task for free: every report HackerOne closed as `duplicate` names its original through `original_report_id`, and every operator duplicate decision in `duplicate_candidate` adds a labeled pair. `h1b eval retrieval --model <name>` measures, over that set:

| Metric | Question | Current threshold |
| --- | --- | --- |
| recall@20 | Is the canonical original inside the candidate list the judge would receive? | must not drop by more than 1 point versus the incumbent |
| recall@8 | Is it inside what the LLM judge sees? | must not drop |
| MRR@20 | How high does the original rank? | reported, not gated |
| hybrid vs fts vs vector | Which list carries the recall? | reported per mode |

The compare side is evaluated on the pairs the operator has confirmed or overturned in earlier comparisons (`comparison_item.overturned_by`), same metrics. A new model, template or threshold ships only when the eval says it does not lose recall; the eval result is written to `exports/eval/<date>/<model>.md`.

## 7. Model alternatives (open weights)

Ranked for this task — English security prose mixed with code identifiers, document-to-document matching, reproducibility:

| Model | Dims / ctx | Size | License | Note |
| --- | --- | --- | --- | --- |
| `BAAI/bge-m3` — chosen (E1) | 1,024 / 8,192 | 560 M | MIT | Multilingual, dense + sparse + ColBERT, no prefixes; the most operationally boring choice |
| `Qwen/Qwen3-Embedding-0.6B` | 1,024 / 32k | 0.6 B | Apache-2.0 | Instruction-aware, Matryoshka; the first upgrade candidate if the eval shows bge-m3 is weak (4B/8B variants are stronger and heavier) |
| `Snowflake/snowflake-arctic-embed-l-v2.0` | 1,024 / 8,192 | 568 M | Apache-2.0 | Distilled from a Qwen retriever onto a bge-m3 base; MRL to 256; drop-in rival |
| `Alibaba-NLP/gte-multilingual-base` | 768 / 8,192 | 305 M | Apache-2.0 | Fast and small; weaker |
| `intfloat/e5-mistral-7b-instruct` | 4,096 / 32k | 7 B | MIT | Older but strong; heavy for an operator laptop |
| `nomic-ai/nomic-embed-text-v2-moe` | 768 / 8,192 | 475 M | Apache-2.0 | MoE, English-focused, MRL |

Excluded on license regardless of quality (CC-BY-NC): `jina-embeddings-v3`, `nvidia/NV-Embed-v2`, `Salesforce/SFR-Embedding-2_R`, `Linq-AI/Linq-Embed-Mistral`. Avoided for context: `mixedbread/mxbai-embed-large-v1` and the 512-token e5/bge-small/MiniLM models — the documents are 1,000 to 3,000 tokens.

Optional rerankers for a later stage (between the candidate list and the LLM judge, to save judge calls): `Qwen3-Reranker-0.6B/4B/8B`, `BAAI/bge-reranker-v2-m3`.

## 8. Configuration

Every key lives in `config.example.toml`:

| Key | Default | Meaning |
| --- | --- | --- |
| `storage.vectors_dir` | `lancedb` | The LanceDB directory, under `storage.data_dir` |
| `embeddings.backend` | `local` | `local` (sentence-transformers) or `hosted` (the `openai-embeddings` model row) |
| `embeddings.model` | `BAAI/bge-m3` | The local model |
| `embeddings.revision` | `""` | Pin to a commit sha of the model repository at setup |
| `embeddings.dimensions` | `1024` | bge-m3 dense output |
| `embeddings.body_head_tokens` | `2000` | How much of the body joins the document |
| `embeddings.batch_size` | `32` | Documents per forward pass |
| `embeddings.device` | `auto` | `mps` on Apple Silicon, `cpu` otherwise |
| `embeddings.instruction_document`, `embeddings.instruction_query` | `""` | Prefixes for models that require them; empty for bge-m3 |
