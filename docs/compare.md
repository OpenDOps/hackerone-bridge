# Comparison with the review skill

Purpose: how `h1b compare` answers, for every HackerOne report the program received, whether the review skill caught it, and when it did not, why — and turns the answer into proposals the operator can take into a skill-change plan. Readers: the operator who runs the comparison; the engineer who changes `src/h1bridge/compare/`. The comparison is called by the operator and never by the schedule.

## 1. What is compared

Two record sets that were written independently: the HackerOne reports (what the program received, with the program's verdict: triaged, rewarded, resolved, informative, duplicate) and the review files the skills wrote under `.review-work/` (what the skill found). The comparison is many-to-many: one report can match several review issues across runs, and one review issue can correspond to several reports (a class of bugs found twice). Verdicts are proposals of a judge model; the operator confirms or overturns them, and the confirmation is recorded.

## 2. The review-file contract

`compare/review_source.py` reads the shared review format of `review-core/templates/review-template.md`. What it depends on:

| Element | Form in the file | Read into |
| --- | --- | --- |
| Title | `# gonka PR 2495 (Upgrade v0.2.18) security audit` | `review_run.repository`, `pr_number`, `title` |
| Header and context | `## Context`, the `00-run.md` ledger beside the file (`target`, `audited`, `current` shas, `author`, `date`) | `review_run.head_sha`, `reviewed_at`, `skill`, `skill_version` (the SKILL.md `version` of the run, from the ledger or the header comment) |
| Decisions | `## Decisions` with `### D<n>. <title>` sections and the verdict lines | `review_decision` rows (id, title, verdict, auto-take or needs-human) |
| Issues table | `## Issues`: `| # | Severity | Issue | Role / Kind | When | Decision | Status | Git |`, one row per issue, `#` as `[M1](#anchor)` | `review_issue.id`, `severity`, `title`, `role`, `kind`, `when_text`, `decision_ids`, `status`, `git_links` |
| Issue sections | `### M1. <title>` with the paragraphs `**Severity:**`, `**Role:**`, `**When:**`, `**Status:**`, `**Where:**` (rules and `file.go::Func` paths), `**Reach.**`, `**Affects.**`, `**Flow.**`, `**Fix.**`, `**Trade-offs.**`, `**Challenge.**`, `**Decision:**`, `**Actual:**` | `review_issue.body_md`, `paths` (every `path.go` and `path.go::Func` token of `**Where:**` and `**Flow.:**`), `fix_status` |
| Status values | `🔴 Open`, `🟡 In progress`, `🟡 Paused`, `🟢 Done`, `🟢 Accepted`, `🟢 Overstated` | `review_issue.status` as `open`, `in_progress`, `paused`, `done`, `accepted`, `overstated` |

A file whose table has a different column count is parsed leniently by header names and the parse is recorded as `degraded`; the comparison lists degraded runs first. A file changes when its sha changes; the registry re-parses it and keeps the issue ids stable within the run (ids are the file's own `M1`, `L2`, ...). When the review store of `review-core/store-design.md` exists, a second source adapter replaces the parser and the tables stay the same.

## 3. Selecting what to compare

`h1b compare run --reports <selection> [--reviews <paths>] [--component <id>] [--since <date>] [--until <date>]`.

- `--reports` selects HackerOne reports: ids, `new-since:<date>`, `component:<id>`, `kind:<id>`, `rewarded`, `state:resolved`, or `all`.
- `--reviews` limits the runs; the default is every registered run.
- Per report, candidate runs are those whose `paths` or PR touch the report's component (from `report_enrichment.component` and the `entities` paths), and whose `reviewed_at` is not after the fix date of the report (the fix date is the merge time of the fix PR when the publication record knows it, otherwise the report's `closed_at`). A run after the fix can still be compared with `--include-later-runs`, which answers "would the skill catch it today" instead of "did it catch it in time".

## 4. Matching

1. Retrieval: a hybrid query with the report's `summary_short`, `impact_summary`, `entities` and keywords against the review issues' titles, `**Where:**` and `**Flow.:**` text returns `compare.candidates` (20) issues. Both corpora are indexed at registration time: `review_issue_fts` in SQLite and the `review_issue_vectors` LanceDB table, embedded with the same model as the reports ([embeddings.md](embeddings.md)), so reports and issues go through one retrieval path.
2. Gates: the component overlap (report component against the run's component set), the path overlap (report entity paths against `review_issue.paths`), the date gate of §3. A pair that fails the component gate is kept only when the path gate passes, since a report on `devshard` can sit in `x/inference`.
3. Judge: at most `compare.judged` (10) pairs per report go to the `compare_judge` task, each with the report (summary, impact, the first 6,000 characters of the body, entities) and the issue (title, severity, kind, when, where, flow, affects) in separate untrusted blocks.

## 5. The judge contract

```json
{
  "verdict": "caught | partial | missed | not_reviewable",
  "confidence": 0.0,
  "why_code": "one of the why-not list of §6, or none",
  "why": "two sentences a person can check",
  "evidence": ["quotes from the report", "quotes from the issue"],
  "severity_gap": "none | review_lower | review_higher",
  "matched_issue": "M1 or null"
}
```

| Verdict | Meaning |
| --- | --- |
| `caught` | A review issue names the same root cause and the same location; the skill found it before or at the time of the report |
| `partial` | A review issue covers the location or the class but not this root cause, or names it as a sub-case of a broader issue |
| `missed` | No review issue in a covering run names it |
| `not_reviewable` | A static review of the repository could not have found it: runtime or testnet behavior, deployment, infrastructure, operator configuration, a third party, a report outside the skill's scope by design |

The precision side uses the same pairs: a review issue whose pair is `caught` and whose report is `resolved` or rewarded is `confirmed_by_h1`; a review issue matching a report the program closed as `informative` or `not-applicable` is `questioned_by_h1`; everything else keeps the skill's own status.

## 6. The why-not list

A closed list in `taxonomy.toml` (`[[why_codes]]`), each code with the artefact of the review skill it points at. The judge chooses one; the lesson is built from it.

| Code | Meaning | Target in the review skill |
| --- | --- | --- |
| `no_covering_run` | No run touched the code before the report | the trigger of reviews (which PRs get audited) |
| `question_missing` | The hunt had no question for this class in this area | a hunter question in the domain companion (`security-audit-review/domains/`) or `reference.md` |
| `evidence_unread` | The rule or question existed, but the source that carried the defect was not read | the coverage ledger and the map step (`review-core/rule-register.md`, the Phase 1 map) |
| `found_not_confirmed` | A candidate existed and the verifier or the challenge dropped it | the verifier and challenge briefs (Phase 3, 3c) |
| `severity_underated` | Found, but rated lower than the program rated it | the severity rubric of `reference.md` |
| `accepted_or_overstated` | Found and closed as accepted or overstated by a decision | the decision gate (`review-core/decision-gate.md`) and the acceptance rationale |
| `spec_gap` | The specification allowed the behavior; the spec audit found no divergence | the spec-audit rules (`review-core/spec-audit.md`) |
| `needs_runtime` | Needs a running node, chain state or network timing | the oracle rule (`review-core/oracle.md`): a local oracle this class needs |
| `environment_or_infra` | Deployment, infrastructure or operator configuration | the dev-versus-production delta questions |
| `third_party` | A dependency or an upstream advisory | the at-risk-library pass (`at-risk-libs.py`, the library inventory) |
| `out_of_scope_by_design` | An area the skill excludes on purpose | nothing; recorded so the recall metric is honest |
| `unknown` | The judge could not tell | the operator reads the pair |

## 7. Metrics

Written at the top of `compare/<id>.md` and into `comparison.metrics` (JSON):

- Recall: `caught / (caught + partial + missed)`, and the same with `partial` counted as a half, over the reports of the selection; broken down by component, kind, severity and by rewarded against unrewarded.
- Time recall: the share of `caught` pairs whose run predates the report (`reviewed_at < submitted_at`), which is the share the skill could have prevented.
- Precision: `confirmed_by_h1 / (confirmed_by_h1 + questioned_by_h1)` over the review issues that have a pair.
- The why-not histogram of the `missed` and `partial` reports.

Small numbers are shown with their counts; a rate over fewer than five reports prints as `n/a (n = k)`.

## 8. Lessons and proposals

`compare/lessons.py` creates one `lesson` per `missed` and `partial` report with status `proposed`: the why code, the report, the matched issue when there is one, and the proposed artefact text:

| why code | Proposal text |
| --- | --- |
| `question_missing` | One hunter question in the imperative, with the report as the example it must catch ("Can a signed host stat of a later settlement overflow an epoch aggregate?") |
| `evidence_unread` | The source that carried the defect and the map row that should have listed it |
| `found_not_confirmed` | The candidate id, the verifier's reason, and the rewording of the question or the oracle that would have confirmed it |
| `severity_underated` | The two ratings, the program's reasoning from the report, and the rubric sentence to change |
| `accepted_or_overstated` | The decision, the program's verdict, and the condition the acceptance missed |
| `spec_gap` | The spec sentence that allowed the behavior and the rule to add to the spec audit |
| `needs_runtime` | The oracle test this class needs, as a `// Test flow:` draft |
| `no_covering_run` | The PR or path that had no run, for the trigger's coverage question |

`h1b compare lessons export <id> --out proposals.md` writes the proposals as one plan-ready file: a header with the comparison id and the counts, then one section per proposal with the evidence quotes and the target file. The operator takes the file into a skill-change plan; following the standing rule that skill changes are planned before they are applied, the bridge never writes to `.claude/skills/`. When a proposal is applied by hand, `h1b compare lessons mark <lesson-id> applied --commit <sha>` records it, so the next comparison can measure the effect.

## 9. Output

`compare/<id>.md`: the metrics block; a table `report | component | kind | severity | bounty | verdict | matched issue | why code | confidence`; then one section per report with the judge's `why` and the evidence quotes; then the lessons. `h1b compare show <id>` prints the table; the web UI shows the same at `/compare/{id}` with links into the report pages and the review files.

## 10. Limits

- The judge is a model; a `caught` with confidence below `compare.caught_threshold` (0.70) is shown as "check by hand", and an operator's overturn is recorded in `comparison_item.overturned_by`.
- A comparison is a snapshot: reports and runs that arrive later need a new run; `h1b compare run --resume <id>` reuses the verdicts whose inputs did not change.
- The comparison cannot see what the review skill was not asked to review; `no_covering_run` is the honest answer there, and it is a finding about the review trigger, not about the hunters.
