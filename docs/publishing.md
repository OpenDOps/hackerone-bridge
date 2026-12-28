# Publishing runbook

Purpose: how a HackerOne report becomes a GitHub security advisory that links back to the report, how a finding of the review skill becomes a HackerOne report, what every step writes, what it needs and who approves it. Readers: the operator who runs `h1b publish`, and the engineer who changes `src/h1bridge/publish/`. The endpoint facts behind this runbook are in [api-notes.md](api-notes.md).

## 1. Can a GitHub advisory be published through the API?

Yes. A repository security advisory has a complete REST lifecycle and nothing in it needs the web UI:

| Step | Endpoint | Result |
| --- | --- | --- |
| Create a draft | `POST /repos/{owner}/{repo}/security-advisories` with `summary`, `description`, `severity` or `cvss_vector_string`, `cwe_ids`, `vulnerabilities` (required), optional `credits` and `cve_id` | `201` with `ghsa_id`, state `draft` |
| Edit | `PATCH /repos/{owner}/{repo}/security-advisories/{ghsa_id}` | `200` |
| Request a CVE | `POST /repos/{owner}/{repo}/security-advisories/{ghsa_id}/cve` | `202`; GitHub reviews within about 72 hours and reserves the id; the CVE is published once the advisory is public |
| Publish | `PATCH .../{ghsa_id}` with `state: "published"` | `200`; the advisory URL does not change |
| Read back, also for the CVE | `GET .../{ghsa_id}`; `GET /advisories?ghsa_id=` for the global record | `cve_id` once assigned |

What stays manual: creating an entry in the global GitHub Advisory Database directly (the global endpoints are read-only; a published repository advisory enters the database by itself for the ecosystems the dependency graph supports), and editing a global advisory afterwards (a community submission). GraphQL has the same lifecycle (`createRepositoryAdvisory`, `updateRepositoryAdvisory`, `publishRepositoryAdvisory`); the bridge uses REST.

Permissions: security manager or administrator of `gonka-ai/gonka`, or a custom role with "publish security advisories"; a classic token with `repo` or `repository_advisories:write` (the `gh` CLI token on this Mac has `repo`), or a fine-grained token with "Repository security advisories" write. `h1b doctor` tells which case holds with the draft listing: `200` or `403`.

Limits and caveats the templates respect: `summary` up to 1024 characters, `description` up to 65,535; `severity` and `cvss_vector_string` are mutually exclusive; `vulnerabilities` must be present at creation; credits name GitHub logins and show only after the user accepts; a CVE needs a public repository and is refused when another CVE Numbering Authority covers the project; a 422 can mean a validation failure or a spam guard.

## 2. Where an advisory comes from

| Source | State on GitHub | What the bridge does |
| --- | --- | --- |
| A draft the bridge created (`h1b publish draft-advisory`) | `draft` | Fills it from the publication record and the templates of §6 |
| The reporter's copy under "Security and quality, Report vulnerability", which `SECURITY.md` asks for with the HackerOne number in its title | `triage` | `h1b publish plan` matches it with `\[H1 #(\d+)\]`; `h1b publish adopt --report <id> --ghsa <id>` links it; the maintainers accept it (PATCH of the state, as the UI's Accept does) before the publish step; the bridge then updates its fields from the same templates |
| An advisory that the team created and published by hand | `published` | `h1b publish link --report <id> --ghsa <id>` records the link and posts only the HackerOne comment |

## 3. The two-way link

| Side | What carries the link | Written by |
| --- | --- | --- |
| GitHub | The summary prefix `[H1 #<id>] ` (`publish.advisory_title_prefix`), the description section "Reported through HackerOne" with `https://hackerone.com/reports/<id>`, the fix and release references, and the reporter's HackerOne username in the text; `credits` only for a known GitHub login | `publish/templates.py` |
| HackerOne | A public comment with the advisory URL and the CVE, ending with the marker `<!-- hackerone-bridge:advisory:GHSA-... -->`; `PUT /v1/reports/{id}/cves` with the CVE once assigned; `POST /v1/reports/{id}/summaries` with the team summary for disclosure; `POST /v1/reports/{id}/issue_tracker_reference_id` with the GHSA id, best effort because the API documents it for configured integrations | `publish/actions.py`, `publish/cve_sync.py` |

The report URL in a public advisory is visible to the public but opens only for the program's members; it is there for provenance, the way `SECURITY.md` puts the HackerOne number into the GitHub copy's title.

## 4. The publication record

One `publication` row per HackerOne report, moved by these commands:

| State | Reached by | Precondition |
| --- | --- | --- |
| `planned` | `h1b publish plan --report <id>` | The report is `resolved` or `triaged`, or the operator forces `--any-state` |
| `imported` | `h1b publish import-h1 --finding <review file>#<issue id> --yes` | Only for a finding that is not on HackerOne yet; creates the report and its publication row together |
| `drafted` | `h1b publish draft-advisory --report <id> --yes`, or `adopt` | Gate `text_reviewed` |
| `cve_requested` | `h1b publish advisory --request-cve` (default on) | `drafted` |
| `commented` | `h1b publish comment --report <id> --yes` | `drafted`; the comment names the advisory URL and the CVE when already assigned, otherwise the CVE follows with `cve_sync` as a second comment |
| `published` | `h1b publish advisory --report <id> --yes` | Gates `fix_merged` and `release_tagged` and `text_reviewed` |
| `cve_assigned` | `cve_sync` on a later `h1b run` | `cve_requested` and `cve_id` present on GitHub; writes the CVE to HackerOne |
| `disclosed` | `h1b publish disclose --report <id> --yes` | `published`; a separate approval (§9) |
| `done` | `h1b publish status` closes it | `published`, `commented`, and `cve_assigned` or `cve_refused` |

## 5. Gates

| Gate | Question | How `publish/gates.py` answers it |
| --- | --- | --- |
| `fix_merged` | Is the fix on the default branch? | `GET /repos/{owner}/{repo}/pulls/{n}` has `merged_at`; or `GET .../commits/{sha}` is reachable from the default branch (`compare/{default}...{sha}` is `behind` or `identical`) |
| `release_tagged` | Does a release contain the fix? | For every tag: `GET .../compare/{tag}...{sha}` is `behind` or `identical` for at least one — the head (the fix sha) is behind the base (the tag) exactly when the tag contains it; the oldest such tag is the patched version, the one before it bounds the vulnerable range |
| `text_reviewed` | Did a person read the advisory text? | `h1b publish review --report <id>` prints the rendered text and records the operator and the text hash in `audit_log` |

`h1b publish advisory` refuses while a gate is open; `--override-gate <name>` passes one gate and writes the override with the reason (`--reason`) to `audit_log`. The web UI shows the three gates on `/publish/{id}`.

## 6. Templates

### 6.1 Advisory

Summary: `[H1 #<id>] <report title>` (at most 1024 characters; the title is shortened at a word boundary when needed).

Description, in this order:

```markdown
## Impact
<impact_summary from the enrichment, checked by the operator>

## Attack path
<the steps to reproduce of the report, with secrets, tokens and personal data removed>

## Affected versions
<`< first release that contains the fix`> and earlier; written as the advisory's vulnerable_version_range>

## Fix
Fixed in <release tag> by <PR or commit link>.

## References
- <HackerOne report URL>
- <release notes, governance proposal, or operator note, when present>

## Reported through HackerOne
Reported by <HackerOne username> through the Gonka HackerOne program (report <id>).
```

Vulnerability entry: `{"package": {"ecosystem": "other", "name": "gonka"}, "vulnerable_version_range": "< v0.2.19", "patched_versions": "0.2.19"}` with the tag format of D8; `cwe_ids` from the report's weakness; `severity` from the team's rating on HackerOne (`severity_author = Team`) or the reporter's when no team rating exists; `credits` only for GitHub logins the operator confirms.

### 6.2 HackerOne comment

```markdown
<!-- hackerone-bridge:advisory:GHSA-xxxx-xxxx-xxxx -->
Advisory published: [GHSA-xxxx-xxxx-xxxx](https://github.com/gonka-ai/gonka/security/advisories/GHSA-xxxx-xxxx-xxxx) (CVE-YYYY-NNNN).
Fixed in <release tag>; fix in <PR link>. Thank you for the report, <HackerOne username>.
```

Posted with `internal: false` so the reporter sees it; `--internal` posts a team-only note instead. The marker is searched in the existing activities before posting, so a re-run is a no-op.

### 6.3 Imported report (a review finding that is not on HackerOne yet)

Title: the review issue's title. `vulnerability_information`: Summary, Where (rules and code paths from the issue's `**Where:**`), Flow (from `**Flow.**`), Evidence (the oracle test and its scratch proof path), Fix (from `**Fix.**`). `impact`: from `**Affects.**`. `severity_rating`: the issue's severity. `weakness_id`: from the issue's kind through `cwe_to_kind` reversed, or `none`. `structured_scope_id`: the repository asset of the program (`taxonomy.toml` `program.repository_scope_asset`). `source`: `hackerone-bridge/review:<run id>`. Attachments: the scratch proof files, uploaded with `POST /v1/reports/attachments` and referenced with `{F<id>}`. The new report id is written to `finding_link`, and the publication flow continues from `planned`.

## 7. Idempotency, approvals, audit

- `publish/actions.py` is the only path to a write. A command prints the exact request (method, path, redacted body) and stops; `--yes` sends it. `publish.dry_run_default = true` is read by the code, so there is no "remember to be careful".
- Every request has a hash (SHA-256 of the canonical JSON without credentials). A request whose hash already succeeded is skipped; a comment is additionally skipped when its marker exists on the report.
- Every sent request writes `publish_action` (endpoint, request hash, response status, response id) and `audit_log` (operator, command, time).
- The web UI's write buttons post a CSRF token and require the report id typed as the confirmation; they call the same service with the yes flag.
- HackerOne writes share the 25-per-20-seconds bucket of `h1/client.py`; a 429 waits for `Retry-After`.

## 8. CVE

Order: request the CVE right after the draft exists (`h1b publish advisory --request-cve`, the default), because the request does not make the advisory public and GitHub needs up to 72 hours; publish when the gates hold; `cve_sync` on every later `h1b run` reads `cve_id` from GitHub and, when it appears, writes it to the publication, to `PUT /v1/reports/{id}/cves` and to the reference. When the program already requested a CVE for the report through HackerOne's CVE request, that id goes into the draft with `PATCH cve_id` and no second request is made (D15). A CVE that never arrives leaves the publication in `cve_requested`, listed by `h1b publish status`.

## 9. Disclosure

Publishing the advisory is public; the HackerOne report stays private until disclosure. `h1b publish disclose --report <id> --yes` sends `POST /v1/reports/{id}/disclosure_requests` with `publish.disclosure_substate` (`full` or `no-content`): disclosure is immediate when the reporter already agreed, otherwise the report auto-discloses after 30 days unless the reporter denies. It is a separate approval because it makes the reporter's text public.

## 10. Failure handling

| Signal | Meaning | What the bridge does |
| --- | --- | --- |
| GitHub `403` on advisories | Not security manager or administrator, or the token lacks the scope | Stops; `h1b doctor` explains which |
| GitHub `422` on create | Validation (summary too long, `vulnerabilities` missing, both `severity` and `cvss_vector_string`) or the spam guard | Shows the validation errors; the spam case waits and retries once |
| GitHub `422` on `cve` | Not eligible, a CVE exists, or the spam guard | Marks `cve_refused` with the message; the operator decides |
| HackerOne `400` on import | The program has required custom fields the API cannot set | Stops; the report is created in the UI by hand and linked with `publish link` |
| HackerOne `403` on a write | The token lacks Report Management | Stops; the `audit_log` names the permission |
| HackerOne `404` on `cves`, `issue_tracker_reference_id` | The report was not filed on the platform (imported by another path) | Skips the step; the step is best effort |
| GitHub compare `diverged` for every tag | The fix is on a branch no release contains | Gate `release_tagged` stays open |

## 11. Checklist output

`h1b publish plan --report 4101` prints:

```markdown
# Publication plan for HackerOne report 4101

Report: Unbounded signed settlement counts can block a host's later settlements in the epoch
Component: inference-chain   Kind: validation   Team severity: Medium (6.5)   CWE: CWE-190
Linked review issue: pr-2495 / M1 (status Done)

| Gate | State | Evidence |
| --- | --- | --- |
| fix_merged | open | fix PR not given; pass --fix-pr or --fix-sha |
| release_tagged | open | waiting for fix_merged |
| text_reviewed | open | h1b publish review --report 4101 |

Next: h1b publish draft-advisory --report 4101   (dry run; add --yes to send)
```
