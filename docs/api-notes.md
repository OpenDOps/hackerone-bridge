# API notes

The endpoints `hackerone-bridge` uses, with the limits, permissions and caveats their documentation states. Read from `https://api.hackerone.com/` (Getting started, Customer resources, Customer reference, Hacker resources) and `https://docs.github.com/en/rest/security-advisories/` on 2026-12-28; the HackerOne pages carry a "Last revised" date per endpoint that the client's fixtures should record. Where this file and the live documentation disagree, the live documentation wins and this file is corrected.

## 1. HackerOne API v1, Customer (program) side

### 1.1 Access

| Fact | Value |
| --- | --- |
| Base URL | `https://api.hackerone.com/v1`; the version is part of the path and there is no default |
| Authentication | HTTP Basic: the API token identifier as the user name, the token as the password |
| Token creation | Organization admins under organization settings; the token's groups decide the programs and permissions it reaches |
| Response format | JSON:API (`data`, `relationships`, `links`, `meta`); errors as `errors[]` with `status` and `detail` |
| Read rate limit | 600 requests per minute, except report pages: 300 requests per minute |
| Write rate limit | 25 requests per 20 seconds |
| 429 | `Retry-After` is documented for one endpoint (2026-12-21 changelog); the client honors it whenever present |
| Plan denial | `403` with `detail` "API access is not included in this organization's current plan." or "... only includes read-only API access ..." |
| Permission denial | `403` with `detail` "This API token does not have permission to access the requested resource." |
| IP allow list | A request from outside the account's IP whitelist returns `403` |

### 1.2 Reads

| Endpoint | What it returns | Notes the design relies on |
| --- | --- | --- |
| `GET /me/programs` | The programs the token's user is a member of | `h1b doctor` uses it to confirm `program.handle` |
| `GET /programs/{handle}` | The program, with its custom field attributes and policy | Required custom fields make `POST /reports` answer 400 |
| `GET /programs/{handle}/structured_scopes` | The structured scopes, paged | `asset_type`, `asset_identifier`, `eligible_for_bounty`, `eligible_for_submission`, `max_severity`, `instruction`, `confidentiality_requirement`, `integrity_requirement`, `availability_requirement`, `reference` |
| `GET /programs/{handle}/weaknesses` | The weaknesses | `id` (what the writes need), `name`, `external_id` such as `cwe-352` |
| `GET /reports?filter[program][]=<handle>` | Report summaries; `filter[program][]` or `filter[inbox_ids][]` is required | Includes reporter, collaborators, assignee, weakness, program, severity, structured scope, bounties, custom field values, inboxes; no activities. `page[size]` 1 to 100. Sort on `created_at`, `submitted_at`, `triaged_at`, `closed_at`, `last_activity_at`, `bounty_awarded_at`, `disclosed_at` and more, with `-` for descending |
| Report filters used | `filter[state][]`, `filter[severity][]`, `filter[weakness_id][]`, `filter[asset_ids][]`, `filter[keyword]`, `filter[created_at__gt|lt]`, `filter[submitted_at__gt|lt]`, `filter[triaged_at__gt|lt|null]`, `filter[closed_at__*]`, `filter[disclosed_at__*]`, `filter[bounty_awarded_at__*]`, `filter[last_activity_at__gt|lt]`, `filter[issue_tracker_reference_id]` | `triaged_at__null=true` is the untriaged set; `last_activity_at__gt` is the catch-up query |
| `GET /reports/{id}` | The full report | Adds `activities` (most recent first), `attachments`, `summaries`, `custom_field_values`, remediation guidance, `linked_assets` |
| `GET /incremental/activities?handle=<handle>&updated_at_after=<datetime>` | Activities ordered by `updated_at`; `filter[type][]`, `report_id`, `sort` (`report_id`, `created_at`, `updated_at`), `order` (`asc`, default `desc`), `page[size]` up to 100 | Returns `meta.max_updated_at`. Changelog 2026-10-22: `links.last` and `meta.max_updated_at` are cached for up to 60 seconds, so follow `links.next` until it is absent; `meta.max_updated_at` is never older than the activities on the page |
| `GET /activities/{id}` | One activity | |
| `GET /reports/{id}/pdf` | A PDF of the report | Not used |

### 1.3 The report object

| Attribute | Meaning |
| --- | --- |
| `title`, `vulnerability_information` | The raw text; "Markdown is not parsed" |
| `main_state` | `draft`, `open`, `closed` |
| `state` | `new`, `pending-program-review`, `triaged`, `needs-more-info`, `resolved`, `not-applicable`, `informative`, `duplicate`, `spam`, `retesting` |
| `created_at`, `submitted_at` | `submitted_at` is the authoritative "Reported on" time; equals `created_at` when there was no draft |
| `triaged_at`, `closed_at` | Reset when the report is reopened |
| `last_reporter_activity_at`, `first_program_activity_at`, `last_program_activity_at`, `last_activity_at`, `last_public_activity_at` | Activity times; `last_activity_at` covers public and internal |
| `bounty_awarded_at`, `swag_awarded_at`, `disclosed_at`, `reporter_agreed_on_going_public_at` | Award and disclosure times |
| `issue_tracker_reference_id`, `issue_tracker_reference_url` | One active external reference |
| `cve_ids` | CVE ids assigned to the report |
| `source` | Free-form source string, for example `"detectify"`, `"rapid7"`, `"jira"` |
| `original_report_id` | The report this one was cloned from |
| `hai_is_priority`, `hai_priority_score`, `hai_prioritization_tier` | HackerOne's prioritization, Enterprise editions only |
| `timer_*_miss_at`, `timer_*_elapsed_time` | Program response, triage, bounty and resolve timers |
| `severity` relationship | `rating` (`none`, `low`, `medium`, `high`, `critical`), `author_type` (`User` or `Team`), `score`, the CVSS metrics, `cvss_vector_string`, `calculation_method` (`manual`, `cvss_3_0_hackerone`, `cvss_3_1`, `cvss_4_0`) |
| `weakness` relationship | `id`, `name`, `description`, `external_id` |
| `structured_scope` relationship | The scope the reporter chose, possibly corrected by the team |
| `bounties` relationship | `amount`, `bonus_amount` (USD strings), `awarded_amount`, `awarded_bonus_amount`, `awarded_currency`, `created_at` |
| `summaries` relationship | `content`, `category` (`researcher`, `team`, `triage`), `created_at`, `updated_at`; one summary per party, editable |
| `attachments` relationship | `file_name`, `content_type`, `file_size`, `expiring_url` (a temporary pre-signed URL; there is no single-attachment endpoint), `created_at`; "Attachments may contain dangerous proof of concepts and should be handled with caution." |
| `activities` relationship | `id`, `type`, `report_id`, `message`, `internal`, `created_at`, `updated_at`, `actor`, `attachments` |

Activity types the triage and the brief key on: `activity-bug-filed`, `activity-bug-new`, `activity-bug-triaged`, `activity-bug-duplicate`, `activity-bug-resolved`, `activity-bug-informative`, `activity-bug-not-applicable`, `activity-bug-needs-more-info`, `activity-bug-reopened`, `activity-bounty-awarded`, `activity-bounty-cancelled`, `activity-swag-awarded`, `activity-not-eligible-for-bounty`, `activity-comment`, `activity-report-severity-updated`, `activity-reference-id-added`, `activity-cve-id-added`, `activity-manually-disclosed`, `activity-agreed-on-going-public`, `activity-report-vulnerability-information-updated`, `activity-report-title-updated`.

### 1.4 Writes

| Endpoint | Body | Permission and caveats |
| --- | --- | --- |
| `POST /reports/{id}/activities` | `{"data": {"type": "activity-comment", "attributes": {"message": "...", "internal": false, "attachment_ids": []}}}` | Report Management for a public comment; internal comments need no extra permission; a public comment notifies every subscriber |
| `POST /reports/{id}/state_changes` | `{"type": "state-change", "attributes": {"state": "duplicate", "original_report_id": 4101, "message": "..."}}` | Report Management; `message` is required for `needs-more-info`, `informative` and `duplicate`; `original_report_id` only with `duplicate`; closing as `resolved` credits the finder, closing as `not-applicable`, `informative` or `spam` deducts reputation |
| `POST /reports/{id}/severities` | `rating` or the CVSS metrics, optional `message`, `override_max_severity` | Report Management; a rating is capped at the asset's `max_severity` unless overridden |
| `PUT /reports/{id}/cves` | `{"type": "report-cves", "attributes": {"cve_ids": ["CVE-..."]}}` | Report Management |
| `POST /reports/{id}/summaries` | `{"type": "report-summary", "attributes": {"content": "..."}}` | Report Management; the team summary shown at disclosure |
| `POST /reports/{id}/issue_tracker_reference_id` | `{"type": "issue-tracker-reference-id", "attributes": {"reference": "GHSA-...", "message": "..."}}` | Report Management; one active reference, the history in activities; "cannot be used for reports that have been reported outside of the HackerOne platform"; the documentation points at the Integrations tab, so the bridge treats it as best effort |
| `POST /reports/{id}/disclosure_requests` | `{"attributes": {"substate": "full" or "no-content", "message": "..."}}` | Report Management; any closed report; disclosure is instant when the reporter already requested it, otherwise auto-disclosed after 30 days unless denied; `DELETE /reports/{id}/disclosure_requests` cancels |
| `POST /reports` | `{"data": {"type": "report", "attributes": {"team_handle", "title", "vulnerability_information", "impact", "severity_rating", "weakness_id", "structured_scope_id", "source", "attachment_ids"}}}` | Report Management; documented as "import known vulnerabilities ... to detect duplicates and to encourage having a central vulnerability management system"; `severity_rating` is required for programs created after August 2026 (`none` is valid); 400 when the program has required custom fields |
| `POST /reports/attachments` | multipart `file` | Report Management; up to 250 MB, file name up to 255 characters; the returned id goes into `attachment_ids` or `{F<id>}` in markdown |
| `PUT /reports/{id}/report_tags` | `{"type": "report-tags", "attributes": {"report_tags": [...]}}` | Replaces every tag |
| `POST /reports/{id}/custom_field_values` | `custom_field_attribute_id`, `value` | Select programs only |

## 2. GitHub REST API

### 2.1 Repository security advisories

| Endpoint | What it does | Permission |
| --- | --- | --- |
| `GET /repos/{owner}/{repo}/security-advisories?state=draft` | Lists advisories; `state` is `triage`, `draft`, `published`, `closed` | Unpublished ones need security manager, administrator or advisory collaborator; a published one on a public repository is public |
| `GET /orgs/{org}/security-advisories` | Lists advisories across the organization | Organization owner or security manager |
| `POST /repos/{owner}/{repo}/security-advisories` | Creates a draft | Security manager or administrator; classic token with `repo` or `repository_advisories:write`; fine-grained "Repository security advisories" write |
| `PATCH /repos/{owner}/{repo}/security-advisories/{ghsa_id}` | Updates fields and `state` (`published`, `closed`, `draft`) | To change the state: the role must include publish (for `published`) or close/reopen; `credits` replaces the whole array |
| `POST /repos/{owner}/{repo}/security-advisories/{ghsa_id}/cve` | Requests a CVE; `202 Accepted` | Public repositories only; GitHub reviews within about 72 hours; the CVE is published after the advisory is public; "GitHub cannot assign CVEs to your project if it is covered by another CNA" |
| `GET /repos/{owner}/{repo}/security-advisories/{ghsa_id}` | One advisory, including `cve_id` once assigned | |
| `POST .../{ghsa_id}/comments`, `GET .../{ghsa_id}/comments` | Advisory comments | Collaborator, security manager or administrator |
| `POST .../{ghsa_id}/forks` | A temporary private fork | Repository administrator, organization owner, security manager; asynchronous, up to 5 minutes |
| `POST /repos/{owner}/{repo}/security-advisories/reports` | A private vulnerability report by anyone (the GitHub copy `SECURITY.md` asks the reporter for) | Any authenticated user when private vulnerability reporting is enabled |

Field limits: `summary` up to 1024 characters; `description` up to 65,535; `severity` (`critical`, `high`, `medium`, `low`, `null`) or `cvss_vector_string`, never both; `vulnerabilities` is required at creation with `package.ecosystem` one of `rubygems`, `npm`, `pip`, `maven`, `nuget`, `composer`, `go`, `rust`, `erlang`, `actions`, `pub`, `other`, `swift` and `name` nullable; `cwe_ids` as `CWE-nnn`; `credits` as `{login, type}` with `type` one of `finder`, `reporter`, `analyst`, `coordinator`, `remediation_developer`, `remediation_reviewer`, `remediation_verifier`, `tool`, `sponsor`, `other`, and the credited user accepts before the credit shows.

The advisory URL does not change after publication. A published repository advisory in a supported ecosystem is published to the GitHub Advisory Database; anyone can then submit a change to the global advisory.

### 2.2 Global advisories

`GET /advisories` and `GET /advisories/{ghsa_id}` are read-only: there is no endpoint that creates a global advisory. The way in is a published repository advisory (or a CVE that NVD publishes). GraphQL has the mutations of the same lifecycle (`createRepositoryAdvisory`, `updateRepositoryAdvisory`, `publishRepositoryAdvisory`); the bridge uses REST, which documents the exact permissions.

### 2.3 The `gh` CLI token on this Mac

`gh auth status` on 2026-12-28: the active account `a-kuprin` with the scopes `gist`, `read:org`, `repo`, `workflow`. A classic token with `repo` satisfies every repository-advisory endpoint, provided the account is security manager or administrator of `gonka-ai/gonka`; `h1b doctor` answers that with the `state=draft` listing (200 or 403).

## 3. How `SECURITY.md` maps onto these endpoints

`SECURITY.md` and `https://gonka.ai/docs/bounty-program/` set the process: a report is submitted on HackerOne first; a GitHub copy follows under "Security and quality, Report vulnerability" with the HackerOne number in its title; a private fork for the fix exists only after that copy. The bridge follows the same process from the program's side: the advisory title carries `advisory_title_prefix` (`[H1 #<id>] `), so a reporter-created copy (state `triage`) and a bridge-created draft (state `draft`) are matched to the report by one regular expression, `\[H1 #(\d+)\]`, during `h1b publish plan`.
