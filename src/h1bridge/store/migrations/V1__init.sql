-- The initial schema (docs/design.md §5). Applied when the database opens; never edited in place —
-- a schema change is a new V<n>__<name>.sql migration.

CREATE TABLE program (
  handle TEXT PRIMARY KEY,
  name TEXT,
  policy_json TEXT,
  custom_fields_json TEXT,
  updated_at TEXT
);

CREATE TABLE structured_scope (
  id TEXT PRIMARY KEY,
  program_handle TEXT NOT NULL,
  asset_type TEXT,
  asset_identifier TEXT,
  eligible_for_bounty INTEGER,
  eligible_for_submission INTEGER,
  max_severity TEXT,
  instruction TEXT,
  reference TEXT,
  state TEXT DEFAULT 'active',
  raw_json TEXT,
  updated_at TEXT
);

CREATE TABLE weakness (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  description TEXT,
  external_id TEXT
);

CREATE TABLE report (
  id TEXT PRIMARY KEY,
  program_handle TEXT NOT NULL,
  title TEXT NOT NULL,
  state TEXT NOT NULL,
  main_state TEXT,
  created_at TEXT,
  submitted_at TEXT,
  triaged_at TEXT,
  closed_at TEXT,
  disclosed_at TEXT,
  last_activity_at TEXT,
  bounty_awarded_at TEXT,
  swag_awarded_at TEXT,
  reporter_agreed_on_going_public_at TEXT,
  weakness_id TEXT,
  cwe TEXT,
  scope_id TEXT,
  severity_rating TEXT,
  severity_score REAL,
  severity_author TEXT,
  source TEXT,
  issue_tracker_reference_id TEXT,
  issue_tracker_reference_url TEXT,
  cve_ids_json TEXT DEFAULT '[]',
  original_report_id TEXT,
  duplicate_of TEXT,
  missing_at TEXT,
  redacted_at TEXT,
  content_hash TEXT,
  first_seen_at TEXT NOT NULL,
  last_synced_at TEXT
);
CREATE INDEX idx_report_state ON report(state);
CREATE INDEX idx_report_scope ON report(scope_id);
CREATE INDEX idx_report_triaged ON report(triaged_at);
CREATE INDEX idx_report_last_activity ON report(last_activity_at);

CREATE TABLE report_body (
  report_id TEXT PRIMARY KEY REFERENCES report(id) ON DELETE CASCADE,
  vulnerability_information_md TEXT,
  text_plain TEXT,
  body_head_text TEXT
);

CREATE TABLE activity (
  id TEXT PRIMARY KEY,
  report_id TEXT NOT NULL REFERENCES report(id) ON DELETE CASCADE,
  type TEXT NOT NULL,
  message TEXT,
  internal INTEGER NOT NULL DEFAULT 0,
  actor_username TEXT,
  actor_type TEXT,
  created_at TEXT,
  updated_at TEXT,
  attachments_json TEXT,
  raw_json TEXT
);
CREATE INDEX idx_activity_report ON activity(report_id);
CREATE INDEX idx_activity_updated ON activity(updated_at);

CREATE TABLE bounty (
  id TEXT PRIMARY KEY,
  report_id TEXT NOT NULL REFERENCES report(id) ON DELETE CASCADE,
  amount TEXT,
  bonus_amount TEXT,
  awarded_amount TEXT,
  awarded_bonus_amount TEXT,
  awarded_currency TEXT,
  created_at TEXT
);

CREATE TABLE swag (
  id TEXT PRIMARY KEY,
  report_id TEXT NOT NULL REFERENCES report(id) ON DELETE CASCADE,
  sent INTEGER,
  created_at TEXT
);

CREATE TABLE summary (
  id TEXT PRIMARY KEY,
  report_id TEXT NOT NULL REFERENCES report(id) ON DELETE CASCADE,
  source TEXT NOT NULL,
  category TEXT,
  content TEXT NOT NULL,
  created_at TEXT,
  updated_at TEXT
);

CREATE TABLE attachment (
  id TEXT PRIMARY KEY,
  report_id TEXT NOT NULL REFERENCES report(id) ON DELETE CASCADE,
  activity_id TEXT,
  file_name TEXT,
  content_type TEXT,
  file_size INTEGER,
  sha256 TEXT,
  local_path TEXT,
  downloaded_at TEXT,
  indexed INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE report_enrichment (
  report_id TEXT PRIMARY KEY REFERENCES report(id) ON DELETE CASCADE,
  component TEXT,
  component_source TEXT,
  component_evidence TEXT,
  scope_id TEXT,
  kind TEXT,
  kind_source TEXT,
  cwe_suggested TEXT,
  summary_short TEXT,
  impact_summary TEXT,
  entities_json TEXT DEFAULT '{}',
  keywords_json TEXT DEFAULT '[]',
  model TEXT,
  prompt_version TEXT,
  taxonomy_version INTEGER,
  input_hash TEXT NOT NULL,
  created_at TEXT NOT NULL
);
CREATE INDEX idx_enrichment_component ON report_enrichment(component);
CREATE INDEX idx_enrichment_kind ON report_enrichment(kind);

CREATE VIRTUAL TABLE report_fts USING fts5(
  report_id UNINDEXED,
  title,
  summary,
  body,
  tokenize = 'unicode61 remove_diacritics 2'
);

CREATE TABLE report_token (
  report_id TEXT NOT NULL REFERENCES report(id) ON DELETE CASCADE,
  token TEXT NOT NULL,
  PRIMARY KEY (report_id, token)
);
CREATE INDEX idx_report_token_token ON report_token(token);

CREATE TABLE review_run (
  id TEXT PRIMARY KEY,
  review_path TEXT NOT NULL UNIQUE,
  content_sha256 TEXT NOT NULL,
  repository TEXT,
  pr_number INTEGER,
  head_sha TEXT,
  reviewed_at TEXT,
  skill TEXT,
  skill_version TEXT,
  title TEXT,
  registered_at TEXT NOT NULL
);

CREATE TABLE review_issue (
  run_id TEXT NOT NULL REFERENCES review_run(id) ON DELETE CASCADE,
  issue_id TEXT NOT NULL,
  severity TEXT,
  title TEXT NOT NULL,
  role TEXT,
  kind TEXT,
  when_text TEXT,
  status TEXT,
  decision_ids_json TEXT,
  git_links_json TEXT,
  body_md TEXT,
  paths_json TEXT DEFAULT '[]',
  PRIMARY KEY (run_id, issue_id)
);

CREATE TABLE review_decision (
  run_id TEXT NOT NULL REFERENCES review_run(id) ON DELETE CASCADE,
  decision_id TEXT NOT NULL,
  title TEXT,
  verdict TEXT,
  PRIMARY KEY (run_id, decision_id)
);

CREATE VIRTUAL TABLE review_issue_fts USING fts5(
  run_id UNINDEXED,
  issue_id UNINDEXED,
  title,
  where_text,
  flow_text,
  tokenize = 'unicode61 remove_diacritics 2'
);

CREATE TABLE job (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  kind TEXT NOT NULL,
  key TEXT NOT NULL,
  state TEXT NOT NULL DEFAULT 'pending',
  attempts INTEGER NOT NULL DEFAULT 0,
  max_attempts INTEGER NOT NULL DEFAULT 3,
  last_error TEXT,
  claimed_at TEXT,
  completed_at TEXT,
  created_at TEXT NOT NULL,
  UNIQUE (kind, key)
);
CREATE INDEX idx_job_state ON job(state, kind);

CREATE TABLE sync_state (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE duplicate_candidate (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  report_id TEXT NOT NULL REFERENCES report(id),
  candidate_id TEXT NOT NULL REFERENCES report(id),
  fts_rank INTEGER,
  vector_rank INTEGER,
  fused_rank INTEGER,
  judge_verdict TEXT,
  judge_confidence REAL,
  judge_reason TEXT,
  judged_at TEXT,
  decided TEXT,
  decided_at TEXT,
  decided_by TEXT,
  UNIQUE (report_id, candidate_id)
);

CREATE TABLE triage_brief (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  since_watermark TEXT,
  until_watermark TEXT,
  created_at TEXT NOT NULL,
  summary_json TEXT
);

CREATE TABLE triage_brief_item (
  brief_id INTEGER NOT NULL REFERENCES triage_brief(id) ON DELETE CASCADE,
  report_id TEXT NOT NULL,
  line TEXT NOT NULL,
  rank INTEGER NOT NULL,
  PRIMARY KEY (brief_id, report_id)
);

CREATE TABLE triage_decision (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  report_id TEXT NOT NULL REFERENCES report(id),
  action TEXT NOT NULL,
  payload_json TEXT,
  decided_by TEXT NOT NULL,
  decided_at TEXT NOT NULL,
  applied_at TEXT,
  applied_request_hash TEXT
);

CREATE TABLE comparison (
  id TEXT PRIMARY KEY,
  created_at TEXT NOT NULL,
  selection_json TEXT,
  params_json TEXT,
  metrics_json TEXT
);

CREATE TABLE comparison_item (
  comparison_id TEXT NOT NULL REFERENCES comparison(id),
  report_id TEXT NOT NULL,
  run_id TEXT,
  issue_id TEXT,
  verdict TEXT NOT NULL,
  why_code TEXT,
  confidence REAL,
  why TEXT,
  evidence_json TEXT,
  severity_gap TEXT,
  matched_issue TEXT,
  judged_at TEXT,
  overturned_by TEXT,
  PRIMARY KEY (comparison_id, report_id, run_id, issue_id)
);

CREATE TABLE lesson (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  comparison_id TEXT NOT NULL REFERENCES comparison(id),
  report_id TEXT NOT NULL,
  why_code TEXT NOT NULL,
  proposed_text TEXT NOT NULL,
  target TEXT,
  status TEXT NOT NULL DEFAULT 'proposed',
  applied_commit TEXT,
  created_at TEXT NOT NULL
);

CREATE TABLE publication (
  report_id TEXT PRIMARY KEY REFERENCES report(id),
  state TEXT NOT NULL DEFAULT 'planned',
  ghsa_id TEXT,
  cve_id TEXT,
  fix_pr INTEGER,
  fix_sha TEXT,
  release_tag TEXT,
  vulnerable_range TEXT,
  patched_versions TEXT,
  summary TEXT,
  description TEXT,
  severity TEXT,
  cwe_ids_json TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT
);

CREATE TABLE publish_action (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  publication_report_id TEXT REFERENCES publication(report_id),
  step TEXT NOT NULL,
  target TEXT NOT NULL,
  endpoint TEXT NOT NULL,
  request_hash TEXT NOT NULL,
  request_json TEXT,
  response_status INTEGER,
  response_id TEXT,
  succeeded INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL
);

CREATE TABLE finding_link (
  review_run_id TEXT NOT NULL,
  review_issue_id TEXT NOT NULL,
  h1_report_id TEXT NOT NULL REFERENCES report(id),
  link_type TEXT NOT NULL,
  created_at TEXT NOT NULL,
  PRIMARY KEY (review_run_id, review_issue_id)
);

CREATE TABLE llm_call (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT NOT NULL,
  task TEXT NOT NULL,
  model TEXT NOT NULL,
  prompt_version TEXT,
  input_hash TEXT,
  prompt_tokens INTEGER,
  completion_tokens INTEGER,
  latency_ms INTEGER,
  ok INTEGER NOT NULL
);

CREATE TABLE audit_log (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT NOT NULL,
  actor TEXT NOT NULL,
  action TEXT NOT NULL,
  target TEXT,
  request_hash TEXT,
  status TEXT,
  detail_json TEXT
);

CREATE TABLE embedding_cache (
  cache_key TEXT PRIMARY KEY,
  embedding_model TEXT NOT NULL,
  model_revision TEXT,
  dims INTEGER NOT NULL,
  vector BLOB NOT NULL,
  created_at TEXT NOT NULL
);
