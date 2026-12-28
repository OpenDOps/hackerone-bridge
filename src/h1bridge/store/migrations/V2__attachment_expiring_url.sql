-- Attachment download and text extraction (docs/design.md §5, docs/api-notes.md §1.3).
-- expiring_url is the temporary pre-signed URL the detail payload carries; text_extracted holds the
-- utf-8 text of a downloaded text/* attachment, indexed into report_fts.

ALTER TABLE attachment ADD COLUMN expiring_url TEXT;
ALTER TABLE attachment ADD COLUMN text_extracted TEXT;
