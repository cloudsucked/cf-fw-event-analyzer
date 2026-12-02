-- Migration 0008: Friendly Cloudflare Account Name directory for Admin Console
-- Enables displaying human-readable account names instead of generic Platform / External Customer pills.
-- Names are also auto-resolved via Cloudflare Accounts API and editable inline from the Admin Console.

CREATE TABLE IF NOT EXISTS account_directory (
  account_id   TEXT PRIMARY KEY,
  account_name TEXT NOT NULL,
  updated_at   TEXT NOT NULL
);
