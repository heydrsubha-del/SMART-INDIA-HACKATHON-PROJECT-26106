-- Phase 7 rollback draft for the matching migration. Destructive: it deletes Phase 7 data and must be reviewed before use.
-- It drops ONLY objects created by 20261201204522_operator_shared_intel_phase7.sql, including the signatures of EARLIER revisions of that proposal.
-- It deletes data; it cannot restore consent, contributions or approved fingerprints, and it exposes nothing: after it runs there is no
-- table, function or grant left from this proposal, so no previously deleted/withdrawn data can reappear and no consent record survives.
drop function if exists public.submit_operator_fingerprint(jsonb), public.review_operator_fingerprint(uuid, text),
  public.get_approved_operator_fingerprints(), public.set_operator_sharing_enabled(text, boolean);
drop function if exists public.set_operator_consent(int, boolean, boolean, int), public.set_operator_consent(int, boolean, boolean), public.set_operator_consent(int, boolean);
drop function if exists public.withdraw_operator_contributions(int), public.withdraw_operator_contributions();
drop function if exists private.operator_purge(), private.operator_valid_tag(text, text), private.operator_is_generic(text, text),
  private.operator_ref(), private.operator_consent_version();
drop table if exists private.operator_review_events, private.operator_consents, private.operator_rate_events, private.operator_contributions,
  public.operator_fingerprints, private.operator_settings, private.operator_secrets;
