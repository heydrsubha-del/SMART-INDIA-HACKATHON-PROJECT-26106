-- REVISED DRAFT -- Phase 7 shared operator intelligence. Schema contract corrected to match the client submission version.
-- Draft only. The matching local migration file is generated separately; no hosted database is changed by these files.
-- Rollback draft: 20261201204522_operator_shared_intel_phase7_rollback_draft.sql. Not executed.
--
-- Design: quarantine table with RLS and NO policies (no direct API access); SECURITY DEFINER RPCs treat every call as UNTRUSTED and
-- validate server-side (tags, countries, TTP vocabulary, generic-only rejection, duplicates mirror operator_shared_intel.py);
-- server-side consent (with version) is required for every submission; an admin-only kill switch (default OFF) disables contributions
-- and approved-read independently of any client flag; reviewer-only approval (private.is_admin(): app_metadata role + aal2) with
-- no self-review and an append-only review audit; withdrawal recalculates contributor counts and removes orphaned fingerprints without
-- resetting rate-limit history (separate append-only rate events); the contributor reference is a salted hash, never returned.
-- Python/SQL parity: operator_shared_intel.sql_vocabulary() returns the allow-lists mirrored below (keep them identical).
-- FRESH INSTALL and UPGRADE are both supported (all statements are idempotent): tables use IF NOT EXISTS, the one column added after the first
-- revision (private.operator_contributions.consent_generation) is added with ALTER TABLE ... ADD COLUMN IF NOT EXISTS, functions use
-- CREATE OR REPLACE, and obsolete overload signatures are dropped first. Upgrade notes: (a) legacy contributions keep consent_generation NULL
-- (no generation is invented; NULL counts as older than every stamped period); (b) fingerprints stored by the first revision were hashed over
-- the raw jsonb text, new ones over the canonical tag string, so an old and a new submission of the same behaviour are not detected as duplicates
-- until the old rows expire (365 days) -- harmless, no data is rewritten; (c) a consent record exists only for contributors who grant consent through
-- set_operator_consent after the upgrade, so legacy contributors must grant it again before they can submit anew; they can still withdraw.
-- If an earlier revision of THIS proposal was applied to a TEST project, its old function signatures must be dropped first so the new ones
-- do not become ambiguous overloads (test project only; these are functions created by this proposal, not existing application objects):
drop function if exists public.set_operator_consent(int, boolean);
drop function if exists public.set_operator_consent(int, boolean, boolean);
drop function if exists public.withdraw_operator_contributions();
create schema if not exists private;

create table if not exists private.operator_secrets (name text primary key, value bytea not null);
insert into private.operator_secrets (name, value) values ('contributor_ref_salt', extensions.gen_random_bytes(32)) on conflict do nothing;
revoke all on private.operator_secrets from public, anon, authenticated;

-- Admin-controlled switches, independent of any Python flag. Default OFF: nothing is accepted or served until an admin enables it.
create table if not exists private.operator_settings (name text primary key check (name in ('contributions_enabled','approved_read_enabled')), enabled boolean not null default false, updated_at timestamptz not null default now());
insert into private.operator_settings (name, enabled) values ('contributions_enabled', false), ('approved_read_enabled', false) on conflict do nothing;
revoke all on private.operator_settings from public, anon, authenticated;

-- Version contract: profile objects use operator_profiles.SCHEMA_VERSION = 2; shared submission payloads use operator_shared_intel.SCHEMA_VERSION = 1.
create table if not exists public.operator_fingerprints (
  id uuid primary key default gen_random_uuid(),
  fingerprint_hash text not null unique check (fingerprint_hash ~ '^[0-9a-f]{64}$'),
  families jsonb not null check (jsonb_typeof(families) = 'object' and pg_column_size(families) <= 4096),
  observed_week text not null check (observed_week ~ '^\d{4}-W(0[1-9]|[1-4]\d|5[0-3])$'),
  status text not null default 'pending' check (status in ('pending','approved','rejected')),
  distinct_contributors int not null default 1 check (distinct_contributors >= 0),
  created_at timestamptz not null default now(),
  reviewed_at timestamptz,
  expires_at timestamptz not null default now() + interval '365 days'
);
-- Links (contributor -> fingerprint): used ONLY for withdrawal, self-review prevention and contributor counts. Never exposed.
create table if not exists private.operator_contributions (
  consent_generation int check (consent_generation is null or consent_generation >= 1),   -- consent period the contribution was made under; NULL = made before generations existed (legacy)
  contributor_ref bytea not null, fingerprint_id uuid not null references public.operator_fingerprints(id) on delete cascade,
  created_at timestamptz not null default now(), primary key (contributor_ref, fingerprint_id));
-- UPGRADE from the earlier proposal, whose private.operator_contributions had no consent_generation: CREATE TABLE IF NOT EXISTS does not
-- add columns, so add it explicitly. Existing (legacy) rows keep NULL = "made before consent generations existed"; NO generation is invented.
-- Withdrawal treats NULL as older than every stamped period (coalesce(consent_generation, 0)), so a legacy contribution is removed by any
-- withdrawal that covers "periods up to G" (they predate period 1) and by a NULL withdrawal's "older than the active period" rule.
alter table private.operator_contributions add column if not exists consent_generation int check (consent_generation is null or consent_generation >= 1);
create index if not exists operator_contrib_fp_idx on private.operator_contributions (fingerprint_id);
-- Append-only abuse-prevention history. Withdrawal NEVER deletes these rows (so withdrawing cannot reset rate limits); purged by retention only.
create table if not exists private.operator_rate_events (id bigserial primary key, contributor_ref bytea not null, created_at timestamptz not null default now());
create index if not exists operator_rate_events_idx on private.operator_rate_events (contributor_ref, created_at);
-- Server-side consent record (version enforced); a withdrawn row keeps blocking submissions until consent is granted again.
-- generation: server-issued consent period. A new period starts on every grant after a revoke (or when the client asks for p_new_period);
-- contributions are stamped with it, so withdrawal/retry of an OLD period can never remove contributions made under renewed consent.
create table if not exists private.operator_consents (contributor_ref bytea primary key, version int not null, granted boolean not null, generation int not null default 1 check (generation >= 0), updated_at timestamptz not null default now());
-- Append-only review audit: reviewer identity (auth.uid) and decision are preserved.
create table if not exists private.operator_review_events (id bigserial primary key, fingerprint_id uuid not null, reviewer_id uuid not null,
  decision text not null check (decision in ('approved','rejected')), decided_at timestamptz not null default now());

create index if not exists operator_fp_status_idx on public.operator_fingerprints (status, created_at);
alter table public.operator_fingerprints enable row level security;      -- no policies: anon/authenticated have no direct access
revoke all on public.operator_fingerprints from public, anon, authenticated;
revoke all on private.operator_contributions, private.operator_rate_events, private.operator_consents, private.operator_review_events from public, anon, authenticated;

create or replace function private.operator_consent_version() returns int language sql immutable set search_path = '' as $$ select 1; $$;

create or replace function private.operator_ref() returns bytea language sql stable security definer set search_path = '' as $$
  select extensions.digest((select value from private.operator_secrets where name = 'contributor_ref_salt') || convert_to(auth.uid()::text, 'UTF8'), 'sha256');
$$;

-- ---- Vocabulary (mirrors operator_profiles.valid_tag / is_generic exactly) ----
create or replace function private.operator_valid_tag(p_family text, p_tag text) returns boolean language sql immutable set search_path = '' as $$
  select case when p_tag is null or char_length(p_tag) > 90 then false
    when p_family = 'ttp' then
      (p_tag like 'a:%' and substr(p_tag, 3) = any (array['high:Business Email Compromise pattern','high:DKIM fail','high:DKIM permerror','high:DKIM softfail','high:DKIM temperror','high:DMARC fail','high:DMARC permerror','high:DMARC softfail','high:DMARC temperror','high:Dangerous attachment type','high:Display-name brand impersonation','high:Envelope / header sender mismatch','high:Executive identity on a free mail account','high:Reply-To redirects elsewhere','high:SPF fail','high:SPF permerror','high:SPF softfail','high:SPF temperror','info:Envelope sender on a related subdomain (authenticated)','info:Reply-To on a related subdomain','low:Envelope sender on a related subdomain (not proven)','low:Envelope sender on a third-party domain (DKIM-aligned)','low:Reply-To on a related subdomain']))
      or (p_tag like 'u:%' and substr(p_tag, 3) = any (array['brand_lookalike','credential_path','deep_subdomain','punycode','raw_ip_host','shortener','suspicious_tld','unencrypted_http']))
      or (p_tag like 'd:%' and substr(p_tag, 3) = any (array['freemail_sender','reply_org_mismatch','reply_subdomain','return_org_mismatch','return_subdomain']))
    when p_family = 'linguistic' then p_tag ~ '^(script:(latin|cyrillic|cjk|arabic|devanagari|bengali|other|mixed)|greeting:(dear_generic|dear_named|informal|none)|closing:(regards|sincerely|thanks|none)|caps:(low|mid|high)|punct:(exclaim_many|space_before_mark|double_space|ellipsis)|len:(short|medium|long|verylong)|subj:(re_prefix|all_caps|urgent_word))$'
    when p_family = 'bec' then p_tag ~ '^(cue:(payment_change|wire|gift_card|invoice|payroll|secrecy|urgency|availability_probe)|hdr:(bec_pattern|exec_freemail|reply_to_redirect)|ext:[a-z_]{3,32})$'
    when p_family = 'infrastructure' then p_tag ~ '^(infra:(tor|vpn|proxy|hosting|residential|corporate)|country:[A-Z]{2}|tld:(cc|gtld)|shape:(digits|hyphen|long|idn|deep_sub)|sender:freemail|url:(shortener|raw_ip))$'
      and (p_tag not like 'country:%' or substr(p_tag, 9) = any (array['AD','AE','AF','AG','AI','AL','AM','AO','AQ','AR','AS','AT','AU','AW','AX','AZ','BA','BB','BD','BE','BF','BG','BH','BI','BJ','BL','BM','BN','BO','BQ','BR','BS','BT','BV','BW','BY','BZ','CA','CC','CD','CF','CG','CH','CI','CK','CL','CM','CN','CO','CR','CU','CV','CW','CX','CY','CZ','DE','DJ','DK','DM','DO','DZ','EC','EE','EG','EH','ER','ES','ET','FI','FJ','FK','FM','FO','FR','GA','GB','GD','GE','GF','GG','GH','GI','GL','GM','GN','GP','GQ','GR','GS','GT','GU','GW','GY','HK','HM','HN','HR','HT','HU','ID','IE','IL','IM','IN','IO','IQ','IR','IS','IT','JE','JM','JO','JP','KE','KG','KH','KI','KM','KN','KP','KR','KW','KY','KZ','LA','LB','LC','LI','LK','LR','LS','LT','LU','LV','LY','MA','MC','MD','ME','MF','MG','MH','MK','ML','MM','MN','MO','MP','MQ','MR','MS','MT','MU','MV','MW','MX','MY','MZ','NA','NC','NE','NF','NG','NI','NL','NO','NP','NR','NU','NZ','OM','PA','PE','PF','PG','PH','PK','PL','PM','PN','PR','PS','PT','PW','PY','QA','RE','RO','RS','RU','RW','SA','SB','SC','SD','SE','SG','SH','SI','SJ','SK','SL','SM','SN','SO','SR','SS','ST','SV','SX','SY','SZ','TC','TD','TF','TG','TH','TJ','TK','TL','TM','TN','TO','TR','TT','TV','TW','TZ','UA','UG','UM','US','UY','UZ','VA','VC','VE','VG','VI','VN','VU','WF','WS','YE','YT','ZA','ZM','ZW']))
    when p_family = 'targeting' then p_tag ~ '^(rcpt:(single|few|many)|role:(finance|hr|exec|it|support)|lure:(invoice|password_reset|delivery|shared_doc|mfa|tax|prize|job)|brand:lookalike|attach:(none|risky))$'
    when p_family = 'temporal' then p_tag ~ '^(hour:(00-04|04-08|08-12|12-16|16-20|20-24)|dow:(weekday|weekend)|tz:[+-]\d{4})$'
    else false end;
$$;

-- Generic tags are too common to count as specific evidence (mirrors operator_profiles.is_generic).
create or replace function private.operator_is_generic(p_family text, p_tag text) returns boolean language sql immutable set search_path = '' as $$
  select case p_family
    when 'ttp' then (p_tag like 'u:%' and substr(p_tag, 3) = any (array['shortener','suspicious_tld','unencrypted_http'])) or (p_tag like 'd:%' and substr(p_tag, 3) = any (array['freemail_sender','reply_org_mismatch','reply_subdomain','return_org_mismatch','return_subdomain']))
    when 'linguistic' then p_tag ~ '^(script:|len:|greeting:none|closing:none|caps:low|subj:re_prefix)'
    when 'bec' then p_tag ~ '^cue:urgency'
    when 'infrastructure' then p_tag ~ '^(infra:|country:|tld:|sender:freemail|url:shortener)'
    when 'targeting' then p_tag ~ '^(rcpt:|attach:none)'
    when 'temporal' then true
    else true end;
$$;

-- ---- Consent (server-side; the client flag/consent UI is never trusted) ----
create or replace function public.set_operator_consent(p_version int, p_granted boolean, p_new_period boolean default false, p_expected_generation int default null) returns jsonb
language plpgsql security definer set search_path = '' as $$
declare v_ref bytea; v_gen int; v_was boolean;
begin
  if auth.uid() is null or private.is_anonymous() then raise exception 'auth_required' using errcode = 'P0001'; end if;
  if p_granted is null or p_version is distinct from private.operator_consent_version() or (p_expected_generation is not null and (p_granted or p_expected_generation < 1)) then raise exception 'invalid_payload' using errcode = 'P0001'; end if;
  v_ref := private.operator_ref();
  -- Ensure the row exists (generation 0 = never granted), THEN lock it: concurrent first calls cannot collide on the primary key, and
  -- concurrent grant/revoke/submit/withdraw for one contributor are serialised on this row.
  insert into private.operator_consents (contributor_ref, version, granted, generation) values (v_ref, p_version, false, 0) on conflict (contributor_ref) do nothing;
  select generation, granted into v_gen, v_was from private.operator_consents where contributor_ref = v_ref for update;
  -- Generation-aware revoke (client compensation after a failed local save): applied ONLY if that exact period is still the current one,
  -- so it can never revoke a genuinely renewed (newer) consent.
  if p_expected_generation is not null and v_gen is distinct from p_expected_generation then
    return jsonb_build_object('granted', v_was, 'generation', v_gen, 'applied', false);
  end if;
  if p_granted and (not v_was or coalesce(p_new_period, false)) then
    update private.operator_consents set version = p_version, granted = true, generation = generation + 1, updated_at = now() where contributor_ref = v_ref returning generation into v_gen;   -- renewed consent = NEW period
  else
    update private.operator_consents set version = p_version, granted = p_granted, updated_at = now() where contributor_ref = v_ref;
  end if;
  return jsonb_build_object('granted', p_granted, 'generation', v_gen, 'applied', true);
end $$;

-- ---- Submission (untrusted input: every rule re-checked here) ----
create or replace function public.submit_operator_fingerprint(p_payload jsonb) returns jsonb
language plpgsql security definer set search_path = '' as $$
declare v_ref bytea; v_fams jsonb; v_f text; v_e jsonb; v_t jsonb; v_tag text; v_hash text; v_id uuid; v_new boolean; v_n int; v_specific int := 0; v_total int := 0; v_tags text[]; v_canon text := ''; v_gen int;
begin
  if auth.uid() is null or private.is_anonymous() then raise exception 'auth_required' using errcode = 'P0001'; end if;
  if not coalesce((select enabled from private.operator_settings where name = 'contributions_enabled'), false) then raise exception 'contributions_disabled' using errcode = 'P0001'; end if;
  v_ref := private.operator_ref();
  select generation into v_gen from private.operator_consents where contributor_ref = v_ref and granted and version = private.operator_consent_version() for share;   -- blocks a concurrent withdrawal until this submission commits
  if v_gen is null then raise exception 'consent_required' using errcode = 'P0001'; end if;
  if jsonb_typeof(p_payload) <> 'object' or not (p_payload ?& array['schema_version','observed_week','families']) or (select count(*) from jsonb_object_keys(p_payload)) <> 3
     or p_payload ->> 'schema_version' <> '1' or coalesce(p_payload ->> 'observed_week','') !~ '^\d{4}-W(0[1-9]|[1-4]\d|5[0-3])$'
     or jsonb_typeof(p_payload -> 'families') <> 'object' then raise exception 'invalid_payload' using errcode = 'P0001'; end if;
  v_fams := p_payload -> 'families';
  for v_f, v_e in select key, value from jsonb_each(v_fams) order by key collate "C" loop
    if v_f not in ('ttp','linguistic','bec','infrastructure','targeting','temporal') or jsonb_typeof(v_e) <> 'object'
       or not (v_e ?& array['tags','origin']) or (select count(*) from jsonb_object_keys(v_e)) <> 2
       or coalesce(v_e ->> 'origin','') not in ('direct_machine','trusted_external','historical','inference','untrusted_claim')
       or jsonb_typeof(v_e -> 'tags') <> 'array' or jsonb_array_length(v_e -> 'tags') not between 1 and 12 then raise exception 'invalid_payload' using errcode = 'P0001'; end if;
    v_tags := '{}';
    for v_t in select value from jsonb_array_elements(v_e -> 'tags') loop
      if jsonb_typeof(v_t) <> 'string' or not private.operator_valid_tag(v_f, v_t #>> '{}') then raise exception 'invalid_payload' using errcode = 'P0001'; end if;
      v_tags := v_tags || (v_t #>> '{}');
    end loop;
    if (select count(distinct x) from unnest(v_tags) x) <> cardinality(v_tags) then raise exception 'invalid_payload' using errcode = 'P0001'; end if;   -- duplicate tags
    v_total := v_total + 1;
    if v_f <> 'temporal' and exists (select 1 from unnest(v_tags) x where not private.operator_is_generic(v_f, x)) then v_specific := v_specific + 1; end if;
    v_canon := v_canon || v_f || '=' || (select string_agg(x, ',' order by x collate "C") from unnest(v_tags) x) || ';';
  end loop;
  if v_total < 2 or v_specific < 2 then raise exception 'invalid_payload' using errcode = 'P0001'; end if;   -- generic-only is never specific intelligence
  if (select count(*) from private.operator_rate_events where contributor_ref = v_ref and created_at > now() - interval '1 day') >= 10 then raise exception 'rate_limited' using errcode = 'P0001'; end if;
  if (select count(*) from public.operator_fingerprints where status = 'pending') >= 5000 then raise exception 'queue_full' using errcode = 'P0001'; end if;
  insert into private.operator_rate_events (contributor_ref) values (v_ref);
  v_hash := encode(extensions.digest(convert_to(v_canon, 'UTF8'), 'sha256'), 'hex');       -- == operator_shared_intel.fingerprint_hash (tags only)
  insert into public.operator_fingerprints (fingerprint_hash, families, observed_week) values (v_hash, v_fams, p_payload ->> 'observed_week')
    on conflict (fingerprint_hash) do nothing returning id into v_id;
  v_new := v_id is not null;
  if not v_new then select id into v_id from public.operator_fingerprints where fingerprint_hash = v_hash; end if;
  insert into private.operator_contributions (contributor_ref, fingerprint_id, consent_generation) values (v_ref, v_id, v_gen)
    on conflict (contributor_ref, fingerprint_id) do update set consent_generation = excluded.consent_generation;   -- re-contributing under the current period moves the link into it
  get diagnostics v_n = row_count;
  update public.operator_fingerprints set distinct_contributors = (select count(*) from private.operator_contributions where fingerprint_id = v_id) where id = v_id;   -- a repeat from the SAME contributor adds nothing
  return jsonb_build_object('status', case when v_new then 'quarantined' else 'duplicate' end);
end $$;

-- ---- Review (reviewer-only, no self-review, audited) ----
create or replace function public.review_operator_fingerprint(p_id uuid, p_decision text) returns jsonb
language plpgsql security definer set search_path = '' as $$
declare v_rows int;
begin
  if auth.uid() is null or not private.is_admin() then raise exception 'blocked' using errcode = 'P0001'; end if;
  if p_decision is null or p_decision not in ('approved','rejected') then raise exception 'invalid_payload' using errcode = 'P0001'; end if;
  if exists (select 1 from private.operator_contributions where fingerprint_id = p_id and contributor_ref = private.operator_ref()) then raise exception 'self_review' using errcode = 'P0001'; end if;   -- reviewers cannot approve their own contributions
  update public.operator_fingerprints set status = p_decision, reviewed_at = now() where id = p_id and status = 'pending';
  get diagnostics v_rows = row_count;
  if v_rows > 0 then insert into private.operator_review_events (fingerprint_id, reviewer_id, decision) values (p_id, auth.uid(), p_decision); end if;
  return jsonb_build_object('updated', v_rows > 0);
end $$;

create or replace function public.get_approved_operator_fingerprints()
returns table (record_id uuid, families jsonb, observed_week text) language sql stable security definer set search_path = '' as $$
  select id, families, observed_week from public.operator_fingerprints
  where status = 'approved' and expires_at > now() and auth.uid() is not null and not private.is_anonymous()
    and coalesce((select enabled from private.operator_settings where name = 'approved_read_enabled'), false)
  order by reviewed_at desc limit 500;
$$;

-- ---- Withdrawal: NOT gated by contributions_enabled or any client flag; authenticated, owner-scoped, idempotent, safe to retry ----
-- `deleted` is the number of private.operator_contributions rows removed, not the number of fingerprints garbage-collected.
-- p_generation: consent period (and older) to withdraw. NULL = unknown: withdraws only periods OLDER than an active consent
-- (or everything if consent is not active). A request can never reach a period newer than the one it names, so a stale retry cannot
-- touch contributions made under renewed consent. Consent is revoked only when the withdrawal covers the ACTIVE period.
create or replace function public.withdraw_operator_contributions(p_generation int default null) returns jsonb
language plpgsql security definer set search_path = '' as $$
declare v_ref bytea; v_ids uuid[]; v_deleted int := 0; v_cur int; v_granted boolean; v_max int;
begin
  if auth.uid() is null or private.is_anonymous() then raise exception 'auth_required' using errcode = 'P0001'; end if;
  if p_generation is not null and p_generation < 0 then raise exception 'invalid_payload' using errcode = 'P0001'; end if;
  v_ref := private.operator_ref();
  select generation, granted into v_cur, v_granted from private.operator_consents where contributor_ref = v_ref for update;
  v_cur := coalesce(v_cur, 0); v_granted := coalesce(v_granted, false);
  v_max := case when p_generation is null then (case when v_granted then v_cur - 1 else v_cur end) else least(p_generation, v_cur) end;
  -- Count deleted contribution links before orphan cleanup. This is the client-visible `deleted` contract.
  with gone as (delete from private.operator_contributions where contributor_ref = v_ref and coalesce(consent_generation, 0) <= v_max returning fingerprint_id)
    select coalesce(array_agg(fingerprint_id), '{}'), count(*)::int into v_ids, v_deleted from gone;
  update public.operator_fingerprints f set distinct_contributors = (select count(*) from private.operator_contributions c where c.fingerprint_id = f.id) where f.id = any (v_ids);
  delete from public.operator_fingerprints f where f.id = any (v_ids) and not exists (select 1 from private.operator_contributions c where c.fingerprint_id = f.id);
  if v_granted and v_max >= v_cur then update private.operator_consents set granted = false, updated_at = now() where contributor_ref = v_ref; end if;
  -- active_consent_preserved: a NULL-generation request deliberately left the ACTIVE period untouched (it is never revoked by an unknown-generation
  -- request); current_generation identifies that period so the client can report it truthfully. consent_revoked: the active period was covered and revoked.
  return jsonb_build_object('deleted', v_deleted, 'withdrawn_up_to', v_max, 'current_generation', v_cur,
                            'active_consent_preserved', (v_granted and v_max < v_cur), 'consent_revoked', (v_granted and v_max >= v_cur));       -- operator_rate_events are intentionally NOT touched
end $$;

-- ---- Admin kill switches (independent of Python flags) ----
create or replace function public.set_operator_sharing_enabled(p_name text, p_enabled boolean) returns jsonb
language plpgsql security definer set search_path = '' as $$
begin
  if auth.uid() is null or not private.is_admin() then raise exception 'blocked' using errcode = 'P0001'; end if;
  if p_name is null or p_enabled is null then raise exception 'invalid_payload' using errcode = 'P0001'; end if;
  update private.operator_settings set enabled = coalesce(p_enabled, false), updated_at = now() where name = p_name;
  return jsonb_build_object('updated', found);
end $$;

-- ---- Retention (documented strategy): pending 90 days, rejected 30 days, approved until expires_at (365 days), rate events 30 days,
-- orphans always. Not scheduled here; enable only after review:
--   select cron.schedule('purge-operator-fingerprints','23 3 * * *', $$select private.operator_purge()$$);
create or replace function private.operator_purge() returns void language plpgsql security definer set search_path = '' as $$
begin
  delete from public.operator_fingerprints where expires_at < now() or (status = 'pending' and created_at < now() - interval '90 days')
     or (status = 'rejected' and reviewed_at < now() - interval '30 days')
     or not exists (select 1 from private.operator_contributions c where c.fingerprint_id = id);
  delete from private.operator_rate_events where created_at < now() - interval '30 days';
end $$;
revoke all on function private.operator_purge(), private.operator_ref(), private.operator_valid_tag(text, text), private.operator_is_generic(text, text) from public, anon, authenticated;

revoke all on function public.submit_operator_fingerprint(jsonb), public.review_operator_fingerprint(uuid, text), public.get_approved_operator_fingerprints(),
  public.withdraw_operator_contributions(int), public.set_operator_consent(int, boolean, boolean, int), public.set_operator_sharing_enabled(text, boolean) from public, anon;
grant execute on function public.submit_operator_fingerprint(jsonb), public.review_operator_fingerprint(uuid, text), public.get_approved_operator_fingerprints(),
  public.withdraw_operator_contributions(int), public.set_operator_consent(int, boolean, boolean, int), public.set_operator_sharing_enabled(text, boolean) to authenticated;
