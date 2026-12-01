-- Focused Phase 7 checks. Run only on the isolated local test database after migration.
do $phase7$
declare v text; n int;
begin
  select prosrc into v from pg_proc p join pg_namespace s on s.oid=p.pronamespace where s.nspname='public' and p.proname='submit_operator_fingerprint' and pg_get_function_identity_arguments(p.oid)='p_payload jsonb';
  if v is null or position($q$p_payload ->> 'schema_version' <> '1'$q$ in v)=0 then raise exception 'Submission schema version must match operator_shared_intel.SCHEMA_VERSION=1'; end if;
  select prosrc into v from pg_proc p join pg_namespace s on s.oid=p.pronamespace where s.nspname='public' and p.proname='withdraw_operator_contributions';
  if v is null or position('count(*)::int into v_ids, v_deleted' in v)=0 then raise exception 'Withdrawal deleted count must count contribution links'; end if;
  if not (select relrowsecurity from pg_class where oid='public.operator_fingerprints'::regclass) then raise exception 'RLS must be enabled'; end if;
  select count(*) into n from pg_policies where schemaname='public' and tablename='operator_fingerprints';
  if n <> 0 then raise exception 'Quarantine table must have no direct API policies'; end if;
  if has_table_privilege('anon','public.operator_fingerprints','SELECT') or has_table_privilege('authenticated','public.operator_fingerprints','SELECT') then raise exception 'Direct API table reads must be revoked'; end if;
  if has_function_privilege('anon','public.set_operator_sharing_enabled(text,boolean)','EXECUTE') or has_function_privilege('public','public.review_operator_fingerprint(uuid,text)','EXECUTE') then raise exception 'RPC execute privileges are too broad'; end if;
end $phase7$;
-- Vocabulary parity is a promotion gate: compare all values from Python sql_vocabulary() (ttp subfamilies, ISO countries, generic sets, regexes, prefixes) against both SQL validators; fail on either one-way mismatch.
