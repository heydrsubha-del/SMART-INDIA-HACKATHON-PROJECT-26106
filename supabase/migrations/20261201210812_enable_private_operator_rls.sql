-- Defense in depth for Phase 7 private operator tables.
-- No API policies are added: access remains through the existing SECURITY DEFINER RPCs.
alter table private.operator_secrets enable row level security;
alter table private.operator_settings enable row level security;
alter table private.operator_contributions enable row level security;
alter table private.operator_rate_events enable row level security;
alter table private.operator_consents enable row level security;
alter table private.operator_review_events enable row level security;
