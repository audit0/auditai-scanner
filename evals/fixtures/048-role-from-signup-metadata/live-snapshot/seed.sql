-- One signed-up user with a profile in one tenant: a working app has rows, and the database says so
-- through its statistics (`hasRows` in the snapshot). Profile rows are created by the app's
-- service-role route here, which a snapshot cannot see.
insert into auth.users (id, raw_user_meta_data) values ('00000000-0000-0000-0000-00000000000a', '{}');
insert into public.tenants (id, name) values ('00000000-0000-0000-0000-0000000000a1', 'acme')
  on conflict do nothing;
insert into public.profiles (id, tenant_id, email)
  select '00000000-0000-0000-0000-00000000000a', '00000000-0000-0000-0000-0000000000a1', 'a@example.test'
  where not exists (select 1 from public.profiles);
