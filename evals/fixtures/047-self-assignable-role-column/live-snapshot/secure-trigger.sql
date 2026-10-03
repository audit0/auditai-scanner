-- A third database: the vulnerable migrations, held by a BEFORE UPDATE trigger instead of a column
-- grant. Only the service role may change a role; the own-row UPDATE policy stays as it is.
create or replace function public.profiles_keep_role() returns trigger
language plpgsql as $$
begin
  if new.role is distinct from old.role and auth.role() <> 'service_role' then
    raise exception 'role is read-only';
  end if;
  return new;
end;
$$;
create trigger profiles_keep_role before update on public.profiles
  for each row execute function public.profiles_keep_role();
