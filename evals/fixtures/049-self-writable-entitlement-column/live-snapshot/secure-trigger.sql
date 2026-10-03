-- A third database: the vulnerable migrations, with the credits held by a BEFORE UPDATE trigger that
-- puts the old value back for anyone but the service role (the payment webhook).
create or replace function public.profiles_keep_credits() returns trigger
language plpgsql as $$
begin
  if auth.role() <> 'service_role' then
    new.credits := old.credits;
  end if;
  return new;
end;
$$;
create trigger profiles_keep_credits before update on public.profiles
  for each row execute function public.profiles_keep_credits();
