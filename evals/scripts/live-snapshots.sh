#!/usr/bin/env bash
# Live-database snapshots of fixture pairs: each variant's migrations applied to a fresh Supabase
# Postgres, `live-snapshot/seed.sql` run after them (rows a working app would have), then the snapshot
# query the product ships, run as postgres. Written to <fixture>/live-snapshot/<variant>.json,
# which evals/harness/live-snapshots.test.ts reads: a database rule must judge the database the
# migrations build the same way it judges the migrations.
#
#   npx tsc -b && evals/scripts/live-snapshots.sh evals/fixtures/047-self-assignable-role-column ...
#
# The container has no network (--network none). The image's own init gives auth.users and the API
# roles; Storage's tables come from storage-api's migrations, which are not run here, so a bare
# storage.buckets stands in. Each database is owned by postgres, as on the hosted platform, which is
# what lets postgres create tables in public. `docker rm -f auditai-snapshots` cleans up.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
IMAGE=public.ecr.aws/supabase/postgres:17.6.1.167
DB=auditai-snapshots
su() { docker exec -i "$DB" psql -U supabase_admin -h localhost -v ON_ERROR_STOP=1 -qAt "$@"; }
pg() { docker exec -i "$DB" psql -U postgres -h localhost -v ON_ERROR_STOP=1 -qAt "$@"; }

query="$(mktemp)"
node --input-type=module -e "
import { SNAPSHOT_QUERY } from '$ROOT/packages/scanner/dist/snapshot-query.js';
process.stdout.write(SNAPSHOT_QUERY);" > "$query"

docker rm -f "$DB" >/dev/null 2>&1 || true
docker run -d --name "$DB" --network none -e POSTGRES_PASSWORD=snapshots "$IMAGE" >/dev/null
until su -d postgres -c 'select 1' >/dev/null 2>&1; do sleep 1; done
docker cp "$query" "$DB:/tmp/snapshot.sql"
su -d postgres -c "create table if not exists storage.buckets (id text primary key, public boolean not null default false);"
# pg_cron and pg_net keep a connection to `postgres`; the copy is taken between their reconnects.
for _ in 1 2 3 4 5 6 7 8 9 10; do
  su -d template1 -c "select pg_terminate_backend(pid) from pg_stat_activity where datname = 'postgres' and pid <> pg_backend_pid();" \
    -c "create database pristine template postgres;" >/dev/null 2>&1 && break
  sleep 0.3
done
su -d pristine -c 'select 1' >/dev/null

for fixture in "$@"; do
  fixture="$(cd "$fixture" && pwd)"
  mkdir -p "$fixture/live-snapshot"
  # Besides the two variants, every other .sql in live-snapshot/ is a further secure database: the
  # vulnerable migrations plus that file (a BEFORE trigger that holds the column back, say).
  extra=()
  for f in "$fixture/live-snapshot/"*.sql; do
    [ -e "$f" ] && [ "$(basename "$f")" != seed.sql ] && extra+=("$(basename "$f" .sql)")
  done
  for variant in vulnerable secure ${extra[@]+"${extra[@]}"}; do
    su -d template1 -c "drop database if exists v" -c "create database v template pristine owner postgres" >/dev/null
    if [ -d "$fixture/$variant" ]; then
      cat "$fixture/$variant/supabase/migrations/"*.sql | pg -d v >/dev/null
    else
      cat "$fixture/vulnerable/supabase/migrations/"*.sql "$fixture/live-snapshot/$variant.sql" | pg -d v >/dev/null
    fi
    if [ -f "$fixture/live-snapshot/seed.sql" ]; then su -d v < "$fixture/live-snapshot/seed.sql" >/dev/null; fi
    su -d v -c 'analyze' >/dev/null
    pg -d v -f /tmp/snapshot.sql > "$fixture/live-snapshot/$variant.json"
    echo "$(basename "$fixture")/$variant: $(wc -c < "$fixture/live-snapshot/$variant.json") bytes"
  done
done
docker rm -f "$DB" >/dev/null
rm -f "$query"
