#!/bin/sh
set -eu

volume=/var/lib/postgresql/data
cluster=$volume/cluster
shared_socket=/var/run/postgresql
hba=/opt/trassir/pg_hba.conf

if [ "$(id -u)" = 0 ]; then
    mkdir -p "$volume" "$shared_socket"
    chown postgres:postgres "$volume" "$shared_socket"
    chmod 0700 "$volume"
    chmod 0755 "$shared_socket"
    exec gosu postgres "$0"
fi

umask 077
if [ ! -s "$cluster/PG_VERSION" ]; then
    if [ -e "$cluster" ] || [ -e "$volume/PG_VERSION" ]; then
        echo "Unexpected PostgreSQL data layout in $volume. Inspect the volume before initializing." >&2
        exit 1
    fi
    staging=$(mktemp -d "$volume/.init.XXXXXX")
    trap 'rm -rf "$staging"' EXIT
    initdb -D "$staging" -U postgres --auth-local=peer --auth-host=reject --encoding=UTF8 --locale=C
    mv -T "$staging" "$cluster"
    trap - EXIT
fi

# Run migrations through a private socket. The public socket appears only when they succeed.
private_socket=$(mktemp -d /tmp/trassir-pg.XXXXXX)
started=false
cleanup() {
    if [ "$started" = true ]; then
        pg_ctl -D "$cluster" -m fast -w stop
        started=false
    fi
    rm -rf "$private_socket"
}
trap cleanup EXIT
trap 'exit 1' INT TERM
pg_ctl -D "$cluster" -o "-c listen_addresses='' -c unix_socket_directories=$private_socket -c hba_file=$hba" -w start
started=true
sql() {
    psql -X -q -v ON_ERROR_STOP=1 -h "$private_socket" -U postgres "$@"
}
sql -d postgres -f /opt/trassir/bootstrap.sql

for filename in 001_registry.sql 002_profiles_policy.sql 004_analytics_profiles.sql 005_admin.sql 006_user_management.sql 007_group_management.sql 008_full_capabilities.sql 009_user_audit.sql 010_tokens_admin_telegram.sql 011_config_backup_and_vms_tools.sql 012_poll_cache_and_scheduler.sql; do
    migration=/opt/trassir/migrations/$filename
    digest=$(sha256sum "$migration")
    digest=${digest%% *}
    stored=$(sql -d trassir_mcp -At -v filename="$filename" <<'SQL'
SELECT sha256 FROM trassir_bootstrap.migrations WHERE filename = :'filename';
SQL
    )
    if [ "$stored" = "$digest" ]; then
        continue
    fi
    if [ -n "$stored" ]; then
        echo "Checksum changed for applied migration $filename" >&2
        exit 1
    fi
    echo "Applying $filename"
    # The migration owns its transaction. Record it immediately before the final COMMIT.
    awk '
        /^BEGIN;$/ { starts++ }
        /^COMMIT;$/ { commits++; next }
        commits && NF { exit 1 }
        { print }
        END { if (starts != 1 || commits != 1) exit 1 }
    ' "$migration" > "$private_socket/migration.sql"
    cat >> "$private_socket/migration.sql" <<'SQL'
INSERT INTO trassir_bootstrap.migrations (filename, sha256) VALUES (:'filename', :'digest');
COMMIT;
SQL
    sql -d trassir_mcp -v filename="$filename" -v digest="$digest" -f "$private_socket/migration.sql"
done

cleanup
trap - EXIT INT TERM
exec postgres -D "$cluster" -c listen_addresses= -c unix_socket_directories="$shared_socket" \
    -c hba_file="$hba" -c log_min_error_statement=panic -c log_error_verbosity=terse
