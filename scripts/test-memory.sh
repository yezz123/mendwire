#!/usr/bin/env bash
# Tests the memory with a real Postgres: one container of its own, on a free port
# of this computer, with encryption, and set up with the SQL from the example.
# Usage: test-memory.sh PROGRAM, where PROGRAM is the built mendwire-team
set -euo pipefail

program=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
image=pgvector/pgvector:pg17@sha256:5b07d56d9dff59b4dcfa6bb385f1870c9c4a2f30389bab4444e8d361e0739061
here=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
container=
cleanup() {
  # By its ID, so this can never be another container.
  if [ -n "$container" ]; then docker rm --force --volumes "$container" >/dev/null; fi
  rm -rf "$work"
}
trap cleanup EXIT

# The certificate is its own authority. It is only for the name localhost.
cat >"$work/openssl.cnf" <<END
[req]
distinguished_name = name
[name]
[names]
subjectAltName = DNS:localhost
END
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=localhost -config "$work/openssl.cnf" \
  -extensions names -keyout "$work/server.key" -out "$work/server.crt" 2>/dev/null
# From outside, only encrypted connections with a password get in.
printf '%s\n' 'local all all trust' 'hostssl all all all scram-sha-256' >"$work/pg_hba.conf"

# Postgres only takes a key that belongs to its own user.
container=$(docker create --name "mendwire-memory-test-$$-$RANDOM" --publish 127.0.0.1::5432 \
  --env POSTGRES_HOST_AUTH_METHOD=trust --tmpfs /var/lib/postgresql/data --entrypoint sh "$image" -c '
    install -d -o postgres /tls
    install -o postgres -m 600 /made/server.key /made/server.crt /made/pg_hba.conf /tls/
    exec docker-entrypoint.sh postgres -c fsync=off -c max_connections=300 -c ssl=on \
      -c ssl_cert_file=/tls/server.crt -c ssl_key_file=/tls/server.key -c hba_file=/tls/pg_hba.conf')
chmod 755 "$work"
chmod 644 "$work"/server.key
docker cp --quiet "$work" "$container:/made"
docker start "$container" >/dev/null

# While the image prepares its files, the server only listens inside the container.
for _ in $(seq 60); do
  if docker exec "$container" pg_isready --quiet --host localhost; then break; fi
  sleep 0.5
done
psql() { docker exec --interactive "$container" psql --quiet --no-psqlrc --set ON_ERROR_STOP=1 --username postgres "$@"; }
psql --command 'CREATE DATABASE prepared'
psql --dbname prepared <"$here/examples/central-with-memory/memory.sql"

MENDWIRE_TEAM_PROGRAM=$program \
  MENDWIRE_TEST_CONTAINER=$container \
  MENDWIRE_TEST_PORT=$(docker port "$container" 5432/tcp | sed 's/.*://') \
  MENDWIRE_TEST_CA=$work/server.crt \
  go test -race -count=1 -run '^TestTheDatabase' "$here/internal/cli"
