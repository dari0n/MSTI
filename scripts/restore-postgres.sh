#!/usr/bin/env bash
set -euo pipefail
if [[ $# -ne 1 ]]; then
  echo "Usage: $0 backups/mailsec-YYYYMMDDTHHMMSSZ.dump" >&2
  exit 2
fi
BACKUP="$1"
if [[ ! -f "$BACKUP" ]]; then
  echo "Backup not found: $BACKUP" >&2
  exit 2
fi
if [[ ! -s "$BACKUP" ]]; then
  echo "Empty backup: $BACKUP" >&2
  exit 2
fi
# Read the entire archive offline before any destructive database command.
docker compose exec -T postgres pg_restore --file=/dev/null < "$BACKUP"
printf 'This replaces ALL data in %s. Type RESTORE to continue: ' "${POSTGRES_DB:-mailsec}"
read -r confirmation
[[ "$confirmation" == "RESTORE" ]] || { echo "Cancelled"; exit 1; }
docker compose exec -T postgres dropdb -U "${POSTGRES_USER:-mailsec}" --if-exists "${POSTGRES_DB:-mailsec}"
docker compose exec -T postgres createdb -U "${POSTGRES_USER:-mailsec}" "${POSTGRES_DB:-mailsec}"
docker compose exec -T postgres pg_restore --exit-on-error -U "${POSTGRES_USER:-mailsec}" -d "${POSTGRES_DB:-mailsec}" --no-owner --no-privileges < "$BACKUP"
echo "Restore completed. Restart application services and verify migration state."
