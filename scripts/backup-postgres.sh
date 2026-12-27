#!/usr/bin/env bash
set -euo pipefail
umask 077
mkdir -p backups
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
target="backups/mailsec-${STAMP}.dump"
tmp="$(mktemp backups/.mailsec.XXXXXXXX)"
trap 'rm -f -- "$tmp"' EXIT
docker compose exec -T postgres pg_dump -U "${POSTGRES_USER:-mailsec}" -d "${POSTGRES_DB:-mailsec}" -Fc > "$tmp"
[[ -s "$tmp" ]] || { echo "Empty database dump" >&2; exit 1; }
# Publish only a complete file and never replace another backup from the same second.
ln "$tmp" "$target"
echo "Backup written to $target"
