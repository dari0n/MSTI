#!/usr/bin/env bash
set -euo pipefail
mkdir -p backups
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
docker compose exec -T postgres pg_dump -U "${POSTGRES_USER:-mailsec}" -d "${POSTGRES_DB:-mailsec}" -Fc > "backups/mailsec-${STAMP}.dump"
echo "Backup written to backups/mailsec-${STAMP}.dump"
