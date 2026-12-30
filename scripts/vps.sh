#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
umask 077
unset COMPOSE_PROFILES COMPOSE_ENV_FILES VPS_DB_PASSWORD VPS_SESSION_KEY VPS_TELEGRAM_TOKEN VPS_TELEGRAM_PROXY VPS_TELEGRAM_POLLING VPS_GRAFANA_PASSWORD
if [[ ${1:-} == init ]]; then
  command -v openssl >/dev/null
  set -C
  db=$(openssl rand -hex 32)
  session=$(openssl rand -hex 48)
  grafana=$(openssl rand -hex 32)
  printf 'VPS_DB_PASSWORD=%s\nVPS_SESSION_KEY=%s\nVPS_GRAFANA_PASSWORD=%s\nVPS_TELEGRAM_TOKEN=\nVPS_TELEGRAM_PROXY=\nVPS_TELEGRAM_POLLING=false\n' "$db" "$session" "$grafana" > .env.vps
  exit
fi
dc() { docker compose -p msti-vps --env-file .env.vps -f docker-compose.yml -f docker-compose.vps.yml "$@"; }
check() {
  dc config --format json | python3 -c '
import json,sys
s=json.load(sys.stdin)["services"]
if [name for name,v in s.items() if "MAILSEC_TELEGRAM_PROXY" in v.get("environment",{})] != ["publisher"]:
    sys.exit("Telegram proxy must be scoped to publisher")
ports=[(name,p.get("host_ip"),str(p["published"]),p["target"]) for name,v in s.items() for p in v.get("ports",[])]
if ports != [("nginx","127.0.0.1","18080",80)]:
    sys.exit("Unexpected published ports")
for name in ("backend","worker","publisher","scheduler","telegram-bot","migrate"):
    env=s[name]["environment"]
    if env["MAILSEC_ENVIRONMENT"]!="production" or len(env["MAILSEC_SECRET_KEY"])<32 or env["MAILSEC_REGISTRATION_ENABLED"]!="false" or env["MAILSEC_SECURE_COOKIES"]!="true":
        sys.exit("Unsafe environment: "+name)
if len(s["postgres"]["environment"]["POSTGRES_PASSWORD"])<32:
    sys.exit("Invalid database password")
'
}
case ${1:-} in
  check) check ;;
  up)
    check
    dc up -d --build --wait --wait-timeout 240
    for path in login api/v1/health/ready; do
      curl --retry 12 --retry-connrefused --retry-delay 2 -fsS "http://127.0.0.1:18080/$path" -o /dev/null
    done ;;
  admin) dc exec backend python -m app.cli bootstrap-admin --email "${2:?Provide email}" ;;
  cli) shift; exec python3 ./msti --port 18080 "$@" ;;
  link) dc exec backend python -m app.cli link-telegram-user --email "${2:?Provide email}" --telegram-user-id "${3:?Provide Telegram user ID}" ;;
  publisher) check; dc up -d --build --no-deps --wait publisher ;;
  telegram-check)
    dc exec -T publisher python -c 'import asyncio
from app.core.config import get_settings
from app.services.telegram_transport import check_delivery
raise SystemExit(asyncio.run(check_delivery(get_settings())))' ;;
  bot) check; dc up -d --build --no-deps telegram-bot ;;
  status) dc ps ;;
  logs) dc logs --tail=80 "${@:2}" ;;
  stop) dc stop ;;
  backup)
    mkdir -p backups
    tmp=$(mktemp backups/.vps.XXXXXXXX)
    trap 'rm -f -- "$tmp"' EXIT
    dc exec -T postgres pg_dump -U mailsec -d mailsec -Fc > "$tmp"
    dc exec -T postgres pg_restore -l < "$tmp" >/dev/null
    target="backups/vps-$(date -u +%Y%m%dT%H%M%SZ).dump"
    ln "$tmp" "$target"
    echo "$target" ;;
  *) echo "Usage: bash scripts/vps.sh init|check|up|admin EMAIL|cli COMMAND|link EMAIL ID|bot|publisher|telegram-check|status|logs|backup|stop" >&2; exit 2 ;;
esac
