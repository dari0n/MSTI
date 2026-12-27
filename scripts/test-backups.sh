#!/usr/bin/env bash
# No database or Docker daemon required. All commands are simulated locally.
set -euo pipefail
scripts="$(cd "$(dirname "$0")" && pwd)"
tmp="$(mktemp -d)"
trap 'rm -rf -- "$tmp"' EXIT
cd "$tmp"
cat > docker <<'MOCK'
#!/usr/bin/env bash
mock_command() {
  echo "$*" >> calls
  case "$5" in
    pg_dump) printf 'fixture'; return "${FAIL_DUMP:-0}" ;;
    pg_restore) [[ "$(cat)" == fixture ]] ;;
    dropdb|createdb) return 0 ;;
    *) return 1 ;;
  esac
}
mock_command "$@"
MOCK
printf '%s\n' '#!/usr/bin/env bash' 'echo 20010101T000000Z' > date
chmod +x docker date
export PATH="$PWD:$PATH"
[[ "$(command -v docker)" == "$PWD/docker" ]]
backup=backups/mailsec-20010101T000000Z.dump
if FAIL_DUMP=1 bash "$scripts/backup-postgres.sh"; then exit 1; fi
[[ ! -e "$backup" ]]
bash "$scripts/backup-postgres.sh"
[[ "$(cat "$backup")" == fixture ]]
if bash "$scripts/backup-postgres.sh" 2>/dev/null; then exit 1; fi
: > empty
echo invalid > damaged
for file in empty damaged missing; do
  if bash "$scripts/restore-postgres.sh" "$file" <<< RESTORE; then exit 1; fi
done
if bash "$scripts/restore-postgres.sh" "$backup" <<< cancel; then exit 1; fi
if grep -q 'dropdb' calls; then exit 1; fi
bash "$scripts/restore-postgres.sh" "$backup" <<< RESTORE
[[ "$(grep -c 'dropdb' calls)" == 1 ]]
grep -q 'pg_restore --exit-on-error' calls
echo "Backup tests passed"
