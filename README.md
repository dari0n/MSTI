# MailSec Intelligence

Платформа управления security intelligence и Telegram-публикациями. Текущий релиз реализует **Phase 1 — Core Infrastructure**: защищённый вход, PostgreSQL, RBAC/MFA, whitelist получателей, durable outbox, аудит, Web UI и observability. Сбор и обогащение уязвимостей относятся к Phase 2 и здесь не имитируются.

## Возможности Phase 1

- FastAPI, SQLAlchemy 2, Alembic и PostgreSQL 16.
- Argon2id, серверные сессии, HttpOnly/Secure/SameSite cookies и CSRF.
- Обязательная TOTP MFA для администратора и одноразовые recovery codes.
- Permission-based RBAC; bootstrap первого администратора через CLI.
- Telegram whitelist: чаты отключены по умолчанию, явные enable/disable, блокировка и soft delete.
- Optimistic locking через `If-Match` и версии ресурсов.
- Durable publication outbox, уникальный delivery key, идемпотентные тестовые сообщения, retry states и история попыток.
- Повторная проверка kill switch, whitelist и блокировок непосредственно перед Telegram API.
- Отдельный webhook с проверкой secret token и командами `/start`, `/help`, `/status`.
- Next.js + React + TypeScript + Tailwind/shadcn UI: обзор, чаты, публикации, аудит и настройки.
- Celery worker/publisher/beat, Redis, Prometheus и Grafana.
- Nginx reverse proxy и скрипты PostgreSQL backup/restore.

## Быстрый запуск в Docker

Требуются Docker Engine и Docker Compose v2.

1. Создайте локальную конфигурацию:

   ```bash
   cp .env.example .env
   ```

   В Windows PowerShell: `Copy-Item .env.example .env`.

2. Замените все `replace-with-*` в `.env` на случайные значения. Для локальной разработки `MAILSEC_SECURE_COOKIES=false`; при HTTPS в production установите `true`.

3. Соберите и запустите сервисы:

   ```bash
   docker compose up --build -d
   docker compose ps
   ```

   `migrate` применяет Alembic migrations до запуска backend.

4. Создайте первого администратора:

   ```bash
   docker compose exec backend python -m app.cli bootstrap-admin --email admin@example.com
   ```

   Команда интерактивно запросит пароль, затем один раз покажет TOTP secret, provisioning URI и recovery codes. Добавьте secret в authenticator и сохраните recovery codes в менеджере секретов. Не передавайте пароль в аргументах командной строки.

5. Откройте:

   - Web UI: http://localhost:8080
   - API health: http://localhost:8080/api/v1/health/ready
   - Grafana: http://localhost:3001

Логи:

```bash
docker compose logs -f backend publisher telegram-bot
```

Остановка без удаления данных:

```bash
docker compose down
```

## Настройка Telegram

1. Создайте бота через BotFather и задайте `MAILSEC_TELEGRAM_BOT_TOKEN` в `.env`.
2. Задайте независимый случайный `MAILSEC_TELEGRAM_WEBHOOK_SECRET`.
3. Добавьте бота в группу/канал и выдайте право отправки сообщений.
4. Добавьте числовой Chat ID через Web UI. Чат останется отключённым до действия **Разрешить** с указанием причины.
5. Для webhook нужен публичный HTTPS endpoint. Зарегистрируйте его через Bot API:

   ```bash
   curl -X POST "https://api.telegram.org/bot<TOKEN>/setWebhook" \
     --data-urlencode "url=https://intel.example.com/telegram/webhook" \
     --data-urlencode "secret_token=<WEBHOOK_SECRET>"
   ```

   Не публикуйте токен в журналах или репозитории. `/status` доступен только Telegram user, связанному с платформенным аккаунтом:

   ```bash
   docker compose exec backend python -m app.cli link-telegram-user \
     --email admin@example.com --telegram-user-id 123456789
   ```

Тест из Web UI создаёт запись в outbox. Если токен не задан, запись завершится ошибкой конфигурации; это не считается успешной доставкой.

## Локальная разработка

Backend (Python 3.12):

```bash
python -m venv .venv
# Linux/macOS: source .venv/bin/activate
# Windows Git Bash: source .venv/Scripts/activate
python -m pip install -e './backend[dev]'
cd backend
alembic upgrade head
uvicorn app.main:app --reload
```

Frontend (Node.js 24):

```bash
cd frontend
npm ci
npm run dev -- --hostname 0.0.0.0 --port 7100
```

Next.js проксирует `/api` на `http://localhost:8000`; адрес можно изменить через `API_INTERNAL_URL`.

## Проверки

```bash
cd backend
ruff format --check app tests
ruff check app tests
pytest
```

Интеграционный PostgreSQL-тест пропускается без `MAILSEC_TEST_DATABASE_URL`:

```bash
MAILSEC_TEST_DATABASE_URL='postgresql+asyncpg://mailsec:mailsec@localhost:5432/mailsec' pytest
```

Frontend:

```bash
cd frontend
npm run lint
npm run build
```

## Backup и restore

Создать compressed custom-format backup:

```bash
bash scripts/backup-postgres.sh
```

Файл появится в `backups/`. Восстановление **удаляет текущую базу** и требует ввести `RESTORE`:

```bash
bash scripts/restore-postgres.sh backups/mailsec-YYYYMMDDTHHMMSSZ.dump
docker compose restart backend worker publisher scheduler telegram-bot
```

После восстановления проверьте `docker compose exec backend alembic current` и выполните `alembic upgrade head`, если резервная копия относится к более ранней схеме. Храните копии вне Docker volume и регулярно проверяйте restore на отдельном окружении.

## Эксплуатация и безопасность

- Не используйте development secrets и пароли Grafana по умолчанию в production.
- Заполняйте `MAILSEC_ALLOWED_HOSTS` реальными hostname через запятую.
- Для HTTPS установите `MAILSEC_SECURE_COOKIES=true`; терминацию TLS выполняет внешний reverse proxy перед bundled Nginx.
- Ограничьте сетевой доступ к портам PostgreSQL, backend и Grafana. В production лучше убрать их публикацию наружу и оставить только HTTPS entrypoint.
- Kill switch в **Настройках** останавливает новые и запланированные отправки после повторной проверки publisher.
- Токены не сохраняются в payload, audit или ошибках; ошибки Telegram проходят redaction.
- История audit доступна только пользователям с `audit:read`.

Подробные проектные решения и контракты находятся в `docs/architecture.md`, `docs/database.md`, `docs/api.md`, `docs/openapi.yaml` и `docs/implementation-plan.md`.
