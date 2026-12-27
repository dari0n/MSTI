# MailSec Intelligence

Платформа управления security intelligence и Telegram-публикациями. Сейчас реализованы **Phase 1 — Core Infrastructure** и восемь проверяемых vertical slices **Phase 2 — Intelligence Sources**: реальные CISA KEV, NVD, OSV, CVE.org, GitHub Security Advisories, generic RSS/Atom и Red Hat Security Data API, нормализация CVE/advisories, Web UI ленты, диапазоны версий, детерминированные vulnerability alerts, moderation queue, category/vendor filters и source history/items. Остальные аналитические этапы Phase 2 ещё не реализованы и не имитируются.

## Возможности Phase 1

- FastAPI, SQLAlchemy 2, Alembic и PostgreSQL 16.
- Argon2id, серверные сессии, HttpOnly/Secure/SameSite cookies и CSRF.
- Обязательная TOTP MFA для администратора, QR-привязка при первом входе, одноразовые recovery codes и аудируемый сброс второго фактора.
- Permission-based RBAC; bootstrap первого администратора через CLI.
- Раздел **Пользователи** для смены ролей `READ_ONLY` ↔ `ADMIN` с причиной, optimistic locking, audit и отзывом активных сессий. Нельзя изменить собственную роль или понизить последнего активного администратора.
- Опциональная самостоятельная регистрация с ролью `READ_ONLY`, минимальным набором read permissions и обязательной TOTP-привязкой. По умолчанию выключена через `MAILSEC_REGISTRATION_ENABLED=false`.
- Telegram whitelist: событие `my_chat_member` автоматически добавляет чат выключенным после добавления бота; удаление бота отключает чат. Явные enable/disable, блокировка и soft delete сохраняются.
- Optimistic locking через `If-Match` и версии ресурсов.
- Durable publication outbox, уникальный delivery key, идемпотентные тестовые сообщения, retry states и история попыток.
- Повторная проверка kill switch, whitelist и блокировок непосредственно перед Telegram API.
- Отдельный webhook с проверкой secret token и командами `/start`, `/help`, `/status`.
- Next.js + React + TypeScript + Tailwind/shadcn UI: обзор, чаты, публикации, аудит и настройки.
- Celery worker/publisher/beat, Redis, Prometheus и Grafana.
- Nginx reverse proxy и скрипты PostgreSQL backup/restore.

## Реализованный срез Phase 2

- Source registry для `CISA_KEV`, `NVD_CVE`, `OSV`, `CVE_ORG`, `GITHUB_ADVISORIES`, `RSS_ATOM` и `RED_HAT_CVE`: создание, редактирование, включение/выключение, ручной и автоматический сбор.
- Официальные фиксированные API endpoints, timeout 30 секунд, retry для сетевых ошибок/429/5xx с учётом числового `Retry-After`, запрет redirects и лимит ответа 20 MB. Для generic RSS/Atom настраивается HTTPS URL с allowlist и лимитом 5 MB.
- Зашифрованная конфигурация источника; API не возвращает `api_key`, `token` или `password`.
- CISA KEV JSON загружается целиком. NVD CVE API 2.0 возвращает 1–100 записей, изменённых за последние 7 дней. OSV получает до 50 явно заданных CVE за синхронизацию.
- CVE.org public CVE Services API получает до 50 явно заданных CVE JSON 5 записей и нормализует CNA/ADP descriptions, metrics, CWE и affected versions. Публичный mass listing не заявляется: он требует Bulk Download credentials.
- GitHub Global Security Advisories REST API поддерживает reviewed/unreviewed/malware, optional CVE filter и token, курсорную пагинацию 1–10 страниц за запуск и checkpoint с перекрытием даты обновления. Незавершённый cursor продолжается следующим запуском.
- Generic RSS/Atom использует maintained `feedparser`, принимает 1–200 entries, превращает HTML в plain text и разделяет multi-CVE entry на отдельные наблюдения. Entry без CVE становится `ADVISORY`. Разрешены только HTTPS port 443, exact host allowlist и публичные IP/DNS resolutions; ETag/Last-Modified и 304 поддерживаются.
- Reusable vendor CVE framework используется реальным Red Hat Security Data API для 1–50 явных CVE. Сохраняются CVSS v3, CWE, `affected_release`, `package_state`, patch/fix state и CPE; CPE 2.2 не подменяется CPE 2.3.
- Source items с content hash, fetch history, health/checkpoints и snapshots изменений. Новый connector checkpoint сохраняется только после успешного ingestion всего набора.
- Канонические CVE объединяются по идентификатору между источниками; GHSA и feed entry без CVE сохраняются как `ADVISORY`. CVSS/CWE/CPE, affected packages, version conditions и patch status сохраняются без искусственного заполнения отсутствующих оценок. Red Hat/RSS не перезаписывают CVSS другого authoritative источника.
- Celery Beat проверяет расписание каждые 30 секунд; зависший `RUNNING` становится доступным для повторного запуска через 10 минут.
- Web UI **Источники** и **Уязвимости**: health, ошибки, item counts, настройки feed/CVE IDs, поиск, offset pagination, карточки CVE/advisories и ссылки на официальные записи. Для каждого источника доступны записи и история запусков: поиск по ID/URL/тексту, фильтр статуса, HTTP code, счётчики изменений, длительность, полный текст и raw JSON по явному открытию.

Добавлены отдельные `affected_version_ranges`: явные границы OSV/CVE JSON 5/NVD, строго разобранные выражения GitHub и Red Hat fixed/Not affected evidence сохраняются без дубликатов и отображаются в карточке уязвимости. Comparator `version-ranges-v1` поддерживает SemVer, PEP 440, exact/opaque versions, excluded versions, fixed patches и осторожные `DIRECT_MATCH`/`POTENTIAL_MATCH`/`NOT_AFFECTED`/`UNKNOWN`. Полный Asset Matching с инвентарём относится к Phase 4.

В настройках Telegram-чата vulnerability alerts можно ограничить категориями и правилами `vendor/product`. Поддерживаются точная пара, только Product любого вендора и только Vendor для всех его продуктов. Пустые списки означают отсутствие ограничений; тестовые сообщения не фильтруются. Категории уязвимости определяются детерминированно по CWE и явным терминам источника, сохраняются в БД и возвращаются API. При новом или изменённом ingestion для enabled, не удалённых и не заблокированных чатов в режиме `AUTOMATIC` с валидным официальным CVSS создаются `VULNERABILITY_ALERT` в durable outbox с учётом severity, категорий и продуктового фильтра. Для режима `APPROVAL_REQUIRED` такая запись поступает в moderation queue; запись без официального CVSS также поступает на модерацию с причиной `MISSING_CVSS`, но никогда не отправляется автоматически.

Web UI **Модерация** показывает точный текст, совпавшие продукты и append-only историю. Approve с обязательной причиной и `If-Match` повторно проверяет kill switch, whitelist, блокировку и текущие category/vendor/product фильтры, затем создаёт обычную outbox-запись; reject не создаёт публикацию. Решения защищены RBAC/CSRF и сохраняются в аудите. Стабильный ключ дедупликации включает chat, vulnerability, revision и kind: повтор неизменённого источника не дублирует ни outbox, ни moderation item, а новая revision обрабатывается отдельно. Publisher повторно проверяет whitelist и kill switch перед Telegram API. Текст формируется детерминированно из фактов источника без AI.

Asset/exploit matching и `publication_frequency_seconds` в этом срезе не применяются. Это рабочий outbox/moderation slice, но не полный intelligence pipeline из ТЗ.

Остальные vendor/threat/protocol intelligence относятся к следующим срезам Phase 2. Отдельные source test/enable/disable endpoints и перевод ручного sync в durable async Operation ещё не реализованы. Массовая автоматическая синхронизация всего CVE List через CVE.org также относится к отдельному credential-backed срезу.

## Быстрый запуск в Docker

Требуются Docker Engine и Docker Compose v2.

1. Создайте локальную конфигурацию:

   ```bash
   cp .env.example .env
   ```

   В Windows PowerShell: `Copy-Item .env.example .env`.

2. Замените все `replace-with-*` в `.env` на случайные значения. Для локальной разработки `MAILSEC_SECURE_COOKIES=false`; при HTTPS в production установите `true`. Самостоятельная регистрация выключена по умолчанию; при необходимости задайте `MAILSEC_REGISTRATION_ENABLED=true`. Новые пользователи получают только `READ_ONLY` и обязаны привязать TOTP.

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

   Команда интерактивно запросит пароль. При первом входе Web UI покажет QR-код: отсканируйте его authenticator, подтвердите текущий TOTP и сохраните показанные один раз recovery codes. Пароль не передавайте в аргументах командной строки.

   Если устройство с TOTP утеряно, администратор может сбросить второй фактор в **Настройках** с повторным вводом пароля и причины. Аварийный сброс без работающей сессии выполняется через CLI:

   ```bash
   docker compose exec backend python -m app.cli reset-mfa --email admin@example.com
   ```

   Оба способа отзывают другие сессии; CLI отзывает все сессии пользователя. После сброса новая привязка выполняется через QR-код.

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

Для PostgreSQL требуется расширение `pg_trgm`. Миграция устанавливает его автоматически при наличии прав. В управляемой базе попросите администратора заранее включить расширение, если роль миграций не может этого сделать. На большой базе запланируйте окно обслуживания для создания индексов. [Подробнее об индексах и откате](docs/database.md#поиск-по-фрагменту-и-тегам).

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

Live smoke-тесты CVE.org, GitHub, Red Hat API и RSS/Atom не входят в основной набор и выполняются отдельно:

```bash
MAILSEC_LIVE_SOURCE_TESTS=1 pytest tests/test_intelligence_sources.py tests/test_intelligence_feeds.py -m live
```

Они делают ограниченные публичные запросы для `CVE-2024-3094` и Red Hat RHSA RSS, не требуют токенов и не изменяют базу данных. Сетевой сбой такого запуска не скрывается и не считается успешной live-проверкой.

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

Подробные проектные решения и контракты находятся в `docs/architecture.md`, `docs/database.md`, `docs/api.md`, `docs/openapi.yaml` и `docs/implementation-plan.md`. История фактически реализованных возможностей, миграций и проверок — в `CHANGELOG.md`.
