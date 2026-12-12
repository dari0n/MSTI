# MailSec Intelligence — установка и запуск для агента

Этот каталог содержит полную исходную структуру проекта. Все команды ниже выполняются из корня пакета `src/`, если явно не указано иное.

Пакет намеренно не содержит `.git`, реальные `.env`, виртуальные окружения, `node_modules`, build-кэши, резервные копии БД и другие локальные артефакты. Для настройки используется только `.env.example` и новые локальные секреты.

## 1. Что прочитать перед работой

1. `README.md` — запуск, эксплуатация и фактические возможности.
2. `CHANGELOG.md` — реализованные slices, миграции, проверки и ограничения.
3. `docs/implementation-plan.md` — текущий прогресс и оставшиеся фазы.
4. `docs/architecture.md` и `docs/database.md` — архитектурные и транзакционные инварианты.
5. `docs/api.md` и `docs/openapi.yaml` — фактические и целевые API-контракты.

Не считай целевые catalogue entries реализованными без проверки generated FastAPI OpenAPI и кода. Не выдавай заглушки за рабочую аналитику, AI, connectors или публикации.

## 2. Требования

Основной сценарий:

- Docker Engine с Docker Compose v2.
- Доступ к Docker Hub для загрузки базовых образов.
- Свободные порты `8080`, `8000`, `5432` и `3001` либо осознанное изменение публикации портов в `docker-compose.yml`.

Для локальной разработки без Docker:

- Python 3.12.
- Node.js 24 и npm.
- PostgreSQL 16 и Redis 7.

## 3. Быстрый запуск через Docker

### 3.1. Создай локальную конфигурацию

Linux/macOS/Git Bash:

```bash
cp .env.example .env
```

Windows PowerShell:

```powershell
Copy-Item .env.example .env
```

Замени в `.env` все значения `replace-with-*` на новые случайные секреты. Не используй реальные production secrets в тестовом окружении и не добавляй `.env` в git.

Обязательные для заполнения значения:

- `MAILSEC_SECRET_KEY` — не менее 32 случайных символов;
- `POSTGRES_PASSWORD` — отдельный сильный пароль БД;
- `GRAFANA_ADMIN_PASSWORD` — отдельный сильный пароль Grafana.

Для локального HTTP оставь:

```dotenv
MAILSEC_SECURE_COOKIES=false
MAILSEC_ALLOWED_HOSTS=backend,localhost,127.0.0.1
```

Для HTTPS в production используй `MAILSEC_SECURE_COOKIES=true`, реальные `MAILSEC_ALLOWED_HOSTS` и внешний reverse proxy с TLS.

Самостоятельная регистрация по умолчанию выключена. Чтобы разрешить её, установи `MAILSEC_REGISTRATION_ENABLED=true`. Новые пользователи получают только роль `READ_ONLY` без прав на изменение настроек, чатов и источников; после регистрации обязательна привязка TOTP по QR-коду. Не включай публичную регистрацию без понимания, что любой посетитель сможет создать read-only аккаунт.

### 3.2. Собери и запусти сервисы

```bash
docker compose up --build -d
docker compose ps
```

Сервис `migrate` автоматически применяет Alembic migrations до запуска backend. Проверь схему:

```bash
docker compose exec backend alembic current
```

Ожидаемый head на момент упаковки: `e8a2c4f61b37`.

Проверь готовность:

```bash
curl -fsS http://localhost:8080/api/v1/health/ready
```

Ожидаемый ответ:

```json
{"status":"ready","database":"ok"}
```

### 3.3. Создай первого администратора

```bash
docker compose exec backend python -m app.cli bootstrap-admin --email admin@example.com
```

Замени email на рабочий. Команда интерактивно запрашивает пароль. Агент не должен передавать пароль аргументом командной строки, записывать его в файлы или выводить в лог. Если интерактивный терминал недоступен, попроси пользователя выполнить эту команду самостоятельно.

При первом входе:

1. Открой http://localhost:8080.
2. Введи email и пароль администратора.
3. Отсканируй QR-код authenticator-приложением.
4. Подтверди текущий шестизначный TOTP.
5. Сохрани recovery codes, показанные один раз.

Аварийный сброс MFA без рабочей сессии:

```bash
docker compose exec backend python -m app.cli reset-mfa --email admin@example.com
```

После сброса потребуется новая QR-привязка. Не выполняй reset без явного запроса пользователя.

## 4. Полезные адреса и управление

- Web UI: http://localhost:8080
- Readiness: http://localhost:8080/api/v1/health/ready
- Backend напрямую: http://localhost:8000
- Grafana: http://localhost:3001

Логи основных сервисов:

```bash
docker compose logs -f backend publisher telegram-bot
```

Остановка без удаления данных:

```bash
docker compose down
```

Не используй `docker compose down -v` для обычной остановки: флаг `-v` удаляет volumes с данными.

## 5. Telegram — опционально

1. Создай бота через BotFather.
2. Запиши token только в локальный `.env`:

   ```dotenv
   MAILSEC_TELEGRAM_BOT_TOKEN=<NEW_BOT_TOKEN>
   MAILSEC_TELEGRAM_WEBHOOK_SECRET=<NEW_RANDOM_WEBHOOK_SECRET>
   ```

3. Пересоздай зависимые сервисы:

   ```bash
   docker compose up -d
   ```

4. Добавь бота в группу/канал и выдай право отправки сообщений.
5. Добавь числовой Chat ID через Web UI. Чат останется отключённым до явного действия **Разрешить** с причиной.
6. Тестовое сообщение запускай только по запросу пользователя. Его успешность определяется фактической доставкой, а не только созданием outbox-записи.

Для inbound webhook нужен публичный HTTPS endpoint:

```bash
curl -X POST "https://api.telegram.org/bot<TOKEN>/setWebhook" \
  --data-urlencode "url=https://intel.example.com/telegram/webhook" \
  --data-urlencode "secret_token=<WEBHOOK_SECRET>"
```

Не помещай реальный token в документацию, changelog, fixtures, snapshots, git или логи. Команда с token также может попасть в shell history; предпочтительно, чтобы setWebhook выполнял пользователь.

Связка Telegram user с платформенным аккаунтом для `/status`:

```bash
docker compose exec backend python -m app.cli link-telegram-user \
  --email admin@example.com --telegram-user-id 123456789
```

## 6. Локальная разработка

Для полного приложения предпочтителен Docker. Команды ниже предназначены для установки toolchain и проверок; локальный backend требует отдельно настроенных PostgreSQL/Redis и environment variables.

### Backend

Из корня пакета:

```bash
python -m venv .venv
```

Активация:

```bash
# Linux/macOS
source .venv/bin/activate

# Windows Git Bash
source .venv/Scripts/activate
```

Установка:

```bash
python -m pip install -e "./backend[dev]"
```

Для локального запуска задай как минимум `MAILSEC_DATABASE_URL`, `MAILSEC_REDIS_URL`, `MAILSEC_SECRET_KEY` и `MAILSEC_ALLOWED_HOSTS`, затем:

```bash
cd backend
alembic upgrade head
uvicorn app.main:app --reload
```

Не запускай миграции против рабочей БД без явного запроса.

### Frontend

```bash
cd frontend
npm ci
npm run dev -- --hostname 0.0.0.0 --port 7100
```

Next.js проксирует `/api` на `http://localhost:8000`; адрес можно изменить через `API_INTERNAL_URL`.

## 7. Обязательные проверки после изменений

Backend, при активированном виртуальном окружении:

```bash
cd backend
python -m ruff check app tests
python -m pytest
```

Frontend:

```bash
cd frontend
npm run lint
npm run build
```

Если меняются API или документация, дополнительно проверь:

- синтаксис и уникальность `operationId` в `docs/openapi.yaml`;
- разрешимость локальных `$ref`;
- соответствие `docs/api.md`, `docs/architecture.md`, `docs/database.md`, `docs/implementation-plan.md`, `README.md` и `CHANGELOG.md` фактическому коду;
- `git diff --check`, если пакет был инициализирован как git-репозиторий.

Интеграционный PostgreSQL test пропускается без `MAILSEC_TEST_DATABASE_URL`:

```bash
MAILSEC_TEST_DATABASE_URL='postgresql+asyncpg://mailsec:mailsec@localhost:5432/mailsec' pytest
```

Live smoke tests официальных API не входят в основной набор и запускаются только отдельно:

```bash
MAILSEC_LIVE_SOURCE_TESTS=1 pytest tests/test_intelligence_sources.py tests/test_intelligence_feeds.py -m live
```

Они выполняют ограниченные публичные запросы. Сетевой сбой нельзя засчитывать как успешную live-проверку. Не запускай live tests или реальный source sync без необходимости и согласия пользователя.

## 8. Правила изменений для агента

- Сохраняй существующую архитектуру и не затирай незавершённые изменения пользователя.
- Не делай commit, push, reset или rebase без явной просьбы.
- Не добавляй реальные секреты и данные пользователей в пакет или тесты.
- Для новых полей БД создавай отдельную Alembic migration и проверяй upgrade.
- Весь внешний контент считается недоверенным: raw payload не исполняется, external links ограничиваются HTTP/HTTPS.
- Mutating browser requests требуют CSRF; чувствительные операции требуют соответствующих permissions и audit.
- Публикации в Telegram должны повторно проверять whitelist, блокировку и kill switch непосредственно перед отправкой.
- Пустые chat filters означают отсутствие ограничений; не выдумывай категории или CVSS при отсутствии доказательств.
- Добавляй тесты для успешного и негативного сценариев. Не отмечай задачу выполненной при падающих или незапущенных проверках.
- После UI-изменений проверь реальный browser flow, loading/empty/error states и отсутствие горизонтального переполнения.
- Не изменяй `docs/TODO/lang.md`: задача явно отложена пользователем.

## 9. Структура пакета

```text
src/
├── backend/                 # FastAPI, connectors, services, models, tests
│   ├── app/
│   ├── migrations/
│   ├── tests/
│   ├── Dockerfile
│   └── pyproject.toml
├── frontend/                # Next.js, React, TypeScript, shadcn/ui
│   ├── app/
│   ├── src/
│   ├── Dockerfile
│   └── package.json
├── docs/                    # Архитектура, API, БД, план и исходные требования
├── infrastructure/          # Nginx, Prometheus, Grafana
├── scripts/                 # Backup/restore и служебные scripts
├── backups/                 # Пустой каталог для локальных backup artifacts
├── .env.example             # Шаблон без реальных секретов
├── .gitignore
├── docker-compose.yml
├── README.md
├── CHANGELOG.md
└── install.md               # Эта инструкция
```
