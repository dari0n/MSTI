# Changelog

Все значимые изменения MailSec Intelligence фиксируются в этом файле. Формат основан на Keep a Changelog; номера версий будут присваиваться при выпуске релизов.

## [Unreleased]

Дата фиксации текущего состояния: **2026-12-12**.

### Phase 1 — Core Infrastructure

- Реализованы FastAPI, SQLAlchemy 2, Alembic, PostgreSQL 16, Redis, Celery worker/publisher/beat и Docker Compose.
- Добавлены browser sessions, permission-based RBAC, CSRF для mutating requests и обязательная TOTP MFA.
- При первом входе доступны QR-enrollment и одноразовые recovery codes. Сброс второго фактора выполняется из настроек после повторного ввода пароля и обязательной причины; предусмотрен аварийный CLI `reset-mfa`.
- Реализованы Telegram chat whitelist, disabled-by-default создание, enable/disable, блокировка, soft delete и глобальный publishing kill switch.
- Событие `my_chat_member` автоматически добавляет новый чат выключенным после добавления бота; повтор не создаёт дубликат. `left`/`kicked` автоматически отключает разрешённый чат. Оба перехода аудируются, soft-deleted чат не восстанавливается автоматически.
- Добавлен durable publication outbox с delivery key, идемпотентными тестовыми сообщениями, retry states и историей попыток. Перед Telegram API повторно проверяются whitelist, блокировка и kill switch.
- Реализованы audit, настройки, health endpoints и Web UI на Next.js/React/TypeScript.

### Self-registration — 2026-12-12

- Добавлены публичные `GET /api/v1/auth/registration` и `POST /api/v1/auth/register`. Регистрация по умолчанию выключена и включается через `MAILSEC_REGISTRATION_ENABLED=true`.
- Новый пользователь получает роль `READ_ONLY` с `dashboard:read`, `vulnerability:read`, `source:read`, `moderation:read`, `telegram:read` и `publication:read`, без прав на запись, audit и settings.
- Регистрация создаёт partial session и требует QR/TOTP enrollment; при последующих входах TOTP обязателен. Email нормализуется, дубликат возвращает `409 USER_ALREADY_EXISTS`, пароль должен содержать не менее 12 символов.
- Добавлен audit `auth.user.register` без пароля и секретов. Web UI входа содержит форму регистрации с подтверждением пароля и существующий MFA enrollment flow.
- Миграция схемы не требуется: используются существующие `users`, `roles`, `permissions`, `user_roles`, `sessions` и `mfa_credentials`.

### User administration — 2026-12-12

- Добавлены `GET /api/v1/users` и `PATCH /api/v1/users/{user_id}/roles`, Web UI **Пользователи** с поиском, пагинацией и назначением ролей `READ_ONLY`/`ADMIN`.
- Добавлены permissions `user:read` и `user:write`; миграция `b3f7a21c9d54` назначает их существующей роли `ADMIN`.
- Смена роли требует причину, CSRF и `If-Match`, увеличивает resource version, отзывает все активные сессии пользователя и создаёт audit `auth.user.role_update` без паролей, TOTP и session tokens.
- Запрещены изменение собственной роли, повтор уже назначенной роли и понижение последнего активного администратора. Повторный вход после изменения применяет новый набор permissions.

### Phase 2 — Intelligence Sources

#### Slice 1 — базовые connectors и ingestion

- Подключены реальные CISA KEV, NVD CVE API 2.0 и OSV.
- Реализованы source registry, health, scheduling, encrypted config, content hash, source items, fetch history, snapshots и canonical CVE.
- Повторный контент не создаёт дубликаты; изменение контента создаёт новый snapshot.
- Добавлены Web UI источников и ленты уязвимостей.

#### Slice 2 — CVE.org и GitHub Security Advisories

- Добавлены CVE.org public single-record API и GitHub Global Security Advisories REST API.
- Реализованы нормализация CVE JSON 5 CNA/ADP, GHSA без CVE, affected packages и patch data.
- GitHub поддерживает cursor pagination и transactional checkpoints. Массовый CVE.org listing не выдаётся за публичную функцию: он требует отдельных Bulk Download credentials.

#### Slice 3 — RSS/Atom и Red Hat

- Добавлены generic RSS/Atom и reusable vendor CVE framework с реальным Red Hat Security Data API.
- RSS/Atom применяет HTTPS host allowlist, DNS/IP SSRF policy, запрет redirects, лимиты размера и conditional requests.
- Multi-CVE entries разделяются на отдельные наблюдения; записи без CVE сохраняются как `ADVISORY`.
- Red Hat сохраняет CVSS v3, CWE, affected releases/package states и CPE без подмены CPE 2.2 на 2.3.

#### Slice 4 — version ranges и product filters

- Добавлена таблица `affected_version_ranges` с детерминированной идентичностью и нормализацией диапазонов OSV, CVE JSON 5, NVD, GitHub и Red Hat.
- Comparator `version-ranges-v1` поддерживает SemVer, PEP 440, exact/opaque versions, исключения, fixed patches и осторожные `DIRECT_MATCH`/`POTENTIAL_MATCH`/`NOT_AFFECTED`/`UNKNOWN`.
- В Telegram-чатах появились `vendor_products` и каталог обнаруженных продуктов. Пустой список означает отсутствие продуктового ограничения.

#### Slice 5 — automatic vulnerability alerts

- `VULNERABILITY_ALERT` создаётся в durable outbox в транзакции ingestion с учётом официального CVSS/severity и per-chat product filters.
- Добавлена дедупликация по chat/vulnerability/revision/kind.
- Для `APPROVAL_REQUIRED` и записей без официального CVSS автоматическая отправка не выполняется.
- В publication API/UI добавлены `kind` и `subject`.

#### Slice 6 — moderation queue

- Добавлены persistent moderation queue, list/detail/approve/reject API и Web UI.
- Реализованы `moderation:read`/`moderation:approve`, CSRF, `If-Match`, append-only history и audit.
- Approve повторно проверяет актуальные фильтры, whitelist, блокировку и kill switch, после чего создаёт обычную durable outbox publication.
- Reject не создаёт publication; отсутствие CVSS никогда не отправляется автоматически.

#### Slice 7 — categories и Vendor-only

- Добавлена детерминированная многозначная классификация по CWE и явным терминам источника, без AI.
- Поддержаны 18 категорий: `RCE`, `CODE_INJECTION`, `COMMAND_INJECTION`, `SQL_INJECTION`, `XSS`, `CSRF`, `SSRF`, `PATH_TRAVERSAL`, `AUTHENTICATION_BYPASS`, `AUTHORIZATION_BYPASS`, `PRIVILEGE_ESCALATION`, `DESERIALIZATION`, `XXE`, `MEMORY_CORRUPTION`, `DENIAL_OF_SERVICE`, `INFORMATION_DISCLOSURE`, `OPEN_REDIRECT`, `CRYPTOGRAPHY`.
- Категории сохраняются в `vulnerabilities.categories`, возвращаются API, настраиваются для каждого чата и повторно проверяются при approve.
- Пустой category filter означает все категории; непустой требует хотя бы одного пересечения. Неопределённые записи не получают выдуманную категорию.
- `vendor_product_filter` поддерживает точную пару, Product любого производителя и Vendor-only для всех продуктов производителя. Правило с двумя пустыми значениями отклоняется с 422.
- В UI добавлены переключатели категорий и явные подписи правил вида `Vendor / все продукты`.

#### Slice 8 — source history/items API и UI

- Добавлен `GET /api/v1/sources/{source_id}/history` с `status=RUNNING|SUCCEEDED|FAILED`, `limit` 1–200 и `offset`.
- Добавлен `GET /api/v1/sources/{source_id}/items` с поиском `q` по external ID, canonical URL и тексту, а также `limit`/`offset`.
- Добавлен `GET /api/v1/sources/{source_id}/items/{item_id}` с полным текстом и raw JSON.
- Оба списка возвращают `{items,total,limit,offset}` и используют детерминированную сортировку с UUID tie-breaker.
- Неизвестный источник и item из другого источника возвращают 404; endpoints требуют `source:read`.
- List items возвращает `content_preview` до 500 символов без raw payload. Detail добавляет `content_text` и `raw_payload`; внешний JSON отображается только как недоверенный текст.
- В карточке источника добавлен диалог с записями, поиском, пагинацией, историей запусков, фильтром статуса, HTTP code, счётчиками, длительностью и ошибками.
- External links в UI разрешены только для HTTP/HTTPS URL.

### Миграции

- `b9427ec6a8cf` — Phase 1 core infrastructure.
- `4f99a52d7c10` — Phase 2 intelligence sources.
- `9a7c4e2f61b0` — различение affected products по CPE.
- `c5e8a41f92b7` — version ranges и product filters.
- `d7f3a91c54e2` — intelligence moderation и permissions.
- `e8a2c4f61b37` — deterministic vulnerability categories.
- `b3f7a21c9d54` — user administration permissions; текущий head.
- Для source history/items API новая миграция не потребовалась: `source_items` и `source_fetch_history` уже существовали.

### Проверка текущего состояния

- Backend Ruff: успешно после добавления user administration.
- Backend pytest: **113 passed, 5 skipped**. Skip относится к opt-in live/окружению, а не к скрытию failed tests.
- Frontend ESLint, TypeScript и Next.js production build: успешно.
- `docs/openapi.yaml`: **112 уникальных operationId**, дублей нет, локальные refs разрешаются.
- DEV Docker backend/frontend пересобраны после user administration; backend healthy, PostgreSQL migration `b3f7a21c9d54 (head)` применена, обе permissions назначены ADMIN.
- Browser E2E user administration выполнен: список и поиск работают, self-change disabled, повышение `READ_ONLY → ADMIN` через reason dialog успешно, повторный вход показывает ADMIN и 16 permissions. Понижение вторым администратором возвращает `READ_ONLY`, старая сессия получает 401, навигация ограничена пятью read-only разделами. Оба изменения записаны в audit, горизонтального переполнения нет, временные пользователи удалены.
- Browser E2E self-registration выполнен: несовпадающие пароли отклонены, регистрация и QR/TOTP enrollment успешны, recovery codes показаны, повторный вход требует TOTP. Роль `READ_ONLY` подтверждена; Dashboard, Vulnerabilities, Sources, Moderation и Telegram Chats открываются, Settings/Audit отсутствуют. API и frontend resources после успешной регистрации отвечают 200, горизонтального переполнения нет. Временный пользователь удалён.
- Production `https://msti.sectool.ru` обновлён до `c77f164`: все контейнеры запущены, backend/frontend healthy, readiness успешен, регистрация включена. Применён Alembic `b3f7a21c9d54 (head)`, ADMIN получил `user:read`/`user:write`; неаутентифицированный `GET /users` возвращает 401, страница `/users` отвечает 200. Telegram webhook активен без pending updates и ошибок, оба существующих разрешённых чата сохранены.
- Docker backend/frontend пересобраны; backend healthy, `GET /api/v1/health/ready` возвращает `{"status":"ready","database":"ok"}`.
- Browser check source history/items выполнен на реальных данных: поиск, detail/raw JSON, история и пустой FAILED filter работают; семь GET requests завершились со статусом 200.
- Горизонтального переполнения и runtime errors при проверке не обнаружено. Диалог закрыт; настройки реальных чатов и источников не изменялись, ручной source sync не запускался.
- `git diff --check`: ошибок нет; присутствуют только стандартные предупреждения LF/CRLF.

### Известные ограничения

- Phase 2 ещё не завершена: vendor/threat/protocol intelligence, smart correlation, AI editor и полный тестовый контур остаются в работе.
- Ручной `POST /sources/{source_id}/sync` пока синхронный и возвращает HTTP 200 `SyncResult`; durable async Operation API для него не реализован.
- Отдельные source test/enable/disable endpoints отсутствуют; enable/disable выполняется через `PATCH`.
- Asset/exploit matching и `publication_frequency_seconds` в текущем срезе не применяются. Полный Asset Matching с инвентарём относится к Phase 4.
- `docs/TODO/lang.md` остаётся отложенной задачей и не изменялся.
