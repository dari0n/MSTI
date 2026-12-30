# MailSec Intelligence v2.0 — REST API v1

## 1. Общие положения

- Base URL: `/api/v1`.
- Машинно-читаемый контракт: `openapi.yaml` в этом каталоге.
- Формат по умолчанию: `application/json; charset=utf-8`.
- Идентификаторы — UUID; внешний Telegram Chat ID — signed 64-bit integer.
- Timestamps — RFC 3339 с timezone; в БД и API canonical form — UTC.
- Даты без времени — `YYYY-MM-DD`.
- Все endpoints, кроме явно публичных health/auth operations, требуют аутентификации и permission.
- Секреты являются write-only. API никогда не возвращает Bot Token, API keys, password hashes, session tokens или connector credentials.

### Текущий статус контракта

Документ остаётся каталогом целевого REST API. Реализованы Phase 1 endpoints и следующий Phase 2 slice: `GET/POST /sources`, `GET/PATCH/DELETE /sources/{source_id}`, `POST /sources/{source_id}/sync`, `GET /sources/{source_id}/history`, `GET /sources/{source_id}/items`, `GET /sources/{source_id}/items/{item_id}`, `GET /vulnerabilities` и `GET /vulnerabilities/{vulnerability_id}`. Прочие catalogue entries не следует считать доступными без проверки generated FastAPI OpenAPI.

Для vulnerabilities сейчас поддерживаются только `q`, `limit` и `offset`; ответ содержит `items`, `total`, `limit`, `offset`. Для sources реализованы типы `CISA_KEV`, `NVD_CVE`, `OSV`, `CVE_ORG`, `GITHUB_ADVISORIES`, `RSS_ATOM`, `RED_HAT_CVE`. Source create по умолчанию включён; source delete физически удаляет пустой источник, а источник с items только отключает. Ручной sync возвращает HTTP 200 и `SyncResult`, а не 202 Operation. Source history/items доступны с `source:read`; отдельные source test/enable/disable endpoints ещё не реализованы: enable/disable выполняется через `PATCH`.

`RSS_ATOM` принимает `feed_url`, `allowed_hosts` и `max_entries` (1–200). Разрешены только HTTPS на порту 443 без credentials, exact host allowlist и публичные IP/DNS resolutions; redirects не выполняются. ETag/Last-Modified сохраняются в checkpoint, ответ 304 не создаёт записи. `RED_HAT_CVE` по умолчанию получает свежие CVE через Red Hat Security Data API. Некорректная connector-specific конфигурация возвращает 422 `INVALID_SOURCE_CONFIG`; partial config update объединяется с сохранёнными значениями до валидации.

## 2. Аутентификация и безопасность

### 2.1. Browser session

1. `GET /auth/registration` публично сообщает, разрешена ли регистрация. Если `MAILSEC_REGISTRATION_ENABLED=true`, `POST /auth/register` создаёт пользователя с ролью `READ_ONLY` и pre-MFA session. Пароль должен содержать не менее 12 символов; сразу требуется QR/TOTP enrollment. Дубликат email возвращает `409 USER_ALREADY_EXISTS`, выключенная регистрация — `403 REGISTRATION_DISABLED`.
2. `POST /auth/login` принимает email/password и создаёт pre-MFA session. Ответ содержит `mfa_required`, `mfa_setup_required`, `csrf_token` и, если MFA уже завершена, `user`.
3. Если включён TOTP, `POST /auth/mfa/verify` завершает вход по шестизначному коду или одноразовому recovery code и выполняет session rotation.
4. Если требуется первая привязка, `POST /auth/mfa/enroll` возвращает `secret` и `otpauth_url` для QR. `POST /auth/mfa/confirm` проверяет TOTP, завершает session и один раз возвращает recovery codes вместе с user/CSRF.
5. `POST /auth/mfa/reset` доступен аутентифицированному пользователю после повторного ввода пароля и обязательной причины. Он отзывает остальные сессии и сразу возвращает новые enrollment secret/URI; до подтверждения нового TOTP текущая сессия становится partial.
6. Сессия передаётся в `Secure`, `HttpOnly`, `SameSite=Strict` cookie. В локальном HTTP dev `Secure` отключается конфигурацией.
7. Mutating requests из браузера требуют `X-CSRF-Token`, кроме публичных login/register; ошибки MFA verify/confirm/reset не должны очищать CSRF на клиенте, чтобы допускать повторную попытку.
8. `POST /auth/logout` отзывает текущую session.
9. Неактивные/отключённые пользователи немедленно теряют доступ при следующей проверке session.

### 2.2. Авторизация

Permissions имеют формат `resource:action`. Проверка выполняется на endpoint и повторно в сервисном слое для чувствительных операций.

Минимальный набор:

| Permission | Операции |
|---|---|
| `dashboard:read` | Dashboard summary |
| `vulnerability:read` | CVE, advisories, timelines |
| `vulnerability:write` | Ручная коррекция canonical данных и повторный анализ |
| `news:write` | Редактирование news drafts |
| `asset:read`, `asset:write`, `asset:import` | Assets и matching |
| `exploit:read`, `exploit:write` | Evidence и статусы |
| `correlation:read`, `correlation:write` | Link/unlink/merge/split |
| `weekly:read`, `weekly:write`, `weekly:publish` | Reports |
| `telegram:read`, `telegram:write` | Chats и settings |
| `publication:read`, `publication:republish` | История и повторная отправка |
| `agent:read`, `agent:write`, `agent:run` | AI agents |
| `source:read`, `source:write`, `source:sync` | Sources |
| `moderation:read`, `moderation:approve` | Moderation |
| `audit:read` | Audit logs |
| `settings:read`, `settings:write`, `settings:secrets` | Settings |
| `user:read` | Список пользователей, их роли и MFA status |
| `user:write` | Назначение ролей `ADMIN`/`READ_ONLY` |

### 2.3. Telegram webhook

`POST /telegram/webhook` находится вне `/api/v1`, принимает только Telegram updates и проверяет `X-Telegram-Bot-Api-Secret-Token`. Browser session/CSRF не применяются. Webhook не предоставляет произвольный вызов REST API. Событие `my_chat_member` со статусом `member`/`administrator` один раз создаёт чат с настройками по умолчанию в выключенном состоянии; повтор не дублирует запись, soft-deleted чат не восстанавливается. Статусы `left`/`kicked` отключают разрешённый чат и создают audit.

## 3. Версионирование и optimistic locking

- Мajor API version находится в URL.
- Изменяемые ресурсы возвращают `version` и HTTP `ETag`, например `W/"asset-uuid-4"`.
- `PATCH`/`PUT` требуют `If-Match` или поле `version` в request body.
- При конфликте возвращается `409 Conflict` с кодом `VERSION_CONFLICT`.
- Миграции API additive внутри v1; удаление/изменение смысла поля требует новой major version.

## 4. Pagination, filtering, sorting

### 4.1. Pagination

Целевой API использует cursor pagination там, где это необходимо. Реализованная лента `GET /vulnerabilities` использует offset pagination:

- `limit` — default 50, от 1 до 200;
- `offset` — default 0, неотрицательный;
- `q` — optional поиск по CVE ID, title и canonical summary, максимум 200 символов.

Response:

```json
{
  "items": [],
  "total": 125,
  "limit": 50,
  "offset": 0
}
```

Сортировка текущей ленты фиксирована по `last_seen_at DESC`. Cursor, произвольный `sort`, `include_total` и остальные фильтры из целевого каталога пока не поддерживаются этим endpoint.

### 4.2. Фильтры

Для реализованной ленты доступен только `q`: безопасный `ILIKE`-поиск по allowlisted полям через bound parameters, без SQL-синтаксиса. Остальные перечисленные ниже правила относятся к целевому API и ещё не означают поддержку соответствующих фильтров:

- Enum values передаются в canonical uppercase form.
- Множественные значения — repeated query parameters: `severity=HIGH&severity=CRITICAL`.
- Даты: `published_from`, `published_to` в RFC 3339.
- Строгий allowlist query parameters и отклонение неизвестных параметров должны быть добавлены вместе с полным filter contract; текущий FastAPI slice не заявляет это поведение.

## 5. Ошибки

Content-Type: `application/problem+json`.

```json
{
  "type": "https://mailsec.example/problems/validation-error",
  "title": "Validation failed",
  "status": 422,
  "detail": "One or more fields are invalid",
  "instance": "/api/v1/assets/018f...",
  "code": "VALIDATION_ERROR",
  "request_id": "01J...",
  "errors": [
    {"field": "version", "code": "REQUIRED", "message": "Version is required"}
  ]
}
```

| HTTP | Когда |
|---|---|
| 400 | Некорректный query, cursor или format |
| 401 | Нет/истекла session, требуется MFA |
| 403 | Нет permission, CSRF failure |
| 404 | Ресурс отсутствует или скрыт политикой доступа |
| 409 | Version conflict, invalid state transition, duplicate action |
| 410 | Ресурс удалён, если требуется явный deleted response |
| 413 | Слишком большой import/payload |
| 415 | Неподдерживаемый media type |
| 422 | Semantical validation error |
| 429 | Rate limit; присутствует `Retry-After` |
| 500 | Непредвиденная ошибка с request ID, без stack trace |
| 502 | Сбой upstream test/integration |
| 503 | Обязательная зависимость недоступна |

## 6. Асинхронные операции

Целевой контракт для длительных AI runs, recalculation, report generation и bulk import возвращает `202 Accepted`:

```json
{
  "operation_id": "5a6f18c4-9dbb-4f7b-b0e3-1e22d4bbaf90",
  "status": "QUEUED",
  "status_url": "/api/v1/operations/5a6f18c4-9dbb-4f7b-b0e3-1e22d4bbaf90"
}
```

Durable Operation API для этих сценариев ещё не реализован. Текущий ручной `POST /sources/{source_id}/sync` является исключением: запрос ожидает завершения fetch и возвращает HTTP 200 с `source_id`, `status`, `items_received`, `items_created`, `items_updated` и redacted `error`. Автоматический scheduler выполняется через Celery. Повторный ручной sync идемпотентен по сохранённым source items/snapshots благодаря content hash, но отдельный `Idempotency-Key` для него пока не используется.

Правила ниже относятся к проектируемому durable Operation API:

- Клиент передаёт `Idempotency-Key` для action endpoints.
- Повтор с тем же key и тем же payload возвращает тот же operation.
- Повтор с тем же key и другим payload — `409 IDEMPOTENCY_KEY_REUSED`.
- `GET /operations/{operation_id}` возвращает status, progress, result ref и redacted error.

## 7. Endpoint catalogue

### 7.1. Auth и текущий пользователь

| Method | Path | Назначение |
|---|---|---|
| GET | `/auth/registration` | Публично проверить доступность самостоятельной регистрации |
| POST | `/auth/register` | Создать `READ_ONLY` пользователя и начать обязательную MFA-привязку |
| POST | `/auth/login` | Начать login |
| POST | `/auth/mfa/verify` | Завершить MFA |
| POST | `/auth/logout` | Отозвать session |
| GET | `/auth/me` | Профиль, roles, permissions, MFA status |
| POST | `/auth/mfa/enroll` | Начать TOTP enrollment и получить secret/otpauth_url для QR |
| POST | `/auth/mfa/confirm` | Подтвердить TOTP, завершить вход и получить recovery codes |
| POST | `/auth/mfa/reset` | Сбросить MFA с паролем и причиной, отозвать остальные сессии и начать повторную привязку |
| POST | `/auth/mfa/disable` | Отключить MFA с повторной аутентификацией; запрещено последнему admin без policy exception |

Управление учётными записями:

| Method | Path | Permission | Назначение |
|---|---|---|---|
| GET | `/users?q=&limit=&offset=` | `user:read` | Список пользователей, ролей, permissions, MFA status и resource version |
| PATCH | `/users/{user_id}/roles` | `user:write` | Назначить ровно одну роль `ADMIN` или `READ_ONLY` |

`PATCH /users/{user_id}/roles` принимает `{role, reason}` и требует `If-Match: "<resource_version>"`; успешный ответ содержит новый `ETag`. Собственная роль не изменяется (`SELF_ROLE_CHANGE_NOT_ALLOWED`), последний активный администратор не понижается (`LAST_ADMIN_REQUIRED`), повтор текущей роли отклоняется (`ROLE_UNCHANGED`). При успехе все активные сессии цели отзываются, а `auth.user.role_update` сохраняет actor, причину и redacted role/version diff без учётных данных и токенов.

### 7.2. Dashboard

| Method | Path | Назначение |
|---|---|---|
| GET | `/dashboard/summary` | Количество чатов, outbox/delivery states и ожидающих решений moderation items |

Текущий ответ содержит `total_chats`, `enabled_chats`, `publications_sent`, `publications_failed`, `publications_pending`, `moderation_pending`, `phase` и `intelligence_status`. Временные окна и аналитические totals относятся к следующим срезам.

### 7.3. Vulnerabilities, advisories, news

| Method | Path | Назначение |
|---|---|---|
| GET | `/vulnerabilities` | Список и фильтры |
| GET | `/vulnerabilities/{id}` | Детали, current CVE record, priority, products |
| GET | `/vulnerabilities/{id}/sources` | Подтверждающие source items |
| GET | `/vulnerabilities/{id}/timeline` | Timeline связанного Intelligence Event |
| POST | `/vulnerabilities/{id}/reanalyze` | Async reanalysis текущей input revision |
| GET | `/advisories` | Security advisories |
| GET | `/advisories/{id}` | Advisory details |
| GET | `/news` | News revisions и статусы |
| GET | `/news/{id}` | Draft/published content |
| PATCH | `/news/{id}` | Создание новой editorial revision |
| POST | `/news/{id}/approve` | Approve через moderation policy |
| POST | `/news/{id}/reject` | Reject с reason |
| POST | `/news/{id}/publish` | Создать publication outbox для выбранных чатов |

Реализованная лента поддерживает только `q`, `limit` и `offset`. `GET /vulnerabilities/{id}` возвращает canonical summary, текущие CVE/CVSS/CWE, источники, affected products и `snapshots_count`; отдельный priority пока не рассчитывается. Остальные routes в таблице выше — целевые. Проектируемые фильтры `vendor`, `product`, `severity`, `cvss_min/max`, `category`, `exploitation_status`, `kev`, `asset_relevance`, `published_from/to`, `event_status` текущим endpoint не поддерживаются.

### 7.4. Assets и Asset Matching

| Method | Path | Назначение |
|---|---|---|
| GET | `/assets` | List/search/filter |
| POST | `/assets` | Создать asset |
| GET | `/assets/{id}` | Детали и current version |
| PATCH | `/assets/{id}` | Обновить с optimistic locking |
| DELETE | `/assets/{id}` | Soft delete/deactivate |
| GET | `/assets/{id}/history` | История изменений |
| GET | `/assets/{id}/matches` | Уязвимости, относящиеся к asset |
| POST | `/assets/import` | Async CSV import |
| GET | `/assets/import/{operation_id}` | Результат import и row errors |
| GET | `/assets/export` | CSV export текущего фильтра |
| POST | `/assets/{id}/recalculate-matches` | Async пересчёт |
| GET | `/asset-matches` | Глобальный список matches |
| GET | `/asset-matches/{id}` | Reasons и supporting evidence |
| POST | `/asset-matches/{id}/review` | Подтвердить/скорректировать результат |

CSV export экранирует formula injection (`=`, `+`, `-`, `@` и их whitespace-варианты). Import имеет dry-run режим и построчный error report.

### 7.5. Exploit Intelligence

| Method | Path | Назначение |
|---|---|---|
| GET | `/exploits` | Список уязвимостей по exploitation filters |
| GET | `/exploits/{vulnerability_id}` | Current status, priority, evidence |
| GET | `/exploits/{vulnerability_id}/evidence` | Evidence history |
| POST | `/exploits/{vulnerability_id}/evidence` | Ручное добавление подтверждения с source URL/excerpt |
| POST | `/exploits/{vulnerability_id}/review` | Verify/dispute evidence или status |
| GET | `/kev` | KEV records |
| POST | `/kev/sync` | Async CISA KEV sync |

### 7.6. Smart Correlation

| Method | Path | Назначение |
|---|---|---|
| GET | `/correlations` | Intelligence Events |
| POST | `/correlations` | Создать event для non-CVE discovery при ручном сценарии |
| GET | `/correlations/{id}` | Event, links, current analysis, status |
| GET | `/correlations/{id}/history` | Correlation/status history |
| POST | `/correlations/{id}/links` | Link source/advisory/vulnerability с reason |
| DELETE | `/correlations/{id}/links/{link_id}` | Unlink с reason в body |
| POST | `/correlations/{id}/merge` | Merge events |
| POST | `/correlations/{id}/split` | Split selected links в новый event |
| GET | `/correlations/review-queue` | Candidates средней уверенности |
| POST | `/correlations/review-queue/{candidate_id}/resolve` | Accept/reject candidate |
| GET | `/timelines/{event_id}` | Полная timeline Intelligence Event |

### 7.7. Weekly Intelligence

| Method | Path | Назначение |
|---|---|---|
| GET | `/weekly-reports` | Archive |
| POST | `/weekly-reports` | Создать schedule/config или ручной report request |
| GET | `/weekly-reports/{id}` | Report details и structured totals |
| PATCH | `/weekly-reports/{id}` | Ручная корректировка новой revision |
| POST | `/weekly-reports/{id}/generate` | Async regeneration |
| POST | `/weekly-reports/{id}/approve` | Approve |
| POST | `/weekly-reports/{id}/publish` | Outbox для настроенных/выбранных чатов |
| GET | `/weekly-reports/{id}/export` | `format=pdf|markdown`, конкретная revision |
| GET | `/weekly-reports/{id}/compare` | `other_id` для сравнения недель |
| GET | `/weekly-reports/schedules` | Список schedules |
| PATCH | `/weekly-reports/schedules/{id}` | Изменить день, время, timezone, filters |

### 7.8. Telegram chats и publications

| Method | Path | Назначение |
|---|---|---|
| GET | `/telegram/chats` | Whitelist list |
| POST | `/telegram/chats` | Добавить чат в disabled состоянии |
| GET | `/telegram/chats/{id}` | Details, settings, health |
| PATCH | `/telegram/chats/{id}` | Изменить title/description/settings |
| DELETE | `/telegram/chats/{id}` | Удалить из whitelist и прекратить доступ |
| POST | `/telegram/chats/{id}/enable` | Включить после проверки |
| POST | `/telegram/chats/{id}/disable` | Немедленно отключить |
| POST | `/telegram/chats/{id}/block` | Временная блокировка |
| POST | `/telegram/chats/{id}/test` | Отправить явное test message после whitelist check |
| GET | `/telegram/chats/{id}/publications` | История по чату |
| GET | `/telegram/publications` | Глобальный outbox/history |
| GET | `/telegram/publications/{id}` | Delivery и attempts |
| POST | `/telegram/publications/{id}/retry` | Retry failed/unknown по policy |
| POST | `/telegram/publications/{id}/republish` | Явный ручной republish исходного материала |

`POST /telegram/chats` всегда создаёт `enabled = false`, независимо от request body. Enable — отдельное действие с permission и audit.

### 7.9. AI Agents

| Method | Path | Назначение |
|---|---|---|
| GET | `/agents` | Список, status, last run, token usage |
| GET | `/agents/{id}` | Details и config |
| PATCH | `/agents/{id}` | Enabled, schedule, model, limits |
| POST | `/agents/{id}/run` | Async manual run с idempotency key |
| POST | `/agents/{id}/enable` | Enable |
| POST | `/agents/{id}/disable` | Disable |
| GET | `/agents/{id}/runs` | Run history |
| GET | `/agents/{id}/prompts` | Prompt versions |
| POST | `/agents/{id}/prompts` | Создать новую immutable prompt version |
| POST | `/agents/{id}/prompts/{prompt_id}/activate` | Activate version с audit |

### 7.10. Sources

| Method | Path | Назначение |
|---|---|---|
| GET | `/sources` | Список, redacted config и health |
| POST | `/sources` | Создать enabled-by-default источник на фиксированном официальном endpoint |
| GET | `/sources/{source_id}` | Config metadata без secrets; ETag с numeric resource version |
| PATCH | `/sources/{source_id}` | Частично изменить name/enabled/interval/config; в текущем срезе If-Match не требуется |
| DELETE | `/sources/{source_id}` | Удалить пустой источник или отключить источник с items; reason обязателен |
| POST | `/sources/{source_id}/sync` | Синхронно выполнить fetch и вернуть HTTP 200 `SyncResult` |
| GET | `/sources/{source_id}/history` | Fetch history; `status=RUNNING|SUCCEEDED|FAILED`, `limit` 1–200 и `offset` |
| GET | `/sources/{source_id}/items` | Собранные записи; `q` ищет по external ID, canonical URL и тексту; `limit`/`offset` |
| GET | `/sources/{source_id}/items/{item_id}` | Полный текст и raw JSON только для item этого источника |

Поддерживаемые типы: `CISA_KEV`, `NVD_CVE`, `OSV`, `CVE_ORG`, `GITHUB_ADVISORIES`, `RSS_ATOM`, `RED_HAT_CVE`; unique constraint допускает один источник каждого типа. Enable/disable выполняется через `PATCH {"enabled": true|false}`. Отдельные enable/disable/test endpoints пока не реализованы. History/items используют `source:read`, возвращают `{items,total,limit,offset}` и сортируются по `started_at`/`fetched_at` descending с UUID tie-breaker. Неизвестный источник и item из другого источника возвращают 404. List items содержит `content_preview` до 500 символов без raw payload; detail добавляет полный `content_text` и недоверенный `raw_payload`. Неподдерживаемые config keys отклоняются с `422 INVALID_SOURCE_CONFIG`; секреты шифруются и исключаются из ответов.

Конфигурация connectors:

- `NVD_CVE`: `api_key`, `results_per_page` (1–100).
- `OSV`, `CVE_ORG` и `RED_HAT_CVE` поддерживают автоматический мониторинг (по умолчанию) и список из 1–50 CVE. Для переключения на автоматический сбор отправьте `PATCH /sources/{id}` с `{"config":{"cve_ids":[]}}`. Если поле пропущено при редактировании, сохранённый фильтр остаётся в силе.
- `GITHUB_ADVISORIES`: optional `token`, `results_per_page` (1–100), `max_pages` (1–10), `lookback_days` (1–90), `advisory_type` (`reviewed`, `unreviewed`, `malware`) и optional `cve_id`. При targeted CVE lookup date filter не применяется.

`CVE_ORG` использует публичный `https://cveawg.mitre.org/api/cve/{id}` без авторизации и обрабатывает CVE JSON 5 CNA/ADP. Массовый `GET /api/cve` не вызывается, поскольку требует роль Bulk Download. `GITHUB_ADVISORIES` использует `https://api.github.com/advisories`, `Accept: application/vnd.github+json`, API version `2026-03-10` и optional Bearer token. Rate limits определяются upstream и наличием token; клиент повторяет сетевые ошибки/429/5xx, соблюдая числовой `Retry-After`.

Для обычного GitHub sync используется `modified>=YYYY-MM-DD`, сортировка `updated ASC` и cursor из официального `Link: rel="next"`. Внешний pagination URL отклоняется. После неполного набора сохраняются прежняя date window и `next_cursor`; после завершения — дата последнего update с календарным перекрытием для защиты от пропусков. Повторные записи дедуплицируются content hash, а checkpoint откатывается при ошибке ingestion.

### 7.11. Moderation, audit, settings, operations

| Method | Path | Назначение |
|---|---|---|
| GET | `/moderation` | Page moderation queue; `status=PENDING` по умолчанию, `q`, `limit` 1–200 и `offset` |
| GET | `/moderation/{id}` | Материал, точный текст, совпавшие продукты и append-only history; ответ содержит `ETag` |
| POST | `/moderation/{id}/approve` | Одобрить и создать durable outbox publication |
| POST | `/moderation/{id}/reject` | Отклонить без создания publication |
| GET | `/audit` | Audit search |
| GET | `/audit/{id}` | Redacted before/after diff |
| GET | `/settings` | Public/internal settings metadata |
| PATCH | `/settings` | Обновить настройки |
| PUT | `/settings/secrets/{key}` | Write-only secret update |
| DELETE | `/settings/secrets/{key}` | Удалить secret |
| GET | `/operations/{id}` | Async operation status |

Для чтения moderation требуется `moderation:read`, для решений — `moderation:approve`. Оба POST требуют CSRF, тело `{"reason":"..."}` длиной 3–1000 и заголовок `If-Match` с текущей версией. Approve блокирует запись, повторно проверяет kill switch, whitelist, блокировку и текущие category/severity/product filters. Для `MISSING_CVSS` reviewer может вручную одобрить запись без severity, остальные ограничения не обходятся. Решение, actor и reason попадают в `moderation_history` и `audit_logs`; reject не создаёт `telegram_publications`.

Повторное решение возвращает `409 MODERATION_ALREADY_DECIDED`, устаревшая версия — `409 VERSION_CONFLICT`, несовместимые текущие фильтры — `409 MODERATION_FILTERS_CHANGED`. После approve API ставит delivery task, но при ошибке enqueue durable outbox не теряется и остаётся доступен dispatcher.

Глобальный kill switch изменяется через `PATCH /settings` ключом `telegram.publishing_enabled`; требуется отдельный permission и reason.

## 8. Основные схемы

### 8.1. Asset

```json
{
  "id": "uuid",
  "vendor": "Microsoft",
  "product": "Exchange Server",
  "version": "2019 CU14",
  "edition": "Standard",
  "environment": "PRODUCTION",
  "criticality": "CRITICAL",
  "business_unit": "IT",
  "description": "Corporate mail",
  "status": "ACTIVE",
  "eol_status": "SUPPORTED",
  "resource_version": 3,
  "created_at": "2026-12-10T09:00:00Z",
  "updated_at": "2026-12-10T09:00:00Z"
}
```

В API поле версии продукта — `version`; optimistic locking — `resource_version`, чтобы исключить неоднозначность.

### 8.2. Vulnerability summary

```json
{
  "id": "uuid",
  "cve_id": "CVE-2026-12345",
  "title": "CVE-2026-12345: Example vulnerability",
  "canonical_summary": "Demonstration description supplied by a source.",
  "cvss_score": 9.8,
  "cvss_version": "3.1",
  "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
  "cve_status": "Analyzed",
  "cwe_ids": ["CWE-79"],
  "published_at": "2026-12-10T08:00:00Z",
  "last_modified_at": "2026-12-10T08:30:00Z",
  "first_seen_at": "2026-12-10T08:35:00Z",
  "last_seen_at": "2026-12-10T09:00:00Z",
  "sources": ["NVD_CVE"]
}
```

Пример демонстрационный, не утверждает существование CVE. Отсутствующие source-значения возвращаются как `null`; внутренний priority, exploit status и asset relevance не выдумываются ingestion-срезом. Detail endpoint дополнительно возвращает `affected_products` и `snapshots_count`.

Каждый affected product содержит `version_ranges`: явные `introduced`, `fixed`, `last_affected`, inclusive/exclusive bounds, `excluded_versions`, `exact_versions`, `all_versions`, `status` (`AFFECTED`/`UNAFFECTED`) и `version_scheme`. Отсутствие диапазона означает недостаток данных, а не неуязвимость. `GET /affected-products` возвращает уникальные пары `{vendor, product}` для настройки чатов.

### 8.3. Telegram Chat Settings

```json
{
  "language": "ru",
  "severity": ["CRITICAL", "HIGH"],
  "categories": ["RCE", "AUTHENTICATION_BYPASS"],
  "vendor_products": [
    {"vendor": "Postfix", "product": "Postfix"},
    {"vendor": "Microsoft", "product": "Exchange Server"}
  ],
  "asset_relevance": ["DIRECT_MATCH", "POTENTIAL_MATCH"],
  "exploit_intelligence": {
    "confirmed": true,
    "kev": true,
    "public_poc": false
  },
  "smart_correlation": {
    "enabled": true,
    "notify_on_status_change": true
  },
  "weekly_digest": {
    "enabled": true,
    "day": "MONDAY",
    "time": "09:00",
    "timezone": "Europe/Amsterdam"
  },
  "publication_mode": "APPROVAL_REQUIRED",
  "publication_frequency_seconds": 60
}
```

Пустой `categories` означает все категории; непустой список требует хотя бы одного пересечения с категориями уязвимости. Допустимые значения: `RCE`, `CODE_INJECTION`, `COMMAND_INJECTION`, `SQL_INJECTION`, `XSS`, `CSRF`, `SSRF`, `PATH_TRAVERSAL`, `AUTHENTICATION_BYPASS`, `AUTHORIZATION_BYPASS`, `PRIVILEGE_ESCALATION`, `DESERIALIZATION`, `XXE`, `MEMORY_CORRUPTION`, `DENIAL_OF_SERVICE`, `INFORMATION_DISCLOSURE`, `OPEN_REDIRECT`, `CRYPTOGRAPHY`. Классификация детерминированная и многозначная: использует явные CWE и устойчивые термины заголовка/описания, не вызывает AI и не назначает категорию при отсутствии признаков.

Пустой `vendor_products` означает все продукты. Внутри правила пустой `vendor` означает указанный product любого vendor, пустой `product` — все продукты указанного vendor; оба поля не могут быть пустыми. Сравнение выполняется точно, без учёта регистра. Явные тестовые сообщения чата этими фильтрами не ограничиваются.

При новом или изменённом ingestion `AUTOMATIC` с валидным официальным CVSS создаёт `VULNERABILITY_ALERT` в durable outbox для enabled, не удалённых и не заблокированных чатов. Учитываются `severity`, `categories` и `vendor_products`; явно unaffected продукт не активирует продуктовый фильтр. `APPROVAL_REQUIRED` создаёт moderation item с причиной `APPROVAL_REQUIRED`; отсутствие CVSS — moderation item `MISSING_CVSS` без автоматической отправки. Некорректный score обрабатывается как `INVALID_CVSS`. Ключ дедупликации включает chat, vulnerability и revision, поэтому повтор неизменённого источника не создаёт дубликат outbox или moderation. Approve повторно проверяет актуальные category/vendor/product filters. Publisher повторно проверяет whitelist и kill switch перед Telegram API. В ответах publications `kind` различает `TEST_MESSAGE` и `VULNERABILITY_ALERT`, а nullable `subject` содержит CVE/advisory identifier.

Это не полный intelligence pipeline: `asset_relevance`, `exploit_intelligence` и `publication_frequency_seconds` в этом срезе не применяются.

### 8.4. Source

```json
{
  "id": "uuid",
  "name": "CISA KEV",
  "type": "CISA_KEV",
  "base_url": "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
  "enabled": true,
  "poll_interval_seconds": 3600,
  "config": {},
  "health": {
    "status": "HEALTHY",
    "consecutive_failures": 0,
    "last_started_at": "2026-12-10T08:59:00Z",
    "last_success_at": "2026-12-10T09:00:00Z",
    "last_error": null,
    "next_run_at": "2026-12-10T10:00:00Z",
    "item_count": 1824
  },
  "resource_version": 1,
  "created_at": "2026-12-10T08:00:00Z",
  "updated_at": "2026-12-10T08:00:00Z"
}
```

Пример показывает фактический endpoint и shape ответа; timestamps и item count иллюстративны. Для NVD response config может содержать `results_per_page`, но никогда не содержит `api_key`. Для OSV возвращается список `cve_ids`.

### 8.5. Match review

```json
{
  "decision": "CONFIRM",
  "relevance_status": "DIRECT_MATCH",
  "reason": "Installed build matches the vendor affected range",
  "resource_version": 2
}
```

Ручной результат сохраняется отдельно от algorithmic result и содержит actor.

## 9. Форматы команд действий

Для approve/reject/link/unlink/retry/republish reason обязателен там, где действие меняет безопасность, связи или создаёт исключение из автоматики:

```json
{
  "reason": "Vendor advisory confirms the affected versions",
  "resource_version": 4
}
```

Approve без исправлений может не требовать длинного reason по policy, но audit actor/request ID обязателен. Reject, republish, merge, split, unlink и secret changes всегда требуют reason.

## 10. Health endpoints

- `GET /health/live` — без authentication, не раскрывает версии зависимостей.
- `GET /health/ready` — minimal readiness status; детальный dependency breakdown только для authorized admin/monitoring.
- Метрики Prometheus публикуются на отдельном внутреннем listener или защищены сетевой политикой.

## 11. Правила реализации контракта

1. FastAPI routers используют response models; произвольные dict responses не допускаются для стабильных endpoints.
2. OpenAPI генерируется из кода и сравнивается с утверждённым контрактом в CI; несовместимые diff требуют новой версии.
3. DTO не expose SQLAlchemy internal fields.
4. Все list endpoints имеют лимиты и индексируемые фильтры.
5. Все actions идемпотентны или явно обозначены как non-repeatable с защитой.
6. Экспорт выполняется streaming response с лимитом размера.
7. Contract tests проверяют статусы, схемы, permissions, CSRF, ETag и отсутствие secrets.
8. Любой publish/test endpoint вызывает тот же сервис whitelist enforcement, что и фоновый Publisher.
