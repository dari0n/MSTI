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

## 2. Аутентификация и безопасность

### 2.1. Browser session

1. `POST /auth/login` принимает email/password и создаёт pre-MFA session при необходимости MFA.
2. `POST /auth/mfa/verify` завершает вход по TOTP и выполняет session rotation.
3. Сессия передаётся в `Secure`, `HttpOnly`, `SameSite=Strict` cookie.
4. Mutating requests из браузера требуют `X-CSRF-Token`.
5. `POST /auth/logout` отзывает текущую session.
6. Неактивные/отключённые пользователи немедленно теряют доступ при следующей проверке session.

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
| `user:manage` | Users и roles |

### 2.3. Telegram webhook

`POST /telegram/webhook` находится вне `/api/v1`, принимает только Telegram updates и проверяет `X-Telegram-Bot-Api-Secret-Token`. Browser session/CSRF не применяются. Webhook не предоставляет произвольный вызов REST API.

## 3. Версионирование и optimistic locking

- Мajor API version находится в URL.
- Изменяемые ресурсы возвращают `version` и HTTP `ETag`, например `W/"asset-uuid-4"`.
- `PATCH`/`PUT` требуют `If-Match` или поле `version` в request body.
- При конфликте возвращается `409 Conflict` с кодом `VERSION_CONFLICT`.
- Миграции API additive внутри v1; удаление/изменение смысла поля требует новой major version.

## 4. Pagination, filtering, sorting

### 4.1. Cursor pagination

Query:

- `limit` — default 50, maximum 200;
- `cursor` — opaque cursor из предыдущего ответа;
- `sort` — allowlisted field и direction, например `-published_at`;
- `include_total` — optional boolean; count может быть дорогим.

Response:

```json
{
  "items": [],
  "next_cursor": "opaque-string-or-null",
  "total": 125
}
```

`total` может отсутствовать, если не запрошен.

### 4.2. Фильтры

- Enum values передаются в canonical uppercase form.
- Множественные значения — repeated query parameters: `severity=HIGH&severity=CRITICAL`.
- Даты: `published_from`, `published_to` в RFC 3339.
- Search `q` работает по allowlisted полям и не принимает SQL-синтаксис.
- Неизвестные query parameters отклоняются с `400`, чтобы опечатки не игнорировались.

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

Длительные действия возвращают `202 Accepted`:

```json
{
  "operation_id": "5a6f18c4-9dbb-4f7b-b0e3-1e22d4bbaf90",
  "status": "QUEUED",
  "status_url": "/api/v1/operations/5a6f18c4-9dbb-4f7b-b0e3-1e22d4bbaf90"
}
```

Применяется к sync, AI runs, recalculation, report generation и bulk import.

- Клиент передаёт `Idempotency-Key` для action endpoints.
- Повтор с тем же key и тем же payload возвращает тот же operation.
- Повтор с тем же key и другим payload — `409 IDEMPOTENCY_KEY_REUSED`.
- `GET /operations/{operation_id}` возвращает status, progress, result ref и redacted error.

## 7. Endpoint catalogue

### 7.1. Auth и текущий пользователь

| Method | Path | Назначение |
|---|---|---|
| POST | `/auth/login` | Начать login |
| POST | `/auth/mfa/verify` | Завершить MFA |
| POST | `/auth/logout` | Отозвать session |
| GET | `/auth/me` | Профиль, roles, permissions, MFA status |
| POST | `/auth/mfa/enroll` | Начать TOTP enrollment |
| POST | `/auth/mfa/confirm` | Подтвердить TOTP enrollment |
| POST | `/auth/mfa/disable` | Отключить MFA с повторной аутентификацией; запрещено последнему admin без policy exception |

### 7.2. Dashboard

| Method | Path | Назначение |
|---|---|---|
| GET | `/dashboard/summary` | Totals, severity, 24h CVE, KEV, exploitation, affected assets, agents, sources |

Summary принимает optional `from`, `to`, `timezone`; по умолчанию использует системный timezone и стандартные окна 24h/7d.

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

Фильтры vulnerabilities: `q`, `vendor`, `product`, `severity`, `cvss_min`, `cvss_max`, `category`, `exploitation_status`, `kev`, `asset_relevance`, `published_from/to`, `event_status`.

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
| GET | `/sources` | List + health |
| POST | `/sources` | Создать disabled source |
| GET | `/sources/{id}` | Config metadata без secrets |
| PATCH | `/sources/{id}` | Изменить config и credentials |
| DELETE | `/sources/{id}` | Disable/remove по retention policy |
| POST | `/sources/{id}/enable` | Enable после validation |
| POST | `/sources/{id}/disable` | Disable |
| POST | `/sources/{id}/test` | Короткая connectivity/schema check |
| POST | `/sources/{id}/sync` | Async sync |
| GET | `/sources/{id}/history` | Fetch history |
| GET | `/sources/{id}/items` | Source items |

### 7.11. Moderation, audit, settings, operations

| Method | Path | Назначение |
|---|---|---|
| GET | `/moderation` | Moderation queue |
| GET | `/moderation/{id}` | Material, QA errors, history |
| POST | `/moderation/{id}/approve` | Approve |
| POST | `/moderation/{id}/reject` | Reject с reason |
| POST | `/moderation/{id}/assign` | Назначить reviewer |
| GET | `/audit` | Audit search |
| GET | `/audit/{id}` | Redacted before/after diff |
| GET | `/settings` | Public/internal settings metadata |
| PATCH | `/settings` | Обновить настройки |
| PUT | `/settings/secrets/{key}` | Write-only secret update |
| DELETE | `/settings/secrets/{key}` | Удалить secret |
| GET | `/operations/{id}` | Async operation status |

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
  "title": "Example vulnerability",
  "official_cvss": 9.8,
  "cvss_version": "3.1",
  "internal_priority": "CRITICAL",
  "exploitation_status": "KEV_LISTED",
  "kev_listed": true,
  "event_id": "uuid",
  "event_status": "EXPLOIT_CONFIRMED",
  "asset_relevance_summary": {
    "DIRECT_MATCH": 2,
    "POTENTIAL_MATCH": 1,
    "UNKNOWN": 0
  },
  "published_at": "2026-12-10T08:00:00Z",
  "updated_at": "2026-12-10T09:00:00Z"
}
```

Пример демонстрационный, не утверждает существование CVE.

### 8.3. Telegram Chat Settings

```json
{
  "language": "ru",
  "severity": ["CRITICAL", "HIGH"],
  "categories": ["RCE", "AUTHENTICATION_BYPASS"],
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

### 8.4. Source

```json
{
  "id": "uuid",
  "name": "CISA KEV",
  "type": "JSON_FEED",
  "base_url": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
  "enabled": true,
  "poll_interval_seconds": 3600,
  "credentials": {
    "is_configured": false,
    "updated_at": null
  },
  "health": {
    "status": "HEALTHY",
    "last_success_at": "2026-12-10T09:00:00Z",
    "last_error_at": null,
    "consecutive_failures": 0
  },
  "resource_version": 1
}
```

URL является иллюстрацией конфигурации; production connector использует конкретный задокументированный feed endpoint.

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
