# MailSec Intelligence v2.0 — модель данных

## 1. Общие правила

- PostgreSQL 16+, SQLAlchemy 2.x, Alembic.
- Все бизнес-сущности используют UUID primary key.
- Все временные метки — `TIMESTAMPTZ` в UTC.
- Основные изменяемые сущности содержат `created_at`, `updated_at`; добавления в append-only истории могут содержать только `created_at`.
- Для optimistic locking используется `version INTEGER NOT NULL DEFAULT 1` на редактируемых ресурсах.
- Внешние идентификаторы нормализуются: CVE — uppercase, URLs — canonical form, vendor/product aliases — через справочники.
- JSONB допускается для сырых payload, reasons и нестрогих атрибутов, но не заменяет реляционные связи, по которым выполняются поиск и инварианты.
- Истории статусов, анализа, попыток публикации и audit являются append-only.
- Удаление бизнес-записей по умолчанию мягкое там, где требуется история; source raw content может удаляться по retention policy без удаления подтверждающих метаданных.

## 1.1. Физически реализованный Phase 2 slice

Миграции `4f99a52d7c10`, `9a7c4e2f61b0`, `c5e8a41f92b7`, `d7f3a91c54e2` и `e8a2c4f61b37` создают/уточняют физические таблицы `sources`, `source_health`, `source_fetch_history`, `source_items`, `vulnerabilities`, `cve_records`, `vulnerability_sources`, `vulnerability_snapshots`, `affected_products`, `affected_version_ranges`, `moderation_queue` и `moderation_history`, а также `vulnerabilities.categories`. Миграция `d7f3a91c54e2` добавляет permissions `moderation:read`/`moderation:approve` существующей роли `ADMIN`. Миграция `b3f7a21c9d54` идемпотентно добавляет `user:read`/`user:write` и назначает их существующей роли `ADMIN`; текущий head — `b3f7a21c9d54`. Остальные сущности этого документа, включая `security_advisories`, `correlation_events`, `assets` и `exploit_evidence`, пока являются целевой моделью, а не созданными таблицами.

Текущие отличия среза от полной проектной модели:

- `Source.type` уникален: можно настроить по одному экземпляру `CISA_KEV`, `NVD_CVE`, `OSV`, `CVE_ORG`, `GITHUB_ADVISORIES`, `RSS_ATOM` и `RED_HAT_CVE`; вся конфигурация хранится зашифрованной в текстовом `config_ciphertext`. Для RSS/Atom `base_url` повторяет настроенный `feed_url`, остальные endpoints фиксированы connector.
- В SQLite и PostgreSQL текущие JSON-поля используют SQLAlchemy `JSON`; переход на PostgreSQL `JSONB` и дополнительные индексы не выполнялся.
- `source_items` имеет фактический unique `(source_id, external_id)`; дополнительного unique по `(source_id, canonical_url, content_hash)` нет.
- `affected_products` имеет unique `(vulnerability_id, source_item_id, vendor, product, cpe23)`. Отсутствующий CPE нормализуется в пустую строку, чтобы unique работал одинаково в PostgreSQL и SQLite.
- Явные OSV ranges/versions, CVE JSON 5 affected versions, NVD CPE bounds, строго разобранные GitHub vulnerable ranges/first patched version и Red Hat fixed/Not affected evidence нормализуются в `affected_version_ranges`. Исходные данные также остаются в `affected_products.applicability_conditions`; Red Hat CPE 2.2 сохраняется в conditions, а `cpe23` остаётся пустым. Неподдерживаемые выражения не превращаются в предполагаемые диапазоны. Unique `(affected_product_id, identity_hash)` обеспечивает идемпотентность; stale ranges удаляются из текущего состояния без удаления snapshots.
- `vulnerabilities.categories` хранит детерминированные категории, полученные из явных CWE и устойчивых терминов заголовка/описания. Для записей до миграции список вычисляется из сохранённых CWE/текста при чтении и маршрутизации. `telegram_chat_settings.category_filter` пустой означает все категории, иначе требуется хотя бы одно пересечение.
- `telegram_chat_settings.vendor_product_filter` хранит список объектов `{vendor, product}`. Пустой список не ограничивает продукты; пустой `vendor` означает точный product независимо от vendor, пустой `product` — все продукты указанного vendor. Оба поля не могут быть пустыми. Настройки категорий и продуктов сохраняются через API/UI, применяются при создании `VULNERABILITY_ALERT` и повторно проверяются при approve. `AUTOMATIC` с валидным официальным CVSS создаёт запись в `telegram_publications`; `APPROVAL_REQUIRED` и отсутствие CVSS создают `moderation_queue`. Стабильный `delivery_key` содержит chat, vulnerability, revision и kind. Asset/exploit matching и `publication_frequency_seconds` в этом срезе не применяются.
- `vulnerabilities.record_type` использует `CVE` или `ADVISORY`. GHSA и RSS/Atom entry без CVE имеют `advisory_id = normalization_key` в API и не создают связанную строку `cve_records`. Multi-CVE feed entry создаёт отдельные `source_items` с суффиксом `#CVE-ID`.
- `source_health.checkpoint` хранит GitHub `modified_since`/незавершённый `next_cursor` и RSS/Atom `etag`/`last_modified`; новый checkpoint фиксируется только после успешного ingestion. HTTP 304 сохраняет прежний checkpoint и создаёт успешный fetch с нулём records.
- `cve_records` хранит одну текущую выбранную CVSS-оценку и `cvss_source`; полный исходный набор метрик остаётся в `source_items.raw_payload` и snapshots.
- `source_health.status` использует фактические состояния `NEVER_RUN`, `RUNNING`, `HEALTHY`, `ERROR`. `RUNNING` старше 10 минут scheduler считает зависшим и разрешает повторный запуск.

## 2. Центральная модель

Четыре ключевые сущности ТЗ дополняются наблюдениями источников и аналитическими ревизиями:

- **Vulnerability** — каноническая уязвимость, включая записи без CVE.
- **Asset** — продукт и конкретная версия, зарегистрированные администратором.
- **Exploit Evidence** — отдельное подтверждение со ссылкой на источник.
- **Intelligence Event** (`correlation_events`) — объединённая история публикаций и изменений.

```mermaid
erDiagram
    VULNERABILITIES ||--o| CVE_RECORDS : "canonical CVE"
    VULNERABILITIES ||--o{ AFFECTED_PRODUCTS : "affects"
    AFFECTED_PRODUCTS ||--o{ AFFECTED_VERSION_RANGES : "constrained by"
    SOURCES ||--o{ SOURCE_ITEMS : "publishes"
    SOURCE_ITEMS ||--o{ VULNERABILITY_SOURCES : "supports"
    VULNERABILITIES ||--o{ VULNERABILITY_SOURCES : "observed in"
    SOURCE_ITEMS ||--o| SECURITY_ADVISORIES : "may be"
    CORRELATION_EVENTS |o--o| VULNERABILITIES : "primary subject"
    CORRELATION_EVENTS ||--o{ CORRELATION_LINKS : "contains"
    CORRELATION_LINKS }o--o| VULNERABILITIES : "links"
    CORRELATION_LINKS }o--o| SECURITY_ADVISORIES : "links"
    CORRELATION_LINKS }o--o| SOURCE_ITEMS : "links"
    CORRELATION_EVENTS ||--o{ VULNERABILITY_TIMELINE : "timeline"
    CORRELATION_EVENTS ||--o{ ANALYSIS_REVISIONS : "analysis"
    CORRELATION_EVENTS ||--o{ NEWS_ITEMS : "editorial revisions"
    VULNERABILITIES ||--o{ RISK_ASSESSMENTS : "scored by"
```

## 3. Источники и канонические уязвимости

### 3.1. ER

```mermaid
erDiagram
    SOURCES ||--o{ SOURCE_ITEMS : fetches
    SOURCES ||--o{ SOURCE_FETCH_HISTORY : records
    SOURCES ||--|| SOURCE_HEALTH : reports
    SOURCE_ITEMS ||--o{ VULNERABILITY_SOURCES : supports
    VULNERABILITIES ||--o{ VULNERABILITY_SOURCES : evidenced_by
    VULNERABILITIES ||--o| CVE_RECORDS : has
    VULNERABILITIES ||--o{ VULNERABILITY_SNAPSHOTS : versions
    VULNERABILITIES ||--o{ AFFECTED_PRODUCTS : affects
    AFFECTED_PRODUCTS ||--o{ AFFECTED_VERSION_RANGES : ranges
    SOURCE_ITEMS ||--o| SECURITY_ADVISORIES : advisory

    SOURCES {
        uuid id PK
        string name
        string type
        string base_url
        boolean enabled
        jsonb config_ciphertext
        integer poll_interval_seconds
        integer version
        timestamptz created_at
        timestamptz updated_at
    }
    SOURCE_ITEMS {
        uuid id PK
        uuid source_id FK
        string external_id
        string canonical_url
        string content_hash
        string language
        timestamptz source_published_at
        timestamptz fetched_at
        jsonb raw_payload
        text content_text
    }
    VULNERABILITIES {
        uuid id PK
        string record_type
        string title
        text canonical_summary
        string normalization_key UK
        jsonb categories
        timestamptz first_seen_at
        timestamptz last_seen_at
        integer version
        timestamptz created_at
        timestamptz updated_at
    }
    CVE_RECORDS {
        uuid id PK
        uuid vulnerability_id FK
        string cve_id UK
        string cve_status
        numeric cvss_score
        string cvss_version
        string cvss_vector
        jsonb cwe_ids
        timestamptz published_at
        timestamptz last_modified_at
        timestamptz created_at
        timestamptz updated_at
    }
    AFFECTED_PRODUCTS {
        uuid id PK
        uuid vulnerability_id FK
        uuid source_item_id FK
        string vendor
        string product
        string edition
        string operating_system
        string cpe23
        string patch_status
        jsonb applicability_conditions
    }
    AFFECTED_VERSION_RANGES {
        uuid id PK
        uuid affected_product_id FK
        string version_scheme
        string status
        string introduced
        string fixed
        string last_affected
        string start_including
        string start_excluding
        string end_including
        string end_excluding
        jsonb excluded_versions
        jsonb exact_versions
        boolean all_versions
        string identity_hash
    }
```

### 3.2. Назначение таблиц

| Таблица | Назначение | Ключевые ограничения |
|---|---|---|
| `sources` | Настройки connector и зашифрованные credentials | unique `(type, base_url, normalized_config_identity)`; enabled и interval валидируются |
| `source_items` | Каждая полученная публикация/запись | unique `(source_id, external_id)`; unique `(source_id, canonical_url, content_hash)` при наличии URL |
| `source_fetch_history` | Каждый fetch: status, HTTP code, counts, duration, error, checkpoint | индекс `(source_id, started_at DESC)` |
| `source_health` | Текущие consecutive failures, last success/error, next run | one-to-one с `sources` |
| `vulnerabilities` | Каноническая запись с CVE или без него | unique `normalization_key`; `record_type = CVE \| NON_CVE` |
| `cve_records` | Текущий canonical snapshot CVE | one-to-one `vulnerability_id`; unique `cve_id`; score 0..10 |
| `vulnerability_snapshots` | Исторические JSONB snapshots внешних данных | unique `(vulnerability_id, source_item_id, content_hash)` |
| `vulnerability_sources` | Связь уязвимости с наблюдением источника | unique `(vulnerability_id, source_item_id)`; хранит extraction method/confidence |
| `security_advisories` | Нормализованный vendor/CERT advisory | unique `(vendor, external_advisory_id)`; `source_item_id` unique |
| `affected_products` | Нормализованный продукт и условия применимости | ссылка на supporting source обязательна |
| `affected_version_ranges` | Структурированные диапазоны версий и исключения | диапазон должен иметь хотя бы одну границу или explicit all-versions marker |

### 3.3. Официальные оценки

`cve_records.cvss_score` и `cvss_vector` содержат только значения из источника. При нескольких официальных оценках текущая выбранная оценка сопровождается `cvss_source`, `cvss_provider` и `cvss_version`; полный набор сохраняется в snapshot/JSONB. Внутренний приоритет находится в `risk_assessments` и никогда не перезаписывает CVSS.

## 4. Smart Correlation и аналитические версии

| Таблица | Основные поля | Инварианты |
|---|---|---|
| `correlation_events` | `id`, `primary_vulnerability_id`, `status`, `current_priority`, `revision`, `first_seen_at`, `last_activity_at`, `title`, `version`, timestamps | status из enum; revision монотонно увеличивается |
| `correlation_links` | `id`, `correlation_event_id`, `vulnerability_id?`, `security_advisory_id?`, `source_item_id?`, `method`, `confidence`, `created_by`, `created_at` | ровно одна target-колонка заполнена; confidence 0..1; unique target внутри event |
| `correlation_history` | `id`, `correlation_event_id`, `action`, `actor_user_id?`, `agent_run_id?`, `reason`, `before_json`, `after_json`, `created_at` | append-only; действия link/unlink/merge/split/status_change |
| `event_relationships` | `id`, `source_event_id`, `target_event_id`, `relationship_type`, `confidence`, timestamps | запрет self-reference; unique ordered pair + type |
| `vulnerability_timeline` | `id`, `correlation_event_id`, `source_item_id?`, `event_type`, `occurred_at`, `title`, `description`, `data_json`, `created_at` | unique `(correlation_event_id, event_type, source_item_id, data_hash)` |
| `analysis_revisions` | `id`, `correlation_event_id`, `revision`, `agent_run_id?`, `facts_json`, `assumptions_json`, `summary`, `recommendations_json`, `qa_status`, `created_at` | unique `(correlation_event_id, revision)`; прежние версии не перезаписываются |
| `risk_assessments` | `id`, `vulnerability_id`, `correlation_event_id?`, `official_cvss_score?`, `internal_priority`, `rule_version`, `reasons_json`, `asset_context_json`, `created_at` | priority enum; отсутствие CVSS не заполняется искусственным значением |
| `news_items` | `id`, `correlation_event_id`, `analysis_revision_id`, `revision`, `kind`, `language`, `title`, `body_markdown`, `status`, `created_by`, timestamps | unique `(correlation_event_id, kind, language, revision)` |

### Correlation link target

`correlation_links` содержит три nullable FK вместо полиморфной ссылки. `CHECK (num_nonnulls(vulnerability_id, security_advisory_id, source_item_id) = 1)` сохраняет database-level integrity. Для каждого target создаётся отдельный partial unique index.

### Merge и split

- Merge не удаляет исходные event IDs: один event получает `merged_into_id`, связи переносятся транзакционно, старый event становится read-only.
- Split создаёт новый event и перемещает выбранные links/timeline entries через новые записи истории.
- Оба действия требуют permission, reason и audit; автоматический merge без достаточной уверенности запрещён.

## 5. Asset Relevance

```mermaid
erDiagram
    ASSETS ||--o{ ASSET_VERSIONS : versions
    ASSET_GROUPS ||--o{ ASSET_GROUP_MEMBERSHIPS : contains
    ASSETS ||--o{ ASSET_GROUP_MEMBERSHIPS : grouped
    ASSETS ||--o{ ASSET_CHANGE_HISTORY : history
    ASSETS ||--o{ ASSET_MATCH_RESULTS : matched
    ASSET_VERSIONS ||--o{ ASSET_MATCH_RESULTS : evaluated
    VULNERABILITIES ||--o{ ASSET_MATCH_RESULTS : subject

    ASSETS {
        uuid id PK
        string vendor
        string product
        string edition
        string environment
        string criticality
        string business_unit
        text description
        string status
        string eol_status
        integer version
        timestamptz created_at
        timestamptz updated_at
    }
    ASSET_VERSIONS {
        uuid id PK
        uuid asset_id FK
        string version_text
        string normalized_version
        string version_scheme
        jsonb installed_patches
        timestamptz valid_from
        timestamptz valid_to
        timestamptz created_at
    }
    ASSET_MATCH_RESULTS {
        uuid id PK
        uuid asset_id FK
        uuid asset_version_id FK
        uuid vulnerability_id FK
        string relevance_status
        numeric match_confidence
        string algorithm_version
        jsonb reasons
        jsonb supporting_evidence
        boolean manual_review_required
        timestamptz created_at
    }
```

| Таблица | Назначение | Ключевые ограничения |
|---|---|---|
| `assets` | Текущая карточка инфраструктурного актива | environment/criticality/status — enums; unique operational identity для активной записи |
| `asset_versions` | История версий, patches и период действия | непересекающиеся validity intervals для одного asset |
| `asset_groups` | Подразделения/логические группы | unique `(business_unit, name)` |
| `asset_group_memberships` | Many-to-many assets/groups | unique `(asset_id, group_id)` |
| `asset_change_history` | Before/after, actor, source (`UI`, `CSV`, `API`), reason | append-only |
| `asset_match_results` | Результат применимости уязвимости к версии актива | unique `(asset_version_id, vulnerability_id, algorithm_version)` |

`DIRECT_MATCH`, `POTENTIAL_MATCH`, `RELATED`, `NOT_AFFECTED`, `UNKNOWN` — имена enum в БД. В UI они могут отображаться с пробелами.

`NOT_AFFECTED` допускается только при положительном подтверждении: установленный fix, версия вне официального диапазона или vendor statement. Отсутствие совпадения само по себе даёт `UNKNOWN`, а не `NOT_AFFECTED`.

## 6. Exploit Intelligence

```mermaid
erDiagram
    VULNERABILITIES ||--o{ EXPLOIT_EVIDENCE : evidenced_by
    SOURCE_ITEMS ||--o{ EXPLOIT_EVIDENCE : supports
    EXPLOIT_EVENTS ||--o{ EXPLOIT_EVIDENCE : contextualizes
    VULNERABILITIES ||--o{ EXPLOITATION_STATUS_HISTORY : status_history
    VULNERABILITIES ||--o| KEV_RECORDS : kev

    EXPLOIT_EVENTS {
        uuid id PK
        string title
        text description
        string campaign_type
        timestamptz first_observed_at
        timestamptz last_observed_at
        jsonb attributes
        timestamptz created_at
        timestamptz updated_at
    }
    EXPLOIT_EVIDENCE {
        uuid id PK
        uuid vulnerability_id FK
        uuid source_item_id FK
        uuid exploit_event_id FK
        string evidence_type
        string confidence
        text observed_activity
        jsonb geography
        timestamptz source_published_at
        timestamptz discovered_at
        timestamptz created_at
    }
    EXPLOITATION_STATUS_HISTORY {
        uuid id PK
        uuid vulnerability_id FK
        string previous_status
        string new_status
        boolean exploit_confirmed
        uuid evidence_id FK
        string reason
        timestamptz created_at
    }
    KEV_RECORDS {
        uuid id PK
        uuid vulnerability_id FK
        string cve_id UK
        date date_added
        date due_date
        string required_action
        string known_ransomware_use
        jsonb raw_record
        timestamptz created_at
        timestamptz updated_at
    }
```

Дополнительные правила:

- `exploit_evidence` хранит тип `POC`, `REPORTED`, `CONFIRMED`, `KEV`, `VENDOR_INCIDENT` и confidence отдельно.
- `exploitation_status_history` хранит презентационный статус `UNKNOWN`, `NO_EVIDENCE`, `POC_AVAILABLE`, `EXPLOIT_REPORTED`, `EXPLOIT_CONFIRMED`, `KEV_LISTED`.
- `exploit_confirmed BOOLEAN` не сбрасывается при переходе в `KEV_LISTED`; KEV и confirmed exploitation не должны стирать друг друга.
- Public PoC создаёт `POC_AVAILABLE`, но не `exploit_confirmed = true`.
- Удаление/оспаривание evidence создаёт новый статусный transition с reason; история не стирается.

## 7. Telegram, модерация и публикации

```mermaid
erDiagram
    TELEGRAM_CHATS ||--|| TELEGRAM_CHAT_SETTINGS : configures
    TELEGRAM_CHATS ||--o{ TELEGRAM_PUBLICATIONS : receives
    NEWS_ITEMS ||--o{ TELEGRAM_PUBLICATIONS : delivered
    WEEKLY_REPORTS ||--o{ TELEGRAM_PUBLICATIONS : delivered
    TELEGRAM_PUBLICATIONS ||--o{ PUBLICATION_HISTORY : attempts
    NEWS_ITEMS ||--o{ MODERATION_QUEUE : reviewed
    MODERATION_QUEUE ||--o{ MODERATION_HISTORY : decisions

    TELEGRAM_CHATS {
        uuid id PK
        bigint telegram_chat_id UK
        string title
        text description
        boolean enabled
        timestamptz blocked_until
        timestamptz removed_at
        integer version
        timestamptz created_at
        timestamptz updated_at
    }
    TELEGRAM_CHAT_SETTINGS {
        uuid id PK
        uuid chat_id FK
        string language
        jsonb severity_filter
        jsonb category_filter
        jsonb asset_relevance_filter
        jsonb exploit_filter
        jsonb vendor_product_filter
        string publication_mode
        jsonb weekly_digest_settings
        integer publication_frequency_seconds
        timestamptz created_at
        timestamptz updated_at
    }
    TELEGRAM_PUBLICATIONS {
        uuid id PK
        uuid chat_id FK
        uuid news_item_id FK
        uuid weekly_report_id FK
        string delivery_key UK
        string status
        string publication_reason
        uuid requested_by_user_id FK
        bigint telegram_message_id
        integer attempt_count
        timestamptz next_attempt_at
        timestamptz sent_at
        timestamptz created_at
        timestamptz updated_at
    }
    PUBLICATION_HISTORY {
        uuid id PK
        uuid publication_id FK
        integer attempt_number
        string status
        integer telegram_error_code
        text redacted_error
        jsonb response_metadata
        timestamptz created_at
    }
```

| Таблица | Назначение | Ключевые правила |
|---|---|---|
| `telegram_chats` | Whitelist identity и состояние чата | Telegram ID — `BIGINT`, internal ID — UUID; unique external ID |
| `telegram_chat_settings` | Персональные фильтры и режимы | one-to-one; значения фильтров валидируются схемой |
| `moderation_queue` | Intelligence-материалы и решения reviewer | unique `(chat_id, vulnerability_id, vulnerability_revision, kind)`; `PENDING/APPROVED/REJECTED`, optimistic `version`, reason и publication reference |
| `moderation_history` | События `SUBMITTED`, `APPROVE`, `REJECT` с actor/reason | append-only |
| `telegram_publications` | Durable outbox и текущее delivery state | ровно один из `news_item_id`, `weekly_report_id`; unique `delivery_key` |
| `publication_history` | Каждая попытка отправки | unique `(publication_id, attempt_number)`; append-only |

В физическом intelligence slice `moderation_queue.payload` сохраняет immutable текст и matched products для review. Одна запись соответствует конкретной revision и чату. Approve инкрементирует версию и связывает запись с обычным durable outbox; reject сохраняет решение без publication. Назначение reviewer, edit/cancel и due date остаются целевой моделью и не реализованы.

Автоматический delivery key формируется детерминированно из `chat_id + event_id + content_revision + notification_type`. Ручной republish использует `manual:<uuid>`, reason и actor.

## 8. Weekly Intelligence

| Таблица | Основные поля | Инварианты |
|---|---|---|
| `weekly_reports` | `id`, `period_start`, `period_end`, `timezone`, `language`, `format`, `status`, `revision`, `title`, `content_markdown`, `summary_json`, `generated_by_run_id`, timestamps | `period_end > period_start`; unique schedule/period/revision policy |
| `weekly_report_items` | `id`, `report_id`, `correlation_event_id`, `section`, `position`, `snapshot_json`, `created_at` | unique `(report_id, section, correlation_event_id)` |
| `weekly_report_recipients` | `id`, `report_id`, `chat_id`, `status`, `created_at` | unique `(report_id, chat_id)`; ссылка на чат не означает разрешение отправки |
| `weekly_report_history` | `id`, `report_id`, `action`, `actor_user_id?`, `agent_run_id?`, `reason`, `content_hash`, `created_at` | append-only |

Snapshot в item фиксирует данные на момент генерации, чтобы последующее обновление CVE не меняло уже выпущенный отчёт без новой ревизии.

## 9. Пользователи, RBAC и audit

```mermaid
erDiagram
    USERS ||--o{ USER_ROLES : assigned
    ROLES ||--o{ USER_ROLES : grants
    ROLES ||--o{ ROLE_PERMISSIONS : includes
    PERMISSIONS ||--o{ ROLE_PERMISSIONS : grants
    USERS ||--o{ SESSIONS : owns
    USERS ||--o| MFA_CREDENTIALS : protects
    USERS ||--o{ AUDIT_LOGS : performs

    USERS {
        uuid id PK
        string email UK
        string password_hash
        boolean is_active
        integer version
        timestamptz created_at
        timestamptz updated_at
    }
    ROLES {
        uuid id PK
        string code UK
        string name
    }
    PERMISSIONS {
        uuid id PK
        string code UK
        string description
    }
    AUDIT_LOGS {
        uuid id PK
        uuid actor_user_id FK
        string actor_type
        string action
        string target_type
        string target_id
        string reason
        string request_id
        jsonb before_json
        jsonb after_json
        timestamptz created_at
    }
```

Начальные роли:

- `ADMIN` — полное управление, включая secrets policy и republish.
- `ANALYST` — просмотр, редактирование анализа, moderation без управления пользователями/секретами.
- `PUBLISHER` — moderation approval и публикация без управления RBAC.
- `READ_ONLY` — просмотр разрешённых ресурсов. При первой самостоятельной регистрации роль создаётся с `dashboard:read`, `vulnerability:read`, `source:read`, `moderation:read`, `telegram:read` и `publication:read`; права на запись, audit и settings не выдаются.

Permissions имеют формат `resource:action`, например `asset:write`, `source:sync`, `moderation:approve`, `publication:republish`, `settings:secrets`. Роль не подменяет проверку конкретного permission.

`audit_logs` содержит actor, action, target, reason, request ID и redacted diff. Секреты и токены в diff не попадают.

Для управления пользователями `users.version` служит resource version и передаётся через `ETag`/`If-Match`. Смена роли обновляет `user_roles`, увеличивает версию, отзывает активные строки `sessions` и добавляет `auth.user.role_update` в `audit_logs` в одной транзакции. Последний активный `ADMIN` защищён от понижения; новые permissions `user:read` и `user:write` назначаются роли `ADMIN` миграцией `b3f7a21c9d54`.

## 10. AI и выполнение задач

| Таблица | Назначение | Ключевые поля/ограничения |
|---|---|---|
| `ai_agents` | Реестр и расписание агентов | unique `code`, enabled, schedule, timeout, retry policy |
| `agent_models` | Допустимые provider/model конфигурации | provider, model name, parameters; secrets не хранятся открыто |
| `agent_prompts` | Версии system/task prompts | unique `(agent_id, version)`; immutable после использования |
| `agent_runs` | Каждый запуск | agent/model/prompt refs, status, input/output refs, tokens, duration, error code |
| `agent_logs` | Redacted structured diagnostics | `(agent_run_id, created_at)` index; без secrets |

`agent_runs` не содержит Telegram Bot Token и не даёт агенту полномочий на изменение whitelist или системных настроек.

## 11. Системные настройки

`system_settings` содержит версионированные настройки с типом `PUBLIC`, `INTERNAL`, `SECRET`. Значения `SECRET` зашифрованы и write-only через API. Глобальный kill switch хранится как отдельная строго типизированная настройка и кэшируется лишь на очень короткий интервал; Publisher перед отправкой читает актуальное состояние из БД.

## 12. Индексы и запросы

Минимальные индексы:

- `cve_records(lower(cve_id))` unique;
- `vulnerabilities(first_seen_at DESC)`, `(last_seen_at DESC)`;
- `source_items(source_id, source_published_at DESC)`;
- `affected_products(vendor, product)`, trigram indexes для нормализованных названий;
- `affected_products(cpe23)` и optional pgvector index для embeddings;
- `correlation_events(status, last_activity_at DESC)`;
- `vulnerability_timeline(correlation_event_id, occurred_at)`;
- `exploit_evidence(vulnerability_id, discovered_at DESC)`;
- `asset_match_results(vulnerability_id, relevance_status)`;
- `asset_match_results(asset_id, created_at DESC)`;
- `telegram_publications(status, next_attempt_at)` для outbox;
- `publication_history(publication_id, attempt_number DESC)`;
- `audit_logs(target_type, target_id, created_at DESC)`;
- `agent_runs(agent_id, created_at DESC)`.

pgvector HNSW/IVFFlat выбирается после замера реального объёма; индекс не создаётся без потребности.

## 13. Транзакционные границы

1. **Ingestion:** source item + fetch history + checkpoint.
2. **Correlation:** link + event revision + timeline + correlation history.
3. **Analysis:** новая analysis revision + QA result + event revision.
4. **Moderation approval:** decision history + news status + publication outbox records.
5. **Automatic publication:** выбор активных чатов и создание outbox records в одной транзакции; финальная whitelist check всё равно повторяется Publisher.
6. **Telegram attempt:** publication state + attempt history + message ID после ответа API.
7. **Asset update:** asset/version update + change history; пересчёт matches ставится в очередь после commit.

## 14. Retention и резервное копирование

- Raw payloads и полные тексты источников: настраиваемый retention, по умолчанию 90 дней.
- Canonical CVE, evidence metadata, timelines, moderation и publication history: сохраняются согласно бизнес-политике, без автоматического удаления в первой версии.
- AI logs: по умолчанию 90 дней; structured analysis revisions сохраняются.
- Audit logs: по умолчанию 365 дней, изменяется политикой.
- Backups PostgreSQL: ежедневно; тест восстановления обязателен перед production acceptance.

## 15. Миграционная стратегия

1. Initial schema + enums + extensions.
2. RBAC/auth/MFA и system settings.
3. Telegram whitelist и outbox.
4. Sources, source items и canonical vulnerabilities.
5. Correlation, timeline, analysis revisions.
6. Assets и matching.
7. Exploit Intelligence и KEV.
8. Weekly reports.
9. Optional pgvector и search indexes.

Каждая миграция проверяется на чистой БД и на upgrade с предыдущей версии. Destructive изменения выполняются только через expand/backfill/contract с резервной копией.

## Поиск по фрагменту и тегам

Ревизия `71cdf0a3de82` следует за `ef2100aaf301`. На PostgreSQL она выполняет `CREATE EXTENSION IF NOT EXISTS pg_trgm` в целевой базе и создаёт два GIN-индекса. Один охватывает название, ключ и описание, второй обслуживает номера CVE. Совпадения из обеих таблиц объединяются по ID. Карточка учитывается один раз, даже когда номер встречается и в заголовке, и в записи CVE.

Индексы требуют дополнительного дискового пространства и увеличивают стоимость записи. При обычном создании индексов запись в соответствующие таблицы блокируется до завершения транзакции. Для обновления выполните `alembic upgrade head`, затем `alembic check`. Откат с этой ревизии командой `alembic downgrade ef2100aaf301` удаляет новые индексы и восстанавливает прежний индекс тега. Расширение сохраняется, поскольку его могут использовать другие таблицы.

Поиск по фрагменту интерпретирует символы `%` и `_` буквально. Для коротких запросов без подходящих триграмм PostgreSQL может сканировать таблицу. На SQLite поиск по фрагменту использует `instr` и `lower` с обычными для SQLite ограничениями регистра вне ASCII. Триграммного индекса там нет.

На обеих СУБД индекс тегов хранит пару `(key, vulnerability_id)`. Чтобы найти ID карточек по тегу, планировщик может читать только индекс. При выборе нескольких тегов учитываются карточки, содержащие каждый из них.
