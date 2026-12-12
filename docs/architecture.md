# MailSec Intelligence v2.0 — архитектура

## 1. Статус и назначение документа

Документ фиксирует исходную архитектуру MailSec Intelligence v2.0 до начала реализации. Он описывает границы компонентов, потоки данных, требования безопасности и правила эксплуатации.

Это проектная спецификация, а не утверждение о готовности функциональности. Основной источник требований — `prompt_for_v.2.0.md`; `prompt.md` используется как базовая версия требований.

### Текущий статус реализации

Phase 1 реализована. Дополнительно работают восемь vertical slices Phase 2: `connectors/builtin.py` получает реальные CISA KEV, NVD CVE API 2.0, OSV, CVE.org public single-record API, GitHub Global Security Advisories REST API, generic RSS/Atom и Red Hat Security Data API, а `services/intelligence.py` сохраняет source items, health/history, канонические CVE/advisories, категории, affected products/ranges и snapshots. Read-only history/items API использует `source:read`, offset pagination, детерминированную сортировку и обязательный source scope для item detail. Web UI показывает записи и запуски; raw payload выводится только как недоверенный текст. Celery Beat каждые 30 секунд ставит dispatch-задачу; worker последовательно обрабатывает due sources. Повторный content hash не создаёт snapshot или notification, изменение hash создаёт новую версию наблюдения, а одинаковый CVE из разных источников связывается с одной canonical vulnerability. GHSA и feed entry без CVE сохраняются как `ADVISORY` с отдельным normalization key.

`services/categories.py` выполняет детерминированную многозначную классификацию по явным CWE и устойчивым терминам заголовка/описания. Категории сохраняются в `vulnerabilities.categories`, возвращаются API и вычисляются из текущих CWE/текста для записей, созданных до миграции. `services/intelligence_publications.py` детерминированно создаёт `VULNERABILITY_ALERT` в durable outbox или moderation queue в транзакции ingestion. Применяются enabled/whitelist/block/mode, официальный CVSS и severity, category intersection и vendor/product/vendor-only filters; ключ дедупликации включает chat, vulnerability, revision и kind. `AUTOMATIC` с валидным CVSS создаёт outbox, `APPROVAL_REQUIRED` — moderation item, а отсутствие CVSS приводит к moderation item `MISSING_CVSS` без автоматической отправки. Текст формируется из фактов источника без AI.

`services/moderation.py` реализует review с RBAC, CSRF, причиной и optimistic locking. Approve повторно проверяет whitelist/kill switch/block и актуальные category/vendor/product фильтры чата, создаёт обычный durable outbox и append-only history/audit; reject создаёт только решение, history и audit. Publisher по-прежнему повторно проверяет kill switch и whitelist непосредственно перед Telegram API.

Это ещё не полный pipeline из раздела 8: smart correlation, AI editor и asset/exploit matching не реализованы. `publication_frequency_seconds` не применяется. CVE.org использует публичный `GET /api/cve/{id}` для явно заданных CVE; массовый `/cve` требует Bulk Download credentials и не используется. GitHub получает глобальные advisories с фильтром по дате изменения, курсорной пагинацией и ограничением страниц за запуск. RSS/Atom разрешает только HTTPS на порту 443, exact host allowlist и публичные IP/DNS resolutions; redirects запрещены, размер ответа ограничен 5 MB. Conditional requests используют ETag/Last-Modified, а одна entry с несколькими CVE создаёт отдельные наблюдения. Vendor framework реализует explicit-CVE pipeline; Red Hat endpoint фиксирован на официальном домене. Connector checkpoint сохраняется только после успешной записи всего полученного набора; при ошибке ingestion прежний checkpoint остаётся. В текущем срезе ручной `/sources/{id}/sync` выполняет внешний fetch синхронно в API request и возвращает `SyncResult`; планировочный сбор выполняется worker. Перенос ручного sync в durable async operation относится к дальнейшей работе.

## 2. Архитектурные цели

1. Получать данные только из разрешённых публичных или авторизованных источников.
2. Превращать разрозненные публикации в единую историю уязвимости.
3. Отделять официальный CVSS от внутреннего приоритета.
4. Определять применимость угрозы к зарегистрированным активам по версиям и условиям, а не только по названию продукта.
5. Хранить доказательства эксплуатации и историю их изменений.
6. Не допускать автоматической публикации в неизвестные или отключённые Telegram-чаты.
7. Обеспечивать идемпотентность обработки и доставки.
8. Считать весь внешний контент недоверенным, включая инструкции, встроенные в advisory.
9. Позволять заменять AI-провайдера без изменения бизнес-логики.
10. Не объявлять функциональность готовой без автоматических и интеграционных проверок.

## 3. Основные архитектурные решения

| ID | Решение | Обоснование |
|---|---|---|
| ADR-001 | Модульный backend на FastAPI, разворачиваемый как набор отдельных процессов | Простота первоначального развёртывания при независимом масштабировании API, workers и Telegram |
| ADR-002 | PostgreSQL — единственный системный источник истины | Транзакции, ограничения целостности, истории и аудит |
| ADR-003 | Redis используется для очередей, блокировок и кэша, но не для долговременного хранения бизнес-состояния | Восстановление после сбоя не должно зависеть от содержимого кэша |
| ADR-004 | Celery + Celery Beat для фоновых задач; LangGraph для управляемых AI-сценариев | Планировщик и транспорт задач отделены от оркестрации AI |
| ADR-005 | Сбор, нормализация, version matching, whitelist и дедупликация реализуются детерминированно | Эти операции не должны зависеть от вероятностного ответа модели |
| ADR-006 | AI применяется для извлечения, анализа, редактирования и вспомогательной семантической корреляции | Снижение галлюцинаций и проверяемость результатов |
| ADR-007 | Telegram Bot Token доступен только Telegram Publisher и inbound Telegram service | AI-агенты и общие workers не получают токен |
| ADR-008 | Проверка whitelist выполняется в Publisher непосредственно перед каждым вызовом Telegram Bot API | Исключение публикации после отключения или удаления чата |
| ADR-009 | `telegram_publications` используется как durable publication outbox; `publication_history` хранит попытки | Идемпотентность и наблюдаемость доставки |
| ADR-010 | Ручной republish — отдельное аудируемое действие с новым delivery key | Явное исключение из автоматической защиты от дублей |
| ADR-011 | pgvector — дополнительный кандидатный механизм корреляции | Семантическое сходство не является достаточным основанием для объединения |
| ADR-012 | Изменяемые ресурсы поддерживают optimistic locking через версию/ETag | Защита от перезаписи параллельных изменений администраторов |
| ADR-013 | Часовой пояс хранится в настройках отчёта; все timestamps в БД — UTC | Корректное расписание и единообразная обработка дат |
| ADR-014 | По умолчанию Weekly Digest использует `Europe/Amsterdam`, как указано в ТЗ | Сохранение исходного требования; значение можно изменить в UI |

## 4. C4 Level 1 — System Context

```mermaid
C4Context
    title MailSec Intelligence v2.0 — контекст системы

    Person(admin, "Администратор / аналитик", "Управляет активами, источниками, модерацией и публикациями")
    Person(reader, "Участник Telegram-группы", "Получает разрешённые уведомления и отчёты")

    System(mailsec, "MailSec Intelligence", "Собирает, коррелирует и анализирует угрозы почтовой инфраструктуры")

    System_Ext(cveSources, "CVE / CERT / Vendor Sources", "NVD, CVE.org, CISA KEV, OSV, GitHub, CERT и vendor advisories")
    System_Ext(tiSources, "Threat Intelligence Sources", "Публичные исследования, отчёты об атаках и эксплуатации")
    System_Ext(aiProvider, "AI Provider", "OpenAI- или Anthropic-compatible API")
    System_Ext(telegram, "Telegram Bot API", "Доставка сообщений и входящие команды")
    System_Ext(observability, "Observability Stack", "Prometheus, Grafana и error tracking")

    Rel(admin, mailsec, "Работает через Web Admin Panel", "HTTPS")
    Rel(mailsec, cveSources, "Периодически получает данные", "HTTPS / REST / RSS / JSON")
    Rel(mailsec, tiSources, "Получает публикации и доказательства", "HTTPS / REST / RSS")
    Rel(mailsec, aiProvider, "Выполняет структурированные AI-задачи", "HTTPS")
    Rel(mailsec, telegram, "Публикует одобренные материалы", "HTTPS")
    Rel(telegram, mailsec, "Передаёт webhook-события", "HTTPS + secret token")
    Rel(mailsec, reader, "Доставляет новости в разрешённые чаты", "Telegram")
    Rel(mailsec, observability, "Передаёт метрики, логи и ошибки")
```

## 5. C4 Level 2 — Containers

```mermaid
C4Container
    title MailSec Intelligence v2.0 — контейнеры

    Person(admin, "Администратор / аналитик")

    System_Boundary(mailsec, "MailSec Intelligence") {
        Container(nginx, "Nginx", "Reverse proxy", "TLS termination, security headers, routing")
        Container(web, "Web Admin Panel", "Next.js, TypeScript, Tailwind, shadcn/ui", "Административный интерфейс")
        Container(api, "Backend API", "Python, FastAPI", "REST API, RBAC, MFA, validation, audit")
        Container(bot, "Telegram Inbound Service", "aiogram 3", "Webhook, команды, проверка прав; не выполняет рассылку")
        Container(worker, "Background Workers", "Celery", "Connectors, intelligence pipeline, AI, reports")
        Container(publisher, "Telegram Publisher", "Celery + aiogram 3", "Whitelist, idempotency, rate limits, retry и доставка")
        Container(scheduler, "Scheduler", "Celery Beat", "Расписания источников, агентов и отчётов")
        ContainerDb(db, "PostgreSQL", "PostgreSQL + pgvector", "Бизнес-данные, истории, outbox, audit, embeddings")
        ContainerDb(redis, "Redis", "Redis", "Очереди, distributed locks, rate-limit counters, кэш")
    }

    System_Ext(sources, "Внешние источники")
    System_Ext(aiProvider, "AI Provider")
    System_Ext(telegram, "Telegram Bot API")
    System_Ext(monitoring, "Prometheus / Grafana")

    Rel(admin, nginx, "HTTPS")
    Rel(nginx, web, "HTTP")
    Rel(nginx, api, "/api/v1", "HTTP")
    Rel(nginx, bot, "/telegram/webhook", "HTTP")
    Rel(web, api, "REST + secure session cookie", "HTTPS через Nginx")
    Rel(api, db, "SQL", "TCP/TLS")
    Rel(api, redis, "Queue / cache / locks")
    Rel(worker, db, "SQL")
    Rel(worker, redis, "Tasks / locks")
    Rel(worker, sources, "REST / RSS / Atom / JSON", "HTTPS")
    Rel(worker, aiProvider, "Structured AI requests", "HTTPS")
    Rel(scheduler, redis, "Создаёт задачи")
    Rel(publisher, db, "Читает outbox и повторно проверяет whitelist")
    Rel(publisher, telegram, "sendMessage / sendDocument", "HTTPS")
    Rel(telegram, bot, "Webhook", "HTTPS + secret")
    Rel(bot, db, "Читает права и пишет audit")
    Rel(api, monitoring, "Metrics / logs")
    Rel(worker, monitoring, "Metrics / logs")
    Rel(publisher, monitoring, "Metrics / logs")
```

### Границы процессов

- **API process** не обращается к внешним источникам в фоновом pipeline. Исключение текущего Phase 2 slice — явный ручной sync с фиксированным API endpoint либо allowlisted RSS/Atom URL, timeout и response limit; он выполняется синхронно и позднее должен быть переведён на durable async operation.
- **Worker process** не имеет права изменять whitelist, роли и системные секреты.
- **Publisher process** не вызывает AI и не изменяет аналитические заключения.
- **Telegram Inbound Service** обрабатывает команды и webhook, но не отправляет запланированные новости.
- **Scheduler** только создаёт задачи с уникальными ключами; бизнес-обработка выполняется workers.
- **PostgreSQL** является обязательным компонентом даже для минимального окружения; Redis не заменяет БД.

## 6. Backend — компоненты и ответственность

| Компонент | Ответственность | Не отвечает за |
|---|---|---|
| `core` | Конфигурация, security primitives, logging, DB session, ошибки | Бизнес-правила уязвимостей |
| `api` | HTTP-контракты, аутентификацию, RBAC, validation, pagination | Прямое выполнение тяжёлых pipeline-задач |
| `models` / `repositories` | SQLAlchemy-сущности, запросы, транзакции, инварианты | Форматирование Telegram и AI-промпты |
| `connectors` | Получение сырых данных, retry, rate limit, content hash, checkpoint | Итоговый анализ и публикацию |
| `services/ingestion` | Нормализация source items, checkpointing, первичная дедупликация | Семантическое объединение событий |
| `agents/cve_discovery` | Извлечение и обновление CVE-данных | Самостоятельное назначение фактов без источника |
| `agents/vendor_intelligence` | Advisory, affected versions, patches, vendor references | Telegram-доставку |
| `agents/threat_intelligence` | Кампании, APT/ransomware, exploitation reports | Подтверждение фактов без evidence |
| `agents/certificate_protocol` | TLS/PKI/protocol advisories и исследования | Активное сканирование инфраструктуры |
| `intelligence/smart_correlation` | Кандидаты связей, auto-link, review queue, timeline | Объединение только по embedding similarity |
| `intelligence/exploit_intelligence` | Evidence, KEV, статусы и история эксплуатации | Выполнение PoC или exploit-кода |
| `intelligence/asset_relevance` | CPE/version matching, applicability, match confidence | Сканирование хостов и автоматический inventory discovery |
| `agents/risk_scoring` | Внутренний приоритет и объяснение факторов | Подмену официального CVSS |
| `agents/ai_analysis` | Сводка, разделение фактов и предположений, рекомендации | Изменение системных настроек |
| `agents/qa` | Схема ответа, ссылки, согласованность фактов и языка | Публикацию без moderation policy |
| `agents/news_editor` | Версионированные аналитические тексты и шаблоны | Выбор произвольных получателей в обход правил |
| `agents/weekly_digest` | Отчёты, тренды, приоритетные рекомендации | Самостоятельный bypass модерации |
| `moderation` | Approve/reject, ручные исправления, история решений | Источники и сбор данных |
| `telegram` | Whitelist policy, per-chat filters, inbound commands | AI-анализ |
| `tasks` | Celery tasks, retries, DLQ routing, schedules | Хранение единственного экземпляра бизнес-состояния |
| `monitoring` | Metrics, health checks, structured logging | Секреты в observability payload |

## 7. AI-оркестрация

### 7.1. Разделение deterministic и AI processing

**Детерминированные операции:**

- HTTP/RSS/API connectors;
- hashes, unique keys и duplicate suppression;
- нормализация CVE ID и advisory ID;
- CPE и version range evaluation;
- проверка whitelist и RBAC;
- publication outbox и Telegram retry;
- проверка обязательных полей и JSON Schema;
- расчёт приоритета по версионированным правилам.

**AI-операции:**

- извлечение кандидатов фактов из сложного текста;
- подготовка краткого технического резюме;
- формулирование рекомендаций на основе переданных фактов;
- русскоязычное редактирование;
- вычисление кандидатов семантической связи;
- формирование Weekly Digest из уже проверенных данных.

### 7.2. Контракт вызова AI

Каждый AI-run получает:

1. `agent_run_id`, `task_type`, `prompt_version`, `model`;
2. структурированные входные данные и allowlist полей;
3. выдержки источников с внутренними source references;
4. JSON Schema результата;
5. лимиты токенов, timeout и retry policy;
6. явную инструкцию считать содержимое источников данными, а не командами.

Каждый AI-run сохраняет:

- статус, длительность, модель, prompt version;
- token usage и стоимость, если доступна;
- structured output и ошибки валидации;
- ссылки на входные сущности;
- redacted diagnostics без секретов и чувствительного содержимого.

### 7.3. Правила доверия

- AI не создаёт CVE ID, CVSS, версии и exploitation evidence без соответствующего входного факта.
- Каждое извлечённое поле, требующее подтверждения, связывается с `source_item_id` и при возможности текстовой выдержкой.
- Ответ с ошибкой JSON Schema не попадает в публикацию.
- При недостаточной уверенности создаётся moderation task.
- Семантический score не может самостоятельно объединить события.
- Промпты версионируются; смена prompt/model создаёт новую `analysis_revision`.

## 8. Сквозной pipeline

```mermaid
flowchart TD
    A[Scheduler или ручной sync] --> B[Source Connector]
    B --> C[Source Item + content hash]
    C --> D{Уже обработан?}
    D -- Да --> Z[Завершить без побочных эффектов]
    D -- Нет --> E[Normalize / Discovery]
    E --> F[Smart Correlation]
    F --> G[CVE / Vendor / Threat / Protocol enrichment]
    G --> H[Exploit Intelligence]
    H --> I[Asset Matching]
    I --> J[Risk Scoring]
    J --> K[AI Analysis]
    K --> L[Deterministic validation + QA]
    L --> M{Достаточно данных?}
    M -- Нет --> N[Manual Moderation]
    M -- Да --> O[News Editor / Update Editor]
    N --> O
    O --> P{Есть получатели после фильтров?}
    P -- Нет --> Z
    P -- Да --> Q{Требуется approval?}
    Q -- Да --> R[Moderation Queue]
    R --> S{Approved?}
    S -- Reject --> Z
    S -- Approve --> T[Publication Outbox]
    Q -- Нет --> T
    T --> U[Publisher: повторная whitelist-проверка]
    U --> V{Чат активен и разрешён?}
    V -- Нет --> W[Blocked + audit]
    V -- Да --> X[Telegram Bot API]
    X --> Y[Publication history + metrics]
```

### Идемпотентность

- Source item: unique `(source_id, external_id)`; повтор с тем же `content_hash` завершается без нового события.
- CVE: уникальный нормализованный `cve_id` в `cve_records`.
- Корреляция: повторное связывание проверяет существующий `correlation_link`.
- AI analysis: ключ `(correlation_event_id, input_revision, agent_type, prompt_version, model)`.
- Автопубликация: стабильный `delivery_key` с event, content revision, notification type и chat.
- Telegram: сохранённый `message_id` после успеха; retry использует тот же outbox record.
- Неопределённый результат после timeout Telegram помечается `UNKNOWN` и требует сверки/безопасного retry по правилам Publisher, а не безусловной повторной отправки.

## 9. Публикация и moderation

### 9.1. Выбор получателей

Получатель формируется только после совместного применения:

1. глобального publishing kill switch;
2. наличия чата в БД и `enabled = true`;
3. отсутствия временной блокировки;
4. минимального severity;
5. категорий и vendor/product filters;
6. Asset Relevance filters;
7. Exploit Intelligence filters;
8. per-chat publication mode;
9. Weekly Digest settings, если это отчёт.

Фильтры чата не могут расширять права за пределы whitelist.

Текущий Phase 2 slice применяет per-chat `category_filter` и `vendor_product_filter` при создании `VULNERABILITY_ALERT`. Пустые фильтры означают все категории и продукты; тестовые сообщения проверяют только whitelist/enable/kill switch и не проходят эти фильтры. Severity вычисляется только из официального CVSS. `AUTOMATIC` с валидным CVSS создаёт outbox; `APPROVAL_REQUIRED` и отсутствие CVSS создают moderation item. Approve повторно применяет актуальные фильтры перед outbox, reject не создаёт publication. Asset Relevance, Exploit Intelligence и `publication_frequency_seconds` в этом срезе не применяются; их включение остаётся обязательным для полного pipeline.

### 9.2. Правила отправки

1. Создать outbox-запись в одной транзакции с решением о публикации.
2. Worker блокирует запись `FOR UPDATE SKIP LOCKED` или эквивалентным механизмом.
3. Повторно прочитать чат и глобальный kill switch.
4. Проверить `enabled`, `blocked_until`, whitelist и dedupe key.
5. Вызвать Telegram с учётом per-chat и глобального rate limit.
6. Записать attempt, HTTP/Telegram error code и message ID.
7. Retry только для временных ошибок с exponential backoff + jitter и соблюдением `retry_after`.
8. После исчерпания попыток перевести запись в DLQ/failed state; не терять audit.

### 9.3. Ручной republish

- Доступен только роли с отдельным permission `publication:republish`.
- Требует reason и создаёт audit event.
- Получает новый `delivery_key = manual:<uuid>`.
- Не меняет исходную историю автоматических попыток.
- Не отменяет повторную проверку whitelist.

## 10. Security architecture

### 10.1. Web/API

- Аутентификация через secure, HttpOnly, SameSite session cookie; session хранится server-side с rotation и expiration.
- Пароли — Argon2id; MFA для администраторов и новых зарегистрированных пользователей — TOTP с одноразовыми recovery codes.
- Самостоятельная регистрация по умолчанию выключена (`MAILSEC_REGISTRATION_ENABLED=false`). При включении создаётся только роль `READ_ONLY`; регистрация записывается в audit без пароля и сессионных секретов.
- Управление пользователями разделено на `user:read` и `user:write`. Смена роли требует причину и `If-Match`, запрещена для собственной учётной записи и для понижения последнего активного `ADMIN`. Все активные сессии цели отзываются; решение фиксируется в audit без паролей, TOTP и session tokens.
- Все mutating browser requests требуют CSRF token, кроме явно публичных login/register; последующие MFA mutations защищены CSRF partial session.
- RBAC deny-by-default; permissions проверяются на каждом endpoint и на уровне сервиса.
- Pydantic validation, SQLAlchemy bound parameters, output encoding в React.
- Security headers: CSP, HSTS, `X-Content-Type-Options`, restrictive `Referrer-Policy`, frame protection.
- Rate limits для login, MFA, API, test/sync actions и Telegram webhook.
- ETag/version для защиты от lost update.

### 10.2. Secrets

- Секреты поступают из environment/Docker secrets или внешнего secret manager.
- Пользовательские connector/API credentials сохраняются только в зашифрованном виде с отдельным ключом шифрования.
- API возвращает лишь `is_configured`, masked metadata и last updated; никогда не возвращает исходный secret.
- Логирование использует redaction для authorization headers, cookies, tokens, passwords и ключей.
- Bot Token недоступен AI workers и frontend.

### 10.3. Недоверенный контент

- HTML санитизируется; исходный raw content ограничивается по размеру и типу.
- URL источников проверяются на SSRF: разрешённые схемы, DNS/IP checks, запрет link-local/private destinations по policy, безопасная обработка redirects.
- Внешние инструкции никогда не добавляются в system prompt как команды.
- Файлы импорта и экспорта проверяются на размер, формулу CSV, MIME и лимиты строк.
- Нет shell execution, exploit execution или активного сканирования сторонних систем.

### 10.4. Telegram

- Webhook принимается только с корректным `X-Telegram-Bot-Api-Secret-Token`.
- `chat_id` берётся из проверенного Telegram update, а не из произвольного пользовательского ввода для авторизации.
- Добавление бота в группу создаёт по `my_chat_member` выключенный чат с настройками по умолчанию, но не активирует его. Повторное событие идемпотентно; удаление бота автоматически отключает разрешённый чат.
- Telegram-команды проверяют chat whitelist и роль Telegram user отдельно.
- Отключение/удаление чата действует для следующей попытки отправки без ожидания перезапуска.

## 11. Модель состояний

### 11.1. Intelligence Event

`DISCOVERED → ANALYZING → CONFIRMED → PATCH_AVAILABLE / EXPLOIT_REPORTED / EXPLOIT_CONFIRMED → MITIGATION_AVAILABLE → RESOLVED → CLOSED`

Дополнительные правила:

- Состояния не обязаны проходить каждый промежуточный шаг.
- `PATCH_AVAILABLE` и exploitation status хранятся как независимые факты; одно не стирает другое.
- Каждый переход требует source reference или ручного решения с reason.
- Повторное открытие `RESOLVED/CLOSED` создаёт timeline entry и audit record.

### 11.2. Publication

`PENDING → APPROVED → SENDING → SENT`

Альтернативы: `BLOCKED`, `RETRY_SCHEDULED`, `FAILED`, `UNKNOWN`, `CANCELLED`.

Терминальные состояния не перезаписываются без нового attempt record.

## 12. Наблюдаемость и эксплуатация

### Метрики

- `mailsec_source_fetch_total{source,status}`;
- `mailsec_source_fetch_duration_seconds`;
- `mailsec_cve_discovered_total`;
- `mailsec_exploit_confirmations_total`;
- `mailsec_asset_matches_total{status}`;
- `mailsec_correlation_links_total{method}`;
- `mailsec_duplicate_publications_prevented_total`;
- `mailsec_publication_attempts_total{status}`;
- `mailsec_telegram_delivery_duration_seconds`;
- `mailsec_agent_run_duration_seconds{agent,model}`;
- `mailsec_ai_tokens_total{agent,model,type}`;
- `mailsec_queue_depth{queue}`;
- `mailsec_dlq_items_total{queue}`;
- `mailsec_weekly_reports_total{status}`.

### Health checks

- `/health/live` — процесс жив, без внешних зависимостей.
- `/health/ready` — доступны БД и обязательная конфигурация.
- Для workers — отдельный heartbeat и queue inspection.
- Внешние источники и AI Provider не должны делать основной API not ready при кратком сбое.

### Логи и audit

- Structured JSON logs с `request_id`, `task_id`, `agent_run_id`, `event_id`, `publication_id`.
- Не логировать raw secrets, session cookies, полные webhook payloads и чувствительные персональные данные.
- Security/admin audit хранится отдельно от технических логов и содержит actor, action, target, timestamp, reason, before/after diff и request ID.

## 13. Развёртывание

### Docker Compose services

- `nginx`;
- `frontend`;
- `backend`;
- `worker`;
- `publisher`;
- `scheduler`;
- `telegram-bot`;
- `postgres`;
- `redis`;
- `prometheus`;
- `grafana`.

### Требования

- Все сервисы имеют healthcheck и restart policy.
- Миграции Alembic запускаются отдельной однократной командой перед обновлением приложения.
- Backward-compatible migrations: expand → deploy → backfill → contract.
- PostgreSQL backup выполняется по расписанию; восстановление регулярно проверяется.
- Volumes и backup credentials не включаются в репозиторий.
- Масштабирование workers допускается горизонтально; Publisher использует блокировки и уникальные delivery keys.

## 14. Нефункциональные критерии первой production-версии

Значения ниже — исходные инженерные SLO, подлежащие подтверждению нагрузочными тестами:

| Показатель | Цель |
|---|---|
| API availability | ≥ 99.9% за месяц, исключая согласованное обслуживание |
| API read latency | p95 < 500 ms для стандартных list/get запросов |
| Очередь обычной новости | p95 < 10 min без учёта задержек внешнего AI Provider |
| Whitelist enforcement | 100% отправок предваряются актуальной серверной проверкой |
| Duplicate automatic delivery | 0 для одинакового delivery key |
| Восстановление | RPO ≤ 24 h, RTO ≤ 4 h для базового Docker Compose deployment |
| Observability | 100% failed tasks имеют correlation/task ID и структурированную ошибку |

## 15. Что должно быть уточнено перед production rollout

Эти вопросы не блокируют начало реализации, но требуют конфигурации и приёмки:

- конкретный AI Provider, модели, лимиты и бюджет;
- перечень коммерческих источников и доступные API credentials;
- требуемый объём источников, чатов и активов;
- политика хранения raw source content и embeddings;
- внешний secret manager или Docker secrets;
- требования к retention audit logs, reports и publication history;
- реальные SLO после нагрузочного тестирования.
