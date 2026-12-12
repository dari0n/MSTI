# MailSec Intelligence v2.0 — план реализации и тестирования

## 1. Принципы выполнения

- Разработка ведётся последовательно по фазам; каждая фаза заканчивается работающим vertical slice.
- Локальный git-репозиторий создаётся при старте реализации и не публикуется во внешний сервис без отдельного разрешения.
- Каждый коммит атомарен: код + миграция + тесты + относящаяся документация.
- Нельзя отмечать задачу выполненной, если тесты не запущены или падают.
- Mock допускается в unit-тестах, но production connectors должны использовать реальные API/feed.
- Secrets никогда не добавляются в git, fixtures, snapshots или CI logs.
- Сначала реализуются security invariants, затем автоматическая публикация.
- Изменения `architecture.md`, `database.md`, `api.md` и `openapi.yaml` синхронизируются с кодом.

## 1.1. Текущий прогресс

- **Phase 0:** проектная база и контракты созданы.
- **Phase 1:** core infrastructure, auth/RBAC/MFA, Telegram whitelist/outbox, Web UI и Docker Compose реализованы и проверены.
- **MFA hardening:** QR-enrollment при первом входе, recovery codes, сброс MFA из настроек и аварийный CLI `reset-mfa` реализованы отдельным изменением.
- **Phase 2, первый vertical slice:** реализованы CISA KEV, NVD CVE API 2.0 и OSV; source registry/health/scheduling, дедупликация, snapshots, canonical CVE, affected products, Web UI источников и ленты. Fixture/integration tests и live smoke проверены.
- **Phase 2, второй vertical slice:** добавлены CVE.org public single-record API и GitHub Global Security Advisories REST API. Реализованы CVE JSON 5 CNA/ADP normalization, GHSA без CVE, affected packages/patch data, GitHub cursor pagination и transactional checkpoints, fixture и opt-in live tests.
- **Phase 2, третий vertical slice:** добавлены generic RSS/Atom и reusable vendor CVE framework с реальным Red Hat Security Data API. RSS/Atom поддерживает HTTPS host allowlist, DNS/IP SSRF policy, conditional requests и multi-CVE entries; Red Hat сохраняет CVSS v3, CWE, affected releases/package states и CPE без подмены CPE 2.2 на 2.3.
- **Phase 2, четвёртый vertical slice:** добавлены `affected_version_ranges` с детерминированной идентичностью и нормализацией явных диапазонов OSV, CVE JSON 5, NVD, GitHub и Red Hat. Comparator `version-ranges-v1` покрывает SemVer, PEP 440, exact/opaque versions, исключения, fixed patches, `NOT_AFFECTED` и осторожный `UNKNOWN/POTENTIAL_MATCH`. Для Telegram-чатов добавлены настройка `vendor_products` и каталог обнаруженных продуктов; пустой список означает все продукты.
- **Phase 2, пятый vertical slice:** automatic vulnerability alerts создаются в durable outbox в транзакции ingestion с учётом официального CVSS/severity и per-chat vendor/product filters. Отдельные сценарии Postfix и Microsoft Exchange Server, dedupe по chat/vulnerability/revision, unaffected-продукты и безопасные политики проверены fixture/integration tests; Publisher проверен fake bot без Telegram API. В publication API/UI добавлены `kind` и `subject`.
- **Phase 2, шестой vertical slice:** добавлена persistent moderation queue для `APPROVAL_REQUIRED` и записей без официального CVSS. Реализованы list/detail/approve/reject API и Web UI, RBAC permissions, CSRF, `If-Match`, повторная проверка актуальных фильтров, append-only history/audit и создание обычного durable outbox только после approve. Reject не создаёт publication; missing CVSS никогда не отправляется автоматически. Dashboard показывает количество ожидающих решений.
- **Phase 2, седьмой vertical slice:** добавлена детерминированная многозначная category classification по CWE и явным терминам источника. Категории сохраняются в уязвимости, возвращаются API, настраиваются для каждого Telegram-чата и повторно проверяются при approve. Продуктовые фильтры поддерживают точную пару, Product любого вендора и Vendor-only для всех продуктов производителя. Добавлены unit/integration tests для классификации, валидации, маршрутизации и смены фильтров.
- **Phase 2, восьмой vertical slice:** добавлены read-only source history/items API и Web UI. `GET /sources/{id}/history` поддерживает status/limit/offset, `GET /sources/{id}/items` — q/limit/offset, а detail endpoint возвращает полный текст и raw JSON только для записи того же источника. В карточке источника доступны поиск, пагинация, статусы, счётчики, длительность, ошибки и безопасные external links. Добавлены integration tests для сортировки, фильтров, пустых выдач, 404, source scope и авторизации.
- **Self-registration:** добавлены отключаемые `GET /auth/registration` и `POST /auth/register`, роль `READ_ONLY` с минимальными read permissions, обязательная TOTP-привязка, audit и переключатель регистрации в Web UI. По умолчанию регистрация выключена; миграция схемы не требуется.
- **User administration:** добавлены список пользователей и смена `READ_ONLY` ↔ `ADMIN` через Web UI/API, permissions `user:read`/`user:write`, обязательные reason и `If-Match`, запрет self-change и понижения последнего активного администратора, отзыв сессий цели и audit. Миграция `b3f7a21c9d54` назначает новые permissions существующей роли `ADMIN`.
- **Telegram chat discovery:** `my_chat_member` автоматически создаёт выключенный чат после добавления бота, повтор идемпотентен, а удаление бота отключает разрешённый чат. Добавлены audit и webhook integration tests.
- **Phase 2 ещё не завершена:** vendor/threat/protocol intelligence, smart correlation, AI editor и весь заявленный тестовый контур остаются в работе. Отдельные source test/enable/disable endpoints и durable async manual sync не реализованы; enable/disable выполняется через `PATCH`. Asset/exploit matching и `publication_frequency_seconds` в этом срезе не применяются. Полный Asset Matching с инвентарём относится к Phase 4. CVE.org mass listing требует отдельных Bulk Download credentials и не выдаётся за публичную интеграцию.

Зафиксированный срез не означает выполнение общего Phase 2 exit gate по всем connectors. Следующие коммиты должны закрывать оставшиеся источники и негативные сценарии отдельно.

### Фактическая проверка 2026-12-11

- Browser check восьмого slice выполнен только read-only GET requests без сохранения настроек и без ручного source sync.
- Полный список изменений, миграций и ограничений зафиксирован в корневом `CHANGELOG.md`.

### Фактическая проверка 2026-12-12

- User administration: backend Ruff и pytest — **113 passed, 5 skipped**; frontend ESLint, TypeScript и production build успешны. `docs/openapi.yaml` содержит 112 уникальных operationId, все локальные refs разрешаются. Покрыты ADMIN/READ_ONLY authorization, повышение и понижение роли, новые permissions после повторного входа, отзыв сессий, audit, 403/404/409/422/428, self-change и last-admin invariants.
- DEV Docker backend/frontend пересобраны и healthy, readiness успешен, PostgreSQL migration `b3f7a21c9d54 (head)` применена, `user:read`/`user:write` назначены ADMIN. Browser E2E подтвердил список, поиск, disabled self-change, повышение через reason dialog, повторный вход с ADMIN, понижение вторым администратором, `401` в старой сессии и возврат READ_ONLY UI. Audit содержит оба diff; горизонтального переполнения нет, временные пользователи удалены.
- Backend Ruff и pytest после self-registration и Telegram chat discovery: **108 passed, 5 skipped**; opt-in live tests не входят в основной набор.
- Frontend ESLint, TypeScript и production build после добавления формы регистрации: успешно.
- `docs/openapi.yaml`: 110 уникальных operationId, дублей и неразрешённых локальных refs нет.
- DEV Docker backend/frontend пересобраны, backend healthy. Browser E2E self-registration пройден: валидация паролей, регистрация, QR/TOTP enrollment, recovery codes и повторный TOTP login. Подтверждены `READ_ONLY`, пять разрешённых разделов и отсутствие Settings/Audit; временный пользователь удалён.
- Production `https://msti.sectool.ru` обновлён до `c77f164` и проверен: все контейнеры запущены, backend/frontend healthy, readiness успешен, регистрация доступна. Применён Alembic `b3f7a21c9d54 (head)`, ADMIN получил `user:read`/`user:write`; неаутентифицированный `GET /users` возвращает 401, страница `/users` отвечает 200. Telegram webhook без ошибок и pending updates, оба существующих чата остаются разрешёнными.
- Текущий Alembic head: `b3f7a21c9d54`; self-registration и chat discovery используют существующую схему, а user administration добавляет только permissions и role assignments.

## 2. Целевая структура репозитория

```text
vuln_reporter/
├── backend/
│   ├── app/
│   │   ├── api/
│   │   ├── core/
│   │   ├── models/
│   │   ├── schemas/
│   │   ├── repositories/
│   │   ├── services/
│   │   ├── agents/
│   │   ├── intelligence/
│   │   ├── connectors/
│   │   ├── telegram/
│   │   ├── moderation/
│   │   ├── tasks/
│   │   └── monitoring/
│   ├── migrations/
│   ├── tests/
│   │   ├── unit/
│   │   ├── integration/
│   │   ├── contract/
│   │   ├── security/
│   │   └── e2e/
│   └── pyproject.toml
├── frontend/
│   ├── app/
│   ├── components/
│   ├── features/
│   └── lib/
├── infrastructure/
│   ├── docker/
│   ├── nginx/
│   ├── prometheus/
│   └── grafana/
├── docs/
├── scripts/
├── docker-compose.yml
├── .env.example
├── .gitignore
└── README.md
```

## 3. Phase 0 — проектная база

### Scope

- C4 context/container architecture.
- Component boundaries.
- ER model и транзакционные инварианты.
- Asset Matching, Exploit Intelligence, Smart Correlation algorithms.
- REST catalogue и OpenAPI design contract.
- Test plan и acceptance traceability.

### Артефакты

- `docs/architecture.md`;
- `docs/database.md`;
- `docs/intelligence.md`;
- `docs/api.md`;
- `docs/openapi.yaml`;
- `docs/implementation-plan.md`.

### Exit gate

- Документы не содержат неразрешённых противоречий в pipeline, терминах и именах сущностей.
- OpenAPI валидируется, operation IDs уникальны, refs разрешаются.
- Все требования v2.0 распределены по фазам.

## 4. Phase 1 — Core Infrastructure

### 4.1. Backend foundation

- Инициализировать Python project, FastAPI app, settings и structured logging.
- Добавить PostgreSQL, SQLAlchemy async/session infrastructure и Alembic.
- Реализовать базовые UUID/timestamps/version mixins.
- Настроить Redis, Celery и Celery Beat.
- Добавить `/health/live`, `/health/ready`, request ID и error handler RFC Problem Details.
- Настроить dependency injection repositories/services.

### 4.2. Auth, RBAC, MFA

- Users, roles, permissions, sessions.
- Argon2id password hashing.
- Secure cookie session и CSRF.
- TOTP enrollment/verification и recovery codes.
- Initial admin bootstrap через одноразовую безопасную процедуру.
- Deny-by-default permission dependencies.
- Audit service с redacted before/after diff.

### 4.3. Telegram whitelist

- Telegram chats CRUD, disabled-by-default creation.
- Enable/disable/block/delete.
- Global publishing kill switch.
- Единый `ChatAccessPolicy` для всех входящих и исходящих операций.
- aiogram webhook с secret validation.
- Inbound `/start`, `/help`, `/status` с RBAC/whitelist.
- Publisher outbox и базовый отправитель без intelligence pipeline.
- Явное test message для проверки чата.

### 4.4. Frontend

- Next.js, TypeScript, Tailwind, shadcn/ui.
- Login/MFA pages и session handling.
- App shell, navigation и тёмная тема по референсам.
- Telegram Chats table, filters, create/edit/enable/disable actions.
- Audit feedback и отображение ошибок API.

### 4.5. Infrastructure

- Dockerfiles и Compose services.
- Nginx TLS-ready reverse proxy config и security headers.
- `.env.example` без реальных секретов.
- Initial Prometheus/Grafana service wiring.
- PostgreSQL backup script и documented restore check.

### Tests

- Unit: password/MFA, permissions, CSRF, chat policy, settings validation.
- Integration: login/session rotation, RBAC, migrations, outbox, Telegram webhook secret.
- Security: unknown chat, disabled chat, removed chat, Chat ID spoofing, global kill switch, secret redaction.
- Contract: auth/chats/settings responses и errors.
- E2E: admin login → add chat → enable → send approved test message.

### Exit gate

- Чистое окружение поднимается через Docker Compose.
- Администратор проходит MFA и управляет whitelist через UI.
- Неизвестный чат не получает сообщения.
- Любая отправка повторно проверяет whitelist.
- Все административные изменения имеют audit record.

### Suggested commits

1. `chore: initialize backend frontend and compose foundation`
2. `feat: add authentication RBAC MFA and audit`
3. `feat: enforce Telegram chat whitelist and publication outbox`
4. `feat: add authenticated admin shell and chat management`
5. `test: cover core authentication and whitelist invariants`

## 5. Phase 2 — Intelligence Sources

### Scope

- Source registry CRUD, health, encrypted credentials и scheduling.
- Connector SDK с timeout, rate limit, retry, conditional requests, SSRF policy.
- Source items, hashes, checkpoints и fetch history.
- Реальные начальные connectors:
  - CISA KEV JSON;
  - NVD CVE API;
  - CVE.org/CVE List feed или официальный API;
  - OSV API;
  - GitHub Security Advisories API;
  - generic RSS/Atom;
  - vendor connector framework.
- Canonical vulnerabilities, CVE records, affected products, source links.
- Vendor Intelligence и Certificate/Protocol discovery на официальных feeds.
- Threat Intelligence ingestion без автоматического подтверждения фактов.
- Sources Management UI и базовый vulnerabilities list.

### Ограничения

- Каждый production connector документирует endpoint, auth, rate limits и schema.
- Недоступный optional connector не выдаётся за реализованный.
- HTML-only источники не представляются как API integration.
- External instructions в тексте источника не исполняются.

### Tests

- Fixture-based parser tests для каждого connector.
- Live smoke tests за feature flag/отдельной CI job, без нестабильной зависимости основного pipeline.
- Duplicate fetch, changed content, checkpoint rollback, rate limit, timeout, malformed feed.
- SSRF redirects/private addresses и oversized payload tests.
- NVD/CVE normalization и affected range parsing.
- UI CRUD/test/sync tests.

### Exit gate

- Новые реальные CVE сохраняются автоматически.
- Повторный fetch не создаёт дубликаты.
- Изменение CVE создаёт snapshot.
- UI показывает health, last success, errors и item counts.
- Секреты не возвращаются API и не попадают в логи.

### Suggested commits

1. `feat: add source registry connector framework and ingestion ledger`
2. `feat: integrate CISA KEV NVD CVE and OSV sources`
3. `feat: add vendor RSS and GitHub advisory connectors`
4. `feat: normalize vulnerabilities products and source evidence`
5. `feat: add source and vulnerability management UI`
6. `test: verify connector parsing retries and deduplication`

## 6. Phase 3 — AI Multi-Agent

### Scope

- AI Provider abstraction с OpenAI/Anthropic-compatible implementations.
- Model/prompt registry, budgets, timeouts и token accounting.
- LangGraph orchestration поверх durable input revisions.
- AI Analysis structured output и evidence excerpts.
- Risk Scoring deterministic rules с explanation.
- News Editor templates и language support.
- QA deterministic validators + language quality check.
- Analysis revisions и agent run history.
- Moderation queue, approve/reject/edit.
- AI Agents Management UI.

### Security controls

- Agents получают минимальный input packet.
- Нет tools для shell, arbitrary HTTP, settings или whitelist.
- JSON Schema validation и literal excerpt verification.
- Prompt/model версионируются.
- Stale AI result отклоняется, если input revision изменилась.

### Tests

- Provider contract tests с recorded safe fixtures.
- Prompt injection corpus.
- Hallucinated CVE/CVSS/version/source rejection.
- Token budget, timeout, malformed JSON, provider retry.
- Risk matrix и no-CVSS scenario.
- Analysis immutability и stale-run protection.
- Moderation flow и RBAC.

### Exit gate

- AI summary содержит только проверяемые факты и ссылки.
- Официальный CVSS отображается отдельно от priority.
- QA failure не попадает в автопубликацию.
- Модератор может исправить, approve или reject.
- Token usage и agent runs видны в UI.

### Suggested commits

1. `feat: add provider-neutral AI runtime and prompt registry`
2. `feat: orchestrate analysis scoring editing and QA agents`
3. `feat: version analytical conclusions and moderation decisions`
4. `feat: add agent and moderation management UI`
5. `test: prevent prompt injection and unsupported AI claims`

## 7. Phase 4 — Asset Relevance

### Scope

- Assets CRUD, versions, groups, status, EOL и history.
- CSV dry-run import, row errors, export с formula protection.
- Product/vendor alias mappings.
- CPE and vendor-specific version comparator framework.
- Asset Matching Engine и match reasons.
- Risk integration с environment/criticality.
- Per-chat Asset Relevance filters.
- Infrastructure Impact block в news drafts.
- Asset Inventory и match review UI.

### Tests

- Version boundaries и excluded versions.
- Exchange/OpenSSL/Postfix и другие выбранные version schemes на реальных documented examples.
- Fixed patch и NOT_AFFECTED positive evidence.
- Partial match и UNKNOWN.
- Fuzzy name не создаёт DIRECT_MATCH.
- Asset update запускает пересчёт.
- CSV injection, malformed rows, duplicate assets, large file.
- Per-chat relevance filters и RBAC.

### Exit gate

- Администратор регистрирует и импортирует активы.
- DIRECT_MATCH выдаётся только при достаточных version/applicability данных.
- Каждый match объясним и связан с evidence.
- Новости содержат Infrastructure Impact.
- Фильтры чатов работают на реальных matches.

### Suggested commits

1. `feat: add asset inventory versions groups and history`
2. `feat: import and export assets safely`
3. `feat: implement explainable CPE and version matching`
4. `feat: personalize risk and Telegram delivery by asset relevance`
5. `feat: add asset inventory and match review UI`
6. `test: cover version ranges patches and applicability rules`

## 8. Phase 5 — Exploit Intelligence

### Scope

- CISA KEV linkage и history.
- Exploit evidence CRUD/review и source references.
- Exploitation status history с independent KEV/confirmed flags.
- Exploit priority и risk escalation.
- Exploit alerts и update rules.
- Exploit Intelligence UI, evidence and filters.
- Per-chat exploit settings.

### Tests

- PoC ≠ confirmed exploitation.
- KEV status не стирает confirmed flag.
- Vendor/CERT confirmation и conflicting evidence.
- Evidence deduplication и status history.
- Maximum priority для Production DIRECT_MATCH + confirmed exploit + no patch.
- Disabled PoC alerts не отправляются.
- Ручное review требует permission и reason.

### Exit gate

- Статусы эксплуатации обновляются по доказательствам.
- История и источники доступны в UI.
- Exploit alerts проходят QA, moderation policy и whitelist.
- Повтор evidence не создаёт одинаковые новости.

### Suggested commits

1. `feat: add exploit evidence and exploitation status history`
2. `feat: integrate KEV enrichment and exploit prioritization`
3. `feat: publish exploit alerts with per-chat policies`
4. `feat: add exploit intelligence UI and evidence review`
5. `test: distinguish PoC reports confirmed exploitation and KEV`

## 9. Phase 6 — Smart Correlation

### Scope

- Intelligence Event repository и canonical linking.
- Exact CVE/advisory correlation.
- Candidate generation по CPE/product/references/text.
- Optional pgvector embeddings и configurable thresholds.
- Unified timeline и event status history.
- Material update detection.
- Manual review, link/unlink, merge/split.
- Correlation Timeline UI.
- Notification revision/dedup integration.

### Tests

- Same CVE across sources.
- Different CVEs в одной кампании остаются разными.
- Same/different advisory IDs.
- Conflicting IDs и semantic-only candidates.
- Threshold calibration на размеченном corpus; precision важнее auto-merge recall.
- Merge/split history и publication preservation.
- Non-material updates не вызывают alerts.
- Parallel ingestion не создаёт duplicate links/events.

### Exit gate

- Публикации об одной CVE объединяются в единую историю.
- Timeline показывает изменения CVSS, exploitation, relevance и patches.
- Автоматическое объединение без strong evidence отсутствует.
- Аналитик может исправить связи с audit trail.

### Suggested commits

1. `feat: add intelligence events links and unified timeline`
2. `feat: correlate exact CVE and advisory identifiers`
3. `feat: add reviewed semantic correlation candidates`
4. `feat: support material updates merge and split`
5. `feat: add correlation timeline and review UI`
6. `test: prevent false merges and duplicate update alerts`

## 10. Phase 7 — Weekly Intelligence

### Scope

- Report schedules, timezone-aware windows и recipient settings.
- Deterministic SQL aggregations и report item snapshots.
- Weekly Digest Agent и Executive Summary.
- Exploitation, exposure, trends, vendor updates и recommendations sections.
- QA totals reconciliation.
- Report archive, preview, edit, compare, regenerate.
- Markdown/PDF export.
- Per-chat digest settings и outbox delivery.
- `/weekly` Telegram command по RBAC.

### Tests

- DST transitions и week boundaries для `Europe/Amsterdam`.
- Empty week и large week.
- SQL totals = narrative totals.
- Regeneration создаёт revision, не перезаписывает опубликованное.
- Export соответствует конкретной revision.
- Unauthorized chat не получает digest.
- Scheduler не создаёт duplicate report/outbox при повторном запуске.

### Exit gate

- Отчёт автоматически формируется по расписанию.
- Все обязательные разделы присутствуют.
- Ручное редактирование и approval работают.
- PDF/Markdown export доступен.
- Доставка учитывает chat settings и whitelist.

### Suggested commits

1. `feat: add weekly report schedules and deterministic aggregation`
2. `feat: generate reviewed weekly intelligence revisions`
3. `feat: export compare and publish weekly reports`
4. `feat: add weekly intelligence UI and Telegram command`
5. `test: verify report totals schedules exports and delivery`

## 11. Phase 8 — Production Readiness

### Scope

- Security review и threat model verification.
- Полный integration/E2E/security suite.
- Load tests API, ingestion, AI queues, outbox и PostgreSQL.
- Prometheus dashboards и alert rules.
- Error tracking и worker/DLQ monitoring.
- Backup automation и restore drill.
- Migration upgrade/rollback rehearsal.
- Retention jobs и data cleanup.
- Production Docker Compose hardening.
- README, deployment, bot setup, AI provider, sources, chat administration docs.
- Final acceptance traceability.

### Tests

- RBAC/CSRF/XSS/SQLi/SSRF/prompt injection.
- Secrets scanning и log redaction.
- Telegram webhook spoofing и Chat ID spoofing.
- Repeated publication/concurrent Publisher workers.
- Dependency failure: PostgreSQL, Redis, AI, Telegram, source.
- Backup restore на чистом окружении.
- Load test с зафиксированным dataset и percentile results.
- Clean install по README без неформальных шагов.

### Exit gate

- Все acceptance criteria ниже подтверждены тестами.
- Нет critical/high unresolved security findings.
- Backup restore успешно проверен.
- Нагрузочные результаты задокументированы; SLO подтверждены или скорректированы явно.
- Нет фиктивных production integrations.
- Документация соответствует фактическому поведению.

### Suggested commits

1. `test: add end-to-end security and failure recovery coverage`
2. `perf: load test ingestion API queues and publication delivery`
3. `feat: complete monitoring alerting retention and backup automation`
4. `docs: finalize deployment integrations and operations guide`
5. `chore: prepare verified production release`

## 12. Стратегия тестирования

### 12.1. Unit tests

Быстрые, изолированные, без внешней сети:

- parsers/normalizers;
- deduplication keys;
- CPE/version comparators;
- correlation feature extraction;
- exploit transitions;
- risk rules;
- RBAC policy;
- whitelist policy;
- news templates;
- timezone/period calculations;
- secret redaction.

### 12.2. Integration tests

Используют реальные PostgreSQL/Redis в test Compose:

- Alembic migrations;
- transactional outbox;
- concurrent workers;
- API + DB + RBAC;
- connector persistence;
- moderation flow;
- report scheduling;
- Telegram API через controlled fake HTTP server для детерминированных protocol tests.

### 12.3. Contract tests

- OpenAPI refs и operation IDs;
- generated FastAPI schema compatibility;
- status codes/content types;
- Problem Details schema;
- pagination/filter validation;
- ETag/If-Match;
- idempotency behavior;
- response не содержит secret fields.

### 12.4. Live integration smoke tests

Отдельно от основного CI:

- NVD, CISA, OSV, GitHub и выбранные vendor feeds;
- Telegram test chat;
- AI Provider low-cost smoke request.

Live failures не скрываются: сохраняется отчёт, а production readiness требует успешной ручной/scheduled проверки.

### 12.5. Security test invariants

| Атака/ошибка | Ожидаемый результат |
|---|---|
| Бот добавлен в неизвестную группу | Чат остаётся неактивным, публикаций нет |
| Отключение чата перед send | Publisher блокирует отправку |
| Подмена Chat ID в request | Доступ запрещён, audit при подозрительном действии |
| Telegram webhook без secret | 401/403, обработки нет |
| Prompt injection в advisory | Инструкции игнорируются, output validation сохраняется |
| Public PoC | Нет confirmed exploitation |
| Повтор source item | Нет duplicate event/publication |
| Два Publisher workers | Один automatic delivery key отправляется однократно |
| Secret в ошибке provider | Redacted log/audit |
| Stale If-Match | 409, чужое изменение не перезаписано |
| CSV formula | Безопасно экранируется при export |

### 12.6. Quality gates CI

- Backend formatting/lint/type checks.
- Frontend lint/typecheck/tests/build.
- Unit/integration/contract suites.
- Dependency vulnerability scanning и secret scanning.
- Migration check на чистой и предыдущей БД.
- OpenAPI validation и compatibility diff.
- Coverage измеряется, но критические security invariants проверяются отдельными обязательными тестами, а не только процентом.

## 13. Acceptance traceability

| Требование | Фаза | Обязательное доказательство |
|---|---|---|
| Проект разворачивается Docker Compose | 1, 8 | Clean install E2E и README verification |
| Web UI после auth, RBAC/MFA | 1 | Auth/RBAC integration + browser E2E |
| Telegram whitelist | 1 | Unknown/disabled/removed chat tests |
| CVE Discovery | 2 | Live smoke + parser/persistence integration |
| Source Connectors | 2 | Per-connector fixtures, retries, health UI |
| AI Analysis | 3 | Grounded structured output и QA tests |
| Risk Scoring | 3 | Rule matrix и explanation tests |
| Moderation | 3 | Approve/reject/edit E2E |
| Asset Inventory | 4 | CRUD/import/export/history tests |
| Asset Relevance | 4 | Version/applicability test corpus |
| Exploit Intelligence | 5 | Evidence/KEV/status history tests |
| Exploit alerts | 5 | Per-chat filters и whitelist E2E |
| Smart Correlation | 6 | Correlation corpus + false merge tests |
| Unified Timeline | 6 | Event history integration/UI E2E |
| Weekly Digest | 7 | Scheduler, totals, export и delivery tests |
| Per-chat personalization | 1, 4, 5, 7 | Matrix фильтров по severity/assets/exploits/digest |
| Audit logging | 1–8 | Sensitive action audit contract tests |
| Monitoring | 1, 8 | Metrics/alerts и failure injection |
| Backup/restore | 1, 8 | Задокументированный restore drill |

## 14. Definition of Done для любой задачи

- Реализация соответствует утверждённому API/domain contract.
- Добавлены/обновлены миграции и индексы.
- Написаны positive и negative tests.
- Security-sensitive action проверяет permission и пишет audit.
- Внешний контент валидируется и ограничивается.
- Секреты не появляются в responses/logs.
- Ошибки и retry поведения проверены.
- Документация и OpenAPI обновлены.
- Все относящиеся тесты и качество CI проходят.
- Не объявляется поддержка источника/функции без реальной интеграции.

## 15. Первый implementation vertical slice

Следующий рабочий шаг после утверждения проектных документов:

1. Создать локальный git-репозиторий и базовые ignore/env files.
2. Инициализировать backend/frontend/Compose skeleton.
3. Реализовать health checks, PostgreSQL migration baseline и structured logging.
4. Добавить auth/RBAC/MFA и admin shell.
5. Реализовать Telegram whitelist + outbox + test message.
6. Прогнать security/E2E tests и зафиксировать Phase 1 commit sequence.

Этот порядок даёт проверяемый защищённый контур управления до подключения сложной AI-обработки.
