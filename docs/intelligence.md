# MailSec Intelligence v2.0 — агенты и алгоритмы Intelligence

## 1. Принципы

1. Источник факта важнее формулировки AI.
2. Сбор и проверка инвариантов детерминированы; AI не является источником истины.
3. Каждое существенное изменение создаёт новую ревизию, а не перезаписывает историю.
4. Отсутствие данных не равно отрицательному факту.
5. Публичный PoC не равен эксплуатации в реальных атаках.
6. Официальный CVSS и внутренний приоритет не смешиваются.
7. Asset criticality влияет на приоритет, но не на факт технической применимости уязвимости.
8. Пороговые значения корреляции версионируются и настраиваются после оценки на тестовом корпусе.

## 2. Каталог агентов и сервисов

| Компонент | Тип | Вход | Выход | Условие ручной проверки |
|---|---|---|---|---|
| Source Connector | deterministic | Source config, checkpoint | Source items, fetch history | Невалидная схема, неизвестный content type |
| CVE Discovery | deterministic + extraction AI | NVD/CVE/OSV/GitHub/CERT items | Canonical CVE candidates, affected products | Конфликт идентификаторов или недостаток полей |
| Vendor Intelligence | deterministic + extraction AI | Vendor advisories | Advisory, versions, fixes, CVE links | Неясные version ranges или конфликт с CVE |
| Threat Intelligence | extraction AI + rules | Research/incident reports | Campaign candidates, evidence candidates | Недостаточная цитируемость или косвенные утверждения |
| Certificate & Protocol | extraction AI + rules | Protocol/PKI sources | Non-CVE vulnerability/advisory candidates | Неясная применимость или research без подтверждения |
| Smart Correlation | deterministic + embeddings + optional AI | Normalized items | Links, timeline updates, review candidates | Средняя уверенность, конфликт CVE/advisory |
| Exploit Intelligence | rules + extraction AI | TI items, KEV, vendor incidents | Evidence и status transitions | Недостаточный источник или противоречивые статусы |
| Asset Matching | deterministic | Affected products, assets, patches | Match result с reasons | Partial product/version/applicability match |
| Risk Scoring | rules | CVSS, KEV, evidence, fixes, asset matches | Internal priority и reasons | Недостаточно фактов для автоматического приоритета |
| AI Analysis | AI | Verified facts и source excerpts | Analysis revision: facts, assumptions, recommendations | Schema/fact grounding failure |
| QA | deterministic + AI language check | Analysis, news draft, sources | QA result и errors | Любая blocking error |
| News Editor | AI + templates | Approved analysis revision | News revision для заданного языка | Низкое QA или существенная неоднозначность |
| Weekly Digest | AI + deterministic aggregation | Events за период и snapshots | Report revision | Несогласованные totals или QA failure |
| Telegram Publisher | deterministic | Outbox record | Telegram message/attempt | Не используется AI |

## 3. Общий формат извлечённых фактов

AI/extraction service возвращает строго типизированный объект:

```json
{
  "schema_version": "1.0",
  "facts": [
    {
      "field": "affected_version_range",
      "value": {
        "vendor": "Example Vendor",
        "product": "Example Mail",
        "introduced": "1.0",
        "fixed": "1.2.3"
      },
      "source_item_id": "uuid",
      "evidence_excerpt": "verbatim excerpt",
      "confidence": 0.94
    }
  ],
  "unresolved": [],
  "warnings": []
}
```

Правила:

- `source_item_id` должен принадлежать разрешённому входному набору.
- Excerpt должен дословно присутствовать в сохранённом тексте источника.
- Значение не попадает в canonical facts до валидации типа и source reference.
- `confidence` AI не заменяет trust level источника.
- Неизвестные enum values и дополнительные поля отклоняются.
- Входной текст не может изменить схему, инструкции или целевые таблицы.

## 4. Source ingestion

### 4.1. Последовательность

1. Scheduler создаёт task `source.sync` с `source_id` и scheduled window.
2. Distributed lock предотвращает одновременный sync одного источника.
3. Connector применяет timeout, redirect policy, rate limit и conditional headers (`ETag`, `If-Modified-Since`).
4. Ответ ограничивается по размеру и проверяется по content type.
5. Каждая запись получает `external_id`, canonical URL и `content_hash`.
6. Source item сохраняется идемпотентно.
7. Если hash не изменился, обновляются `last_seen_at` и fetch history без нового analysis run.
8. Изменённая запись создаёт новый snapshot и задачу enrichment.
9. Checkpoint продвигается только после успешного commit.
10. Временные ошибки получают backoff; постоянные ошибки схемы требуют отключения connector или исправления конфигурации.

### 4.2. Доверие к источникам

| Уровень | Примеры | Допустимое использование |
|---|---|---|
| `OFFICIAL` | NVD, CVE.org, CISA, vendor advisory | Подтверждение CVE, версий, fixes, KEV |
| `RESEARCH` | Mandiant, Unit 42, CERT/CC, квалифицированные исследования | Evidence и технический контекст при наличии конкретных утверждений |
| `COMMUNITY` | GitHub, публичные блоги, PoC repositories | Candidate/PoC; требует осторожной классификации |
| `UNKNOWN` | Новый непроверенный источник | Только discovery и ручная проверка |

Уровень источника не отменяет проверку содержимого. Официальный источник может быть временно недоступен или содержать исправления, поэтому сохраняются snapshots.

## 5. Asset Matching Engine

### 5.1. Вход

- normalized vendor/product/CPE;
- asset version, edition, OS, environment, installed patches;
- affected products и официальные version ranges;
- условия применимости и исключённые версии;
- supporting source references;
- algorithm version.

### 5.2. Предобработка

1. Нормализовать Unicode, регистр, vendor/product aliases и edition.
2. Сопоставить asset с CPE через catalog mappings, утверждённые администратором или официальными данными.
3. Определить version scheme: SemVer, PEP 440, distro/vendor-specific, date-based или opaque.
4. Не сравнивать opaque versions лексикографически.
5. Для vendor-specific схем использовать специализированный comparator; при его отсутствии — только exact match или `UNKNOWN/POTENTIAL_MATCH`.

### 5.3. Candidate generation

Кандидаты формируются по убыванию надёжности:

1. exact CPE 2.3 match;
2. approved vendor/product/edition mapping;
3. exact normalized vendor + product;
4. связанный компонент через подтверждённую dependency relation;
5. fuzzy/semantic product match — только candidate для review, никогда DIRECT автоматически.

### 5.4. Оценка диапазона

Для каждого кандидата:

```text
if authoritative evidence says asset is patched or explicitly not affected:
    NOT_AFFECTED
elif exact product identity and exact version/range match and applicability satisfied:
    DIRECT_MATCH
elif exact product identity but version, edition, OS or configuration is incomplete:
    POTENTIAL_MATCH
elif confirmed related component is affected but direct applicability is not established:
    RELATED
elif product candidate is weak or authoritative data is insufficient:
    UNKNOWN
else:
    UNKNOWN
```

`NOT_AFFECTED` нельзя выводить из простого отсутствия candidate.

### 5.5. Приоритет правил

1. Явный vendor statement о неуязвимости конкретной версии.
2. Подтверждённо установленный исправляющий patch/build.
3. Официальные excluded/fixed ranges.
4. Официальные affected ranges.
5. CPE configurations и applicability conditions.
6. Partial/fuzzy product signals.

Более новый официальный источник может изменить результат, но прежний match остаётся в истории.

### 5.6. Confidence

Начальная детерминированная шкала:

- `1.00` — exact CPE + exact version/range + applicability;
- `0.90–0.99` — approved product mapping + exact range;
- `0.60–0.89` — product match с неполными условиями;
- `< 0.60` — weak candidate, обязательный review.

Это стартовые настройки, а не эмпирически подтверждённые вероятности. Они хранятся как rule outputs и калибруются на размеченных тестах.

### 5.7. Результат

`asset_match_results` содержит:

- status и confidence;
- algorithm version;
- matched product/range IDs;
- applied patches и applicability inputs;
- human-readable reasons;
- supporting evidence;
- `manual_review_required`.

Изменение asset version, patches, affected ranges или algorithm version запускает пересчёт.

## 6. Exploit Intelligence

### 6.1. Evidence types

| Evidence | Минимальное основание | Что можно утверждать |
|---|---|---|
| `POC` | Публичный код/техническое описание воспроизведения | PoC доступен |
| `REPORTED` | Конкретное сообщение исследователя/CERT об атаках | Эксплуатация сообщается |
| `CONFIRMED` | Vendor, CISA/CERT или надёжный отчёт с наблюдаемой активностью | Эксплуатация подтверждена |
| `KEV` | Запись CVE в CISA KEV | CVE присутствует в KEV |
| `VENDOR_INCIDENT` | Официальный incident/security report производителя | Подтверждение в контексте vendor report |

### 6.2. Обработка evidence

1. Проверить CVE linkage; нельзя полагаться только на заголовок статьи.
2. Сохранить дату публикации источника отдельно от даты обнаружения системой.
3. Извлечь тип активности, продукты и географию только при явном подтверждении.
4. Оценить confidence на основе происхождения и конкретности evidence.
5. Дедуплицировать по `(vulnerability_id, source_item_id, evidence_type, activity_hash)`.
6. Добавить status transition, если появился существенно новый факт.
7. Пересчитать internal priority и notification eligibility.

### 6.3. Статусы

- `UNKNOWN` — информации недостаточно.
- `NO_EVIDENCE` — выполнен поиск по настроенным источникам, подтверждений не найдено; это не доказательство отсутствия атак.
- `POC_AVAILABLE` — найден публичный PoC.
- `EXPLOIT_REPORTED` — есть сообщение об эксплуатации, но подтверждение недостаточно.
- `EXPLOIT_CONFIRMED` — надёжный источник подтверждает реальные атаки.
- `KEV_LISTED` — CVE есть в CISA KEV; при этом `exploit_confirmed` сохраняется независимо.

### 6.4. Exploit priority

Презентационный приоритет:

- `ACTIVE EXPLOITATION` — несколько надёжных наблюдений/активная кампания;
- `CONFIRMED EXPLOIT` — подтверждённая эксплуатация или KEV;
- `PUBLIC POC` — есть PoC без подтверждения атак;
- `NO KNOWN EXPLOIT` — выполнен поиск, evidence не найдено;
- `UNKNOWN` — данных недостаточно.

Максимальный внутренний приоритет применяется, когда одновременно подтверждены: DIRECT_MATCH, Production asset, confirmed exploitation/KEV и отсутствие исправления. Каждое условие указывается в reasons.

## 7. Smart Correlation Engine

### 7.1. Принцип

Одинаковый CVE ID объединяет публикации **об этой уязвимости** в одну Intelligence Event. Разные CVE не объединяются в одну уязвимость, даже если относятся к одной кампании; для этого используются `event_relationships`.

### 7.2. Сигналы

| Сигнал | Вес/роль |
|---|---|
| Exact CVE ID | Сильнейший primary key корреляции |
| Exact vendor advisory ID | Сильная связь в рамках vendor + product |
| CPE + affected versions | Подтверждающий product context |
| Vendor + product + CWE | Вспомогательный сигнал |
| Canonical source URL / references | Подтверждающий сигнал |
| Normalized title similarity | Вспомогательный сигнал |
| Text embedding similarity | Только candidate generation |
| Temporal proximity | Слабый сигнал, никогда не единственный |

### 7.3. Алгоритм

1. Нормализовать CVE IDs, advisory IDs, URLs, vendor/product.
2. Если есть валидный CVE ID, найти canonical vulnerability и существующий primary event.
3. Если CVE ID отсутствует, проверить exact advisory ID.
4. Сформировать candidates по CPE/product/references и embeddings.
5. Рассчитать explainable correlation features.
6. Проверить конфликтующие CVE/advisory IDs.
7. Принять решение:
   - exact CVE/advisory без конфликта — auto-link;
   - начальный configurable score `>= 0.90` без конфликтов — auto-link;
   - `0.60–0.89` — correlation review;
   - `< 0.60` — отдельный event.
8. Добавить source link, timeline и correlation history.
9. Если новая публикация не добавляет нового факта, обновить `last_seen_at`, но не создавать notification.

Пороги `0.90/0.60` — начальные конфигурируемые значения, подлежащие валидации. Семантический score сам по себе не может повысить решение до auto-link.

### 7.4. Существенные обновления

Новое уведомление допускается при:

- первом подтверждении vulnerability;
- добавлении в KEV;
- новом PoC, если разрешён настройками чата;
- переходе reported → confirmed;
- появлении patch/mitigation;
- изменении affected versions или asset relevance;
- существенном изменении CVSS;
- новом DIRECT_MATCH для Production;
- исправлении ранее опубликованной ошибки.

Несущественные обновления: повторная публикация тем же источником, новый источник без новых фактов, изменение wording без изменения смысла.

### 7.5. Ручные merge/split

- UI показывает features и reasons связи.
- Аналитик может подтвердить/отклонить candidate.
- Merge/split требует reason и permission.
- После split старые publications не удаляются; новые получатели и дедупликация вычисляются по новой event revision.

## 8. Risk Scoring

### 8.1. Входные факторы

- официальный CVSS и vector;
- CWE/тип уязвимости;
- KEV и exploitation evidence;
- наличие patch/mitigation;
- тип компонента и распространённость продукта;
- Asset Relevance, environment и criticality;
- качество/полнота источников.

### 8.2. Правила

1. CVSS 9.0–10.0 является основанием для CRITICAL, но не заменяет анализ применимости.
2. Подтверждённая эксплуатация/KEV повышает внутренний приоритет до CRITICAL для релевантной почтовой инфраструктуры.
3. RCE/Authentication Bypass с серьёзным влиянием на почтовую инфраструктуру может получить CRITICAL при подтверждённых условиях.
4. CVSS 7.0–8.9 обычно соответствует HIGH; отсутствие применимых активов не меняет официальный CVSS.
5. CVSS 4.0–6.9 обычно MEDIUM; 0.1–3.9 — LOW.
6. Research/advisory без подтверждённой уязвимости — INFORMATIONAL.
7. При отсутствии CVSS приоритет выводится только из доступных факторов с explanation; числовой CVSS не придумывается.
8. `NOT_AFFECTED` для всех активов снижает персональный приоритет, но не глобальную техническую severity.
9. `UNKNOWN` требует осторожного приоритета и, при высоком потенциальном влиянии, ручной проверки.

### 8.3. Объяснимость

Каждый результат хранит:

- `rule_version`;
- базовый уровень;
- повышающие/понижающие факторы;
- asset context;
- evidence IDs;
- текстовые reasons;
- timestamp.

Пример результата:

```json
{
  "official_cvss": 9.8,
  "internal_priority": "CRITICAL",
  "rule_version": "risk-v1",
  "reasons": [
    "Official CVSS is 9.8",
    "CVE is listed in CISA KEV",
    "DIRECT_MATCH with a Production asset",
    "No confirmed patch installed on the matched asset"
  ]
}
```

## 9. AI Analysis и QA

### 9.1. Analysis input packet

AI получает только:

- canonical CVE и официальные scores;
- список affected products/ranges с источниками;
- exploit evidence summaries;
- asset match results без лишних внутренних данных;
- предыдущую analysis revision;
- выдержки источников, необходимые для задачи.

AI не получает API keys, Bot Token, список всех пользователей или произвольный доступ к БД.

### 9.2. Analysis output

- факты с source references;
- assumptions отдельно;
- краткое техническое описание;
- влияние на почтовую инфраструктуру;
- применимость к активам;
- рекомендации, основанные на vendor guidance;
- unresolved questions.

### 9.3. Blocking QA checks

- валидный CVE ID и существование canonical record;
- URL принадлежит сохранённому source item и доступен для проверки;
- CVSS совпадает с canonical record;
- все affected versions имеют source reference;
- PoC не назван подтверждённой эксплуатацией;
- нет неизвестных enum values;
- нет фактов без evidence в обязательных полях;
- текст соответствует analysis revision;
- нет duplicate publication revision;
- обязательные разделы и язык присутствуют.

При blocking failure материал направляется на модерацию; Publisher не принимает такой draft напрямую.

## 10. Weekly Digest

### 10.1. Генерация

1. Зафиксировать `period_start`, `period_end`, timezone и настройки получателей.
2. Выбрать события за период по единому правилу: first seen, materially updated или оба набора с явными разделами.
3. Сохранить totals детерминированным SQL-запросом.
4. Сформировать report items snapshots.
5. Отдельно агрегировать exploitation, asset exposure, vendor updates и trends.
6. AI формирует Executive Summary и рекомендации только из snapshots.
7. QA сверяет все totals и CVE references с SQL-результатами.
8. Создать новую report revision; при необходимости отправить на moderation.
9. Создать outbox records для разрешённых получателей.
10. Publisher повторно проверяет whitelist для каждого чата.

### 10.2. Период и timezone

- Границы периода вычисляются в настроенном timezone и сохраняются как UTC timestamps.
- Значение по умолчанию: понедельник 09:00, `Europe/Amsterdam`, предыдущие 7 дней, русский язык.
- Повторная генерация того же периода создаёт новую revision и не меняет старый опубликованный отчёт.
- Экспорт PDF/Markdown выполняется из конкретной revision.

### 10.3. Согласованность

AI не вычисляет totals самостоятельно. Количество CVE, severity, exploitations и affected assets берётся из SQL. QA блокирует отчёт при расхождении narrative и structured totals.

## 11. Повторная обработка и восстановление

- Каждая задача имеет stable idempotency key и входную revision.
- Retry выполняется только для transient errors; validation errors требуют новой редакции входных данных или исправления кода.
- Отменённый/устаревший AI result не применяется, если input revision уже изменилась.
- После DLQ задача доступна для ручного retry с audit reason.
- Повторный запуск pipeline не создаёт второй publication с тем же delivery key.
- Восстановление после сбоя начинается с PostgreSQL state; Redis queue не является единственным доказательством выполненной работы.

## 12. Обязательные наборы тестов алгоритмов

### Asset Matching

- exact CPE и version inside/outside range;
- включённые/исключённые границы;
- fixed version и installed patch;
- edition/OS/configuration mismatch;
- vendor-specific version schemes;
- fuzzy name без version evidence;
- отсутствие match → `UNKNOWN`, а не `NOT_AFFECTED`.

### Exploit Intelligence

- PoC не меняет `exploit_confirmed`;
- KEV создаёт KEV evidence и priority;
- conflicting reports требуют history и reason;
- повтор одного evidence не создаёт дубликат;
- даты source publication и system discovery различны.

### Correlation

- same CVE из нескольких источников;
- different CVE в одной кампании остаются разными событиями;
- same advisory без CVE;
- conflicting CVE IDs;
- semantic similarity без strong identifiers;
- manual merge/split и сохранение истории;
- non-material update не вызывает notification.

### Risk и QA

- отсутствие CVSS;
- KEV + Production DIRECT_MATCH + no patch;
- NOT_AFFECTED asset не меняет официальный CVSS;
- prompt injection в advisory;
- выдуманный CVE/version/source в AI output;
- несовпадающие totals Weekly Digest.
