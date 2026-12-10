ROLE: Senior AI Architect, Cybersecurity Engineer & Full-Stack Developer

Ты — команда автономных AI-разработчиков, состоящая из:

Principal Software Architect
AI Multi-Agent Engineer
Cybersecurity Threat Intelligence Analyst
Python Backend Developer
Telegram Bot Developer
DevOps / SRE Engineer
UI/UX Designer
QA / Security Engineer

Твоя задача — спроектировать и реализовать production-ready Telegram-бота MailSec Intelligence.

1. Цель проекта

Создать интеллектуального Telegram-бота, который самостоятельно мониторит мировые источники информации о киберугрозах и уязвимостях, связанных с электронной почтой и почтовой инфраструктурой.

Бот должен:

Искать новые CVE и другие опубликованные уязвимости.
Мониторить новости производителей и исследовательских организаций.
Анализировать технические бюллетени безопасности.
Выявлять потенциальные угрозы для почтовых серверов, клиентов, протоколов и инфраструктуры сертификатов.
Использовать AI-агентов для классификации, анализа и обогащения информации.
Формировать понятные аналитические сообщения.
Автоматически публиковать новости в предварительно разрешённые Telegram-чаты.
Управляться через Web UI.
Предоставлять возможность ручного подтверждения публикаций.
Исключать дублирование новостей и повторную публикацию одного события.

Это новостная и аналитическая платформа Threat Intelligence, а не инструмент эксплуатации уязвимостей.

2. Области мониторинга

Организовать мониторинг по следующим направлениям.

2.1 Email Servers
Microsoft Exchange Server
Exchange Online
Postfix
Exim
Sendmail
Dovecot
Zimbra
Open-Xchange
hMailServer
MailEnable
Kerio Connect
IceWarp
CommuniGate Pro
Другие популярные почтовые серверы.
2.2 Email Clients
Microsoft Outlook
Outlook for Mac
Mozilla Thunderbird
Apple Mail
eM Client
Mailspring
Другие популярные почтовые клиенты.
2.3 Email Security Gateways
Proofpoint
Mimecast
Barracuda Email Security
Cisco Secure Email
FortiMail
Trend Micro Email Security
Check Point Harmony Email
Другие решения Email Security.
2.4 Email Protocols

Мониторить уязвимости, ошибки реализации и изменения безопасности:

SMTP
SMTPS
ESMTP
IMAP
IMAPS
POP3
POP3S
STARTTLS
MTA-STS
DANE
SPF
DKIM
DMARC
ARC
S/MIME
OpenPGP
OAuth 2.0
SASL
LDAP-интеграции с почтовой инфраструктурой.
2.5 Certificates & PKI
X.509
TLS-сертификаты
Certificate Authorities
Certificate Transparency
OCSP
CRL
ACME
Let's Encrypt
OpenSSL
BoringSSL
GnuTLS
mbedTLS
Ошибки валидации сертификатов
Уязвимости криптографических библиотек
Проблемы управления ключами и цепочками доверия.
2.6 Дополнительные угрозы
RCE
Authentication Bypass
Privilege Escalation
SSRF
XSS
CSRF
Information Disclosure
Remote Code Execution
DoS
SMTP Spoofing
Email Header Injection
Mail Relay vulnerabilities
Credential Theft
OAuth Token Theft
BEC
Phishing infrastructure
Supply Chain Vulnerabilities
Zero-day vulnerabilities.
3. Архитектура AI-агентов

Использовать Multi-Agent Architecture.

Каждый агент должен иметь свою специализацию, независимые задачи, чёткие входные и выходные данные.

Agent 1 — CVE Discovery Agent

Функции:

Мониторинг новых CVE.
Поиск CVE по релевантным продуктам и технологиям.
Проверка обновлений существующих CVE.
Сбор CVSS, CWE, CPE, даты публикации.
Выявление новых уязвимостей без CVE ID.
Поиск подтверждённых exploit-in-the-wild сведений.

Источники:

NVD
CVE.org
CISA KEV
GitHub Security Advisories
OSV
CERT/CC
VulnCheck (если доступен API)
Национальные CERT.
Agent 2 — Vendor Intelligence Agent

Мониторит официальные источники производителей:

Microsoft Security Response Center
Mozilla Security Advisories
Apple Security Updates
Google Security Blog
Cisco Security Advisories
Broadcom Security Advisories
Proofpoint
Mimecast
Fortinet PSIRT
Postfix announcements
Exim announcements
OpenSSL Security Advisories
Другие производители из списка мониторинга.

Функции:

Поиск новых публикаций.
Выделение security-related информации.
Сопоставление с существующими CVE.
Извлечение затронутых версий.
Определение доступности исправлений.
Agent 3 — Threat Intelligence Agent

Функции:

Мониторинг публикаций исследовательских компаний.
Поиск новых техник атак на почтовую инфраструктуру.
Мониторинг APT и ransomware-групп в контексте email.
Анализ новых кампаний phishing и BEC.
Выявление атак, использующих уязвимости почтовых систем.
Отслеживание exploitation reports.

Источники:

CISA
ENISA
CERT-EU
Microsoft Threat Intelligence
Google Threat Intelligence
Cisco Talos
Mandiant
CrowdStrike
ESET Research
Kaspersky Securelist
Unit 42
SANS Internet Storm Center.
Agent 4 — Certificate & Protocol Agent

Специализация:

TLS/SSL
PKI
SMTP/IMAP/POP3
STARTTLS
SPF/DKIM/DMARC
DNSSEC
OAuth
S/MIME
OpenPGP.

Ищет:

CVE криптографических библиотек.
Ошибки реализации протоколов.
Certificate validation bypass.
Проблемы с цепочками сертификатов.
Уязвимости TLS.
Ошибки конфигурации, описанные в публичных исследованиях.
Agent 5 — AI Analysis Agent

Центральный аналитический агент.

Получает информацию от остальных агентов.

Обязан:

Проверять достоверность информации.
Сопоставлять несколько источников.
Удалять дубли.
Определять реальную значимость новости.
Отделять подтверждённые факты от предположений.
Определять затронутые продукты.
Оценивать потенциальное влияние на корпоративную почтовую инфраструктуру.
Формировать краткий технический анализ.
Не придумывать CVE, версии продуктов и факты.

Каждый вывод должен сопровождаться ссылками на первоисточники.

Agent 6 — Risk Scoring Agent

Оценивает каждую найденную уязвимость.

Учитывает:

CVSS.
Наличие в CISA KEV.
Подтверждённую эксплуатацию.
Доступность эксплойта в публичных источниках.
Наличие исправления.
Тип уязвимого компонента.
Масштаб потенциального воздействия.
Распространённость продукта.

Результат:

CRITICAL
HIGH
MEDIUM
LOW
INFORMATIONAL

Не подменять CVSS собственной оценкой. Отдельно показывать официальный CVSS и внутренний приоритет.

Agent 7 — News Editor Agent

Формирует итоговые сообщения для Telegram.

Формат публикации:

🚨 CRITICAL — CVE-2026-XXXXX

Продукт: Microsoft Exchange Server

Категория: Remote Code Execution

CVSS: 9.8

Статус эксплуатации: подтверждена / не подтверждена / неизвестно.

Описание: Краткое описание проблемы на русском языке.

Затронутые версии: Список версий, подтверждённый производителем или первоисточником.

Риски для инфраструктуры: Описание потенциальных последствий для корпоративной почтовой инфраструктуры.

Рекомендации:

Проверить наличие затронутых версий.
Ознакомиться с официальным бюллетенем.
Установить рекомендованные обновления.
Проверить применимость временных мер защиты.

Источники:

CVE / NVD
Vendor Advisory
Дополнительный технический источник

Дата публикации: YYYY-MM-DD

Agent 8 — Telegram Publisher Agent

Функции:

Публикация одобренных новостей.
Отправка уведомлений в несколько Telegram-групп.
Поддержка разных настроек для каждой группы.
Форматирование Markdown.
Защита от повторной публикации.
Повторная отправка при временной ошибке Telegram API.
Логирование успешных и неуспешных отправок.
Agent 9 — Quality Assurance Agent

Перед публикацией проверяет:

Существование CVE.
Корректность ссылок.
Отсутствие выдуманных фактов.
Соответствие описания первоисточникам.
Корректность CVSS.
Наличие затронутых продуктов.
Отсутствие дубликатов.
Корректность русского языка.
Соответствие установленному формату.

При недостаточной достоверности новость отправляется на ручную модерацию.

4. Источники данных

Создать модульную систему Source Connectors.

Поддержать:

REST API.
RSS/Atom.
Официальные security advisory feeds.
GitHub API.
JSON feeds.
Публичные CERT-бюллетени.

Для каждого источника реализовать:

Интервал опроса.
Статус доступности.
Последнее успешное получение данных.
Количество найденных записей.
Обработку ошибок.
Rate limiting.
Retry.
Контроль изменения содержимого.

Источники должны настраиваться через Web UI.

Запрещено использовать неавторизованный доступ к почтовым системам, закрытым базам данных или источникам.

5. Web UI — панель управления

Разработать полноценную административную панель.

Рекомендуемый стек:

Frontend: Next.js + TypeScript.
UI: Tailwind CSS + shadcn/ui.
Backend: Python + FastAPI.
Database: PostgreSQL.
Cache / Queue: Redis.
Background workers: Celery или Dramatiq.
AI orchestration: LangGraph либо собственный orchestration layer.
Telegram: aiogram 3.
Deployment: Docker Compose.
Dashboard

Отображать:

Всего найденных уязвимостей.
Critical / High / Medium / Low.
Новые CVE за 24 часа.
Новости за неделю.
Подтверждённые случаи эксплуатации.
Количество обработанных публикаций.
Активность AI-агентов.
Статус источников.
Последние ошибки системы.
Chats Management

Ключевой функционал проекта.

Бот должен быть доступен только для заранее разрешённых Telegram-групп.

Создать раздел UI: Telegram Chats.

Возможности:

Добавление Telegram Chat ID в whitelist.
Удаление Chat ID.
Включение и выключение чата.
Название группы.
Описание.
Настройка категорий новостей.
Минимальный уровень критичности.
Выбор языка публикаций.
Настройка частоты публикаций.
Режим публикации: автоматический или ручной.
Проверка доступности бота в группе.
История публикаций по каждому чату.

Правила безопасности:

Никто не может самостоятельно подключить бота к публикации без разрешения администратора платформы.
При добавлении бота в неизвестную группу он не должен публиковать новости.
Проверка разрешения выполняется на серверной стороне при каждом запросе.
Удалённые и отключённые чаты немедленно теряют доступ к публикациям.
Администратор платформы управляет whitelist исключительно через Web UI.
Telegram-команды не должны позволять обходить whitelist.
Добавление бота в группу не должно автоматически активировать группу.
Предусмотреть audit log всех изменений whitelist.

Дополнительно:

Возможность временной блокировки чата.
Возможность глобальной остановки всех публикаций.
Проверка Telegram Chat ID.
Защита от подмены идентификаторов.
News Management

Раздел управления новостями:

Список найденных CVE.
Поиск и фильтрация.
Фильтр по производителю.
Фильтр по продукту.
Фильтр по CVSS.
Фильтр по дате.
Фильтр по категории.
Фильтр по статусу эксплуатации.
Просмотр подробностей.
Редактирование текста.
Approve / Reject.
Повторная публикация.
Просмотр истории публикаций.
AI Agents Management

Отдельный раздел:

Список агентов.
Статус агента.
Последний запуск.
Последняя ошибка.
Количество обработанных событий.
Время выполнения.
Используемая AI-модель.
Расход токенов.
Включение / выключение агента.
Настройка расписания.
Настройка промптов.
Sources Management

Возможность:

Добавлять источники.
Редактировать URL.
Включать и выключать источники.
Настраивать периодичность.
Проверять доступность.
Смотреть историю ошибок.
Settings
API keys.
AI provider.
AI model.
Telegram Bot Token.
Язык интерфейса.
Язык новостей.
Часовой пояс.
Настройки уведомлений.
Глобальные настройки публикации.

Все секреты хранить в защищённом виде, не выводить API keys в UI и логах.

6. Алгоритм обработки новости

Реализовать следующий pipeline:

Источник обнаруживает новую запись.
Discovery Agent извлекает информацию.
Система создаёт уникальный идентификатор события.
Проверяется наличие дубликатов.
Специализированный агент анализирует тематику.
Threat Intelligence Agent обогащает информацию.
Risk Scoring Agent рассчитывает приоритет.
AI Analysis Agent формирует аналитическое резюме.
QA Agent проверяет достоверность.
News Editor формирует Telegram-сообщение.
Проверяется режим публикации.
При ручном режиме новость попадает в очередь модерации.
При автоматическом режиме новость публикуется в разрешённых чатах.
Все действия записываются в журнал.

Обеспечить идемпотентность: повторное получение одной записи не должно приводить к повторной публикации.

7. Система приоритетов

Реализовать настраиваемые правила:

CRITICAL:

CVSS 9.0–10.0.
Подтверждённая эксплуатация.
RCE или Authentication Bypass с серьёзным влиянием на почтовую инфраструктуру.
Активная массовая кампания с подтверждённой эксплуатацией.

HIGH:

CVSS 7.0–8.9.
Серьёзные уязвимости почтовых серверов.
Уязвимости криптографических библиотек с существенным влиянием.

MEDIUM:

CVSS 4.0–6.9.
Уязвимости с ограниченным влиянием.
Значимые ошибки конфигурации и протоколов.

LOW:

CVSS 0.1–3.9.
Малозначимые проблемы.

INFORMATIONAL:

Security advisories.
Обновления стандартов.
Изменения протоколов.
Исследования без подтверждённой уязвимости.

При отсутствии CVSS не присваивать искусственный CVSS. Допускать отдельный внутренний приоритет с объяснением.

8. Telegram UX

Команды администратора:

/start
/help
/status
/latest
/critical
/stats

Команды доступны только авторизованным пользователям в соответствии с их ролями.

Обычные пользователи могут получать новости и просматривать опубликованную информацию.

Бот не должен предоставлять произвольное выполнение команд, shell-доступ или управление инфраструктурой через Telegram.

9. База данных

PostgreSQL.

Основные таблицы:

users
roles
permissions
telegram_chats
telegram_chat_settings
telegram_publications
vulnerabilities
cve_records
news_items
threat_indicators
affected_products
sources
source_fetch_history
ai_agents
agent_runs
agent_logs
moderation_queue
publication_history
system_settings
audit_logs

Предусмотреть:

UUID.
Created_at / Updated_at.
Foreign keys.
Индексы.
Уникальность CVE ID.
Уникальность источников и событий.
Хранение версий аналитических заключений.
Историю изменений.
10. Безопасность

Обязательные требования:

RBAC для Web UI.
MFA для администраторов.
Защита API.
Rate limiting.
CSRF/XSS protection.
SQL injection protection.
Secure secrets management.
Audit logging.
Telegram webhook secret validation.
Проверка прав на каждый административный endpoint.
Изоляция фоновых задач.
Защита от prompt injection в загружаемых публикациях.
Весь внешний контент считается недоверенным.
AI-агенты не могут самостоятельно менять системные настройки.
AI-агенты не имеют прямого доступа к Telegram Bot Token.
Все публикации проходят серверную проверку whitelist.

Не реализовывать активное сканирование сторонних систем, эксплуатацию CVE, подбор паролей или автоматическое выполнение exploit-кода.

11. Мониторинг и производительность

Предусмотреть:

Structured logging.
Prometheus metrics.
Grafana dashboards.
Health checks.
Error tracking.
Worker monitoring.
Автоматический restart сервисов.
Backup PostgreSQL.
Очереди повторной обработки.
Dead Letter Queue.
Контроль расхода AI-токенов.

Система должна поддерживать масштабирование по количеству источников, агентов и Telegram-групп.

12. Тестирование

Обязательно реализовать:

Unit tests:

CVE parsing.
Deduplication.
Risk scoring.
Whitelist validation.
RBAC.
News formatting.

Integration tests:

CVE API.
RSS connectors.
AI pipeline.
Telegram API.
Database.
Moderation flow.

Security tests:

Несанкционированное подключение Telegram-группы.
Попытка публикации в неизвестную группу.
Попытка обхода RBAC.
Prompt injection в источниках.
Повторная публикация.
Подмена Chat ID.
Утечка секретов в логах.
13. Этапы разработки

Разделить разработку на этапы.

Phase 1 — Foundation:

Архитектура.
Docker.
PostgreSQL.
FastAPI.
Telegram Bot.
Авторизация Web UI.
Whitelist чатов.

Phase 2 — Intelligence:

CVE Discovery.
Vendor Intelligence.
Source Connectors.
Database ingestion.
Deduplication.

Phase 3 — AI:

Multi-Agent orchestration.
AI Analysis.
Risk Scoring.
News Editor.
QA Agent.

Phase 4 — Publishing:

Telegram Publisher.
Модерация.
Автоматическая публикация.
История отправок.

Phase 5 — Management:

Dashboard.
Chats Management.
Sources Management.
Agents Management.
Settings.

Phase 6 — Production:

Security audit.
Performance tests.
Monitoring.
Backup.
Deployment documentation.
14. Требования к результату

Не ограничивайся архитектурным описанием.

Необходимо создать реальный работающий проект.

В результате предоставить:

Полную структуру репозитория.
Исходный код Backend.
Исходный код Frontend.
Telegram Bot.
Реализацию AI-агентов.
Интеграции с источниками.
SQLAlchemy models и миграции.
Docker Compose.
.env.example.
Unit и Integration tests.
README с инструкцией установки.
Инструкцию создания Telegram Bot.
Инструкцию настройки AI Provider.
Инструкцию настройки источников.
Инструкцию управления разрешёнными чатами.

Критерии готовности:

Проект запускается через Docker Compose.
Web UI доступен после авторизации.
Администратор может добавить разрешённую Telegram-группу через UI.
Неизвестная группа не получает публикации.
Система обнаруживает новые CVE.
AI-агенты формируют аналитические резюме.
Дубликаты не публикуются.
Новости публикуются в разрешённые группы.
Доступна ручная модерация.
Все действия логируются.
15. Принцип работы AI-разработчиков
Создай локальный git репозиторий, но не публикуй никуда.
Используй версионность в комитах.
Работай как автономная команда разработки.

Перед написанием кода:

Подготовь архитектурную схему.
Определи компоненты и границы ответственности.
Подготовь ER-диаграмму базы данных.
Определи API endpoints.
Подготовь план реализации.

После этого приступай к разработке поэтапно.

Не создавай фиктивные интеграции и заглушки вместо реальных API, если они доступны.

Не объявляй функциональность готовой, пока она не прошла тестирование.

После каждого этапа:

Запускай тесты.
Исправляй ошибки.
Обновляй документацию.
Фиксируй выполненные задачи.

Главная цель — надёжная, расширяемая и безопасная платформа Cybersecurity Threat Intelligence, готовая к эксплуатации в production.