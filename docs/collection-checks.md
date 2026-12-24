# Контроль сбора и проверки ветки dev/Lika08-gen

GET /api/v1/analytics/collection?hours=24 требует source:read и vulnerability:read.
Период от 1 до 720 часов. Включены обе границы UTC. Сводка считает канонические записи по первому появлению в базе, а запуски по времени завершения. Повторное получение одной CVE не увеличивает число новых CVE. Состояние источника относится к моменту запроса, независимо от периода. STALE означает, что после успешной загрузки прошло больше двух интервалов. NO_SUCCESS означает отсутствие успешного запуска. CLOCK_SKEW указывает на время успеха в будущем. DISABLED имеет приоритет. Обновление вручную кнопкой на главной странице.

## Локальный прогон

Используйте Python 3.12 с активированным виртуальным окружением, Node.js 24 и отдельную пустую базу PostgreSQL 16 для интеграции. Не используйте рабочую БД.

```bash
cd backend
python -m pip install -e '.[dev]'
python -m pytest -m 'not live' --cov=app --cov-branch --cov-report=term-missing
ruff check app tests
# Дополнительно для одноразовой БД с заданным MAILSEC_TEST_DATABASE_URL
MAILSEC_DATABASE_URL="${MAILSEC_TEST_DATABASE_URL:?}" alembic upgrade head
python -m pytest -m integration
# Дополнительно при доступе к официальным API
MAILSEC_LIVE_SOURCE_TESTS=1 python -m pytest -m live
cd ../frontend
npm ci
npm run lint
npm run build
npx playwright install chromium
bash tests/run-web.sh
```

GitHub Actions запускает проверки при push в dev/Lika08-gen и для PR в эту ветку. Для PostgreSQL используется временный сервис. Реальные внешние API проверяются отдельно вручную. Тесты панели подменяют ответы API. Покрытие Node относится к импортированным модулям. Проверка Compose валидирует конфигурацию без запуска контейнеров.
