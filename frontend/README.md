# MailSec Intelligence Web UI

Next.js 16, React 19, TypeScript, Tailwind CSS и shadcn-style components.

## Локальный запуск

```bash
npm ci
npm run dev -- --hostname 0.0.0.0 --port 7100
```

Frontend проксирует `/api` на `http://localhost:8000`. Адрес backend можно изменить через `API_INTERNAL_URL`.

## Проверки

```bash
npm run lint
npm run build
npm audit
```

Сквозной браузерный сценарий `scripts/phase1-browser.mjs` проверяет вход с MFA, адаптивность, управление whitelist, публикации, аудит и настройки. Перед запуском задайте `MAILSEC_TEST_EMAIL`, `MAILSEC_TEST_PASSWORD` и `MAILSEC_TEST_TOTP_SECRET`; для реальной доставки дополнительно задайте `MAILSEC_TEST_CHAT_ID`. Адрес стенда по умолчанию — `http://localhost:8080`, его можно переопределить через `MAILSEC_TEST_BASE_URL`.
