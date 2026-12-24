# Добавление разделов MSTI

1. Создайте маршрут в frontend/src/app. Оберните содержимое в ProtectedPage и убедитесь, что сервер проверяет права на каждый запрос.
2. В frontend/src/lib/sections.ts укажите путь, группу, заголовок, иконку, разрешение и поисковые подсказки. Этот список управляет обеими версиями меню, быстрым поиском и заголовками.
3. В frontend/src/lib/guide.ts добавьте главу с идентификатором маршрута без начальной косой черты. Для главной страницы используется overview. Команда node scripts/export-guide.mjs из frontend создаёт автономную HTML-инструкцию.
4. Запустите node --test tests/navigation.test.mjs, npm run lint и npm run build. Для браузерных тестов используйте bash tests/run-web.sh после установки Chromium через Playwright.
