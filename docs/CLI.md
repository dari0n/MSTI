# MSTI из терминала

Достаточно SSH на сервер и Python 3.9+ на нём. Сторонние пакеты для клиента не нужны. Сбор и отправка продолжаются в запущенных сервисах после выхода из консоли. Клиент обращается к API через 127.0.0.1, использует права пользователя MSTI и не меняет базу напрямую.

## Первый вход

Выполните на сервере в существующей установке. Если каталог другой, замените путь.

```sh
cd ~/MSTI
git branch --show-current
git pull --ff-only origin dev/Lika08-gen
./msti doctor
./msti shell
```

Перед pull проверьте, что текущая ветка — dev/Lika08-gen. Для CLI достаточно обновить файл msti при совместимом API. Повторно запускать init не нужно. Если нет права исполнения, используйте python3 ./msti shell.

В консоли MSTI введите login с почтой учётной записи приложения. Пароль и одноразовый код запрашиваются скрыто. При первой настройке MFA внесите показанный секрет в приложение TOTP и сохраните резервные коды. Не записывайте этот сеанс в лог.

```text
login analyst@example.org
whoami
st
s
ls --limit 10
alias mail feed --tag OWA --limit 20
mail
v CVE-2026-12345
events CVE-2026-12345
history CVE-2026-12345
help
```

Замените пример CVE на ID из ленты. Tab дополняет команды, алиасы и варианты аргументов в консоли с readline. alias без аргументов показывает ваши сокращения, unalias mail удаляет одно. Для Bash или Zsh вне консоли выполните соответствующую строку из корня проекта (в Zsh после compinit).

```sh
source <(./msti completion bash)
source <(./msti completion zsh)
```

exit закрывает консоль. logout завершает сессию MSTI. Файлы сессий разделены по порту в ~/.local/state/msti (на Unix каталог 700, файлы 600). Работайте из личной учётной записи ОС. Перед переключением туннеля на другой сервер на том же порту выполните logout.

## Ежедневная работа

Любая команда доступна и вне shell. Для сценариев используйте --json, для наблюдения за чтением — --watch с интервалом от 5 секунд. Ctrl+C останавливает наблюдение. Когда сессия истечёт, снова выполните login.

```sh
./msti status --watch 30
./msti feed Exchange --limit 10 --json
./msti changed
./msti star CVE-2026-12345
./msti tag CVE-2026-12345 OWA
./msti fav
./msti source nvd history
./msti sync nvd
./msti availability
./msti quality
./msti tg
./msti chats
./msti posts
./msti preview CVE-2026-12345
```

tg publish on разрешает отправку глобально, tg auto on включает автоматические публикации. Проверьте получателей и очередь до включения. Для конкретного чата используйте его ID или точное название, например chat "Новости" mode priority. Режим priority отправляет CVE с CVSS от 7 сразу, остальные попадают в часовую сводку. tg quiet 23:00 08:00 задаёт тихие часы, tg quiet off отключает их. tg zone Europe/Moscow меняет часовой пояс всей установки. send CVE-2026-12345 "Новости" публикует пост после подтверждения. Для своего текста добавьте --file post.txt. Флаг --yes пропускает запрос подтверждения.

## Корпоративный VPN и SSH

Подключите разрешённый VPN на рабочем компьютере. В Windows CMD с OpenSSH можно сразу открыть консоль на ВМ без локальной копии проекта.

```bat
ssh -t -i "%USERPROFILE%\.ssh\id_ed25519" user@host "cd ~/MSTI && python3 ./msti shell"
```

doctor проверяет готовность API и БД на 18080 (VPS) и 8080 (обычный Compose). Если доступны оба, укажите ./msti --port 18080 shell. Для другого локального порта используйте --port или MSTI_PORT. Проверьте публикацию портов через docker compose ps или bash scripts/vps.sh status. Обычная конфигурация разработки может открывать порты на внешних интерфейсах. Для частной установки см. [VPS](VPS.md).

Если нужен браузер, а на рабочем ПК есть Python и файл msti, запустите из локальной папки проекта в CMD.

```bat
py -3 msti tunnel user@host --identity "%USERPROFILE%\.ssh\id_ed25519"
```

Клиент определяет порт по SSH в ~/MSTI, затем открывает второе соединение. Для другого каталога или явного выбора добавьте --port 18080 либо --port 8080. Без Python на ПК скопируйте часть -L из поля forward команды doctor на ВМ. Пример для 18080 приведён ниже.

```bat
ssh -N -o ExitOnForwardFailure=yes -L 127.0.0.1:18081:127.0.0.1:18080 -i "%USERPROFILE%\.ssh\id_ed25519" user@host
```

Откройте http://127.0.0.1:18081 на этом же ПК. Ctrl+C закрывает туннель. Если SSH работает, а проброс запрещён политикой сервера, пользуйтесь shell на ВМ. Если нет маршрута до SSH, потребуется разрешённый доступ через корпоративную сеть.

## Личные команды Telegram

По умолчанию опрос выключен. Включайте его только при разрешённой передаче данных в Telegram. Нужны токен бота, исходящий доступ к Telegram и ровно один процесс опроса на токен. Действующий webhook несовместим с опросом. Бот сам его не удаляет. При настроенном webhook обновите сервис бота без включения опроса.

Для VPS добавьте VPS_TELEGRAM_POLLING=true в .env.vps с настроенным VPS_TELEGRAM_TOKEN. Замените пример ID на проверенный числовой ID пользователя Telegram, а почту — на адрес его учётной записи MSTI.

```sh
bash scripts/vps.sh bot
bash scripts/vps.sh link analyst@example.org 123456789
```

Для обычного Compose задайте MAILSEC_TELEGRAM_POLLING=true в .env с MAILSEC_TELEGRAM_BOT_TOKEN и пустым MAILSEC_TELEGRAM_WEBHOOK_SECRET.

```sh
docker compose up -d --build --no-deps telegram-bot
docker compose exec backend python -m app.cli link-telegram-user --email analyst@example.org --telegram-user-id 123456789
```

В личном чате доступны /help, /status, /latest, /cve CVE-2026-12345, /sources и /auto. Доступ зависит от привязанной активной учётной записи и её роли. /auto только показывает состояние. Для отключения опроса верните значение false и повторите команду обновления сервиса бота.
